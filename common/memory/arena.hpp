#pragma once
// ============================================================================
// common/memory/arena.hpp — Cache-Line Aligned Memory, Bump Arenas & Slab Pools
// ============================================================================
// TEACHING NOTE:
// General-purpose `malloc`/`new` is one of the hidden killers of tail latency
// in blockchain validators. Every transaction execution, dependency graph build,
// or shred batch in Agave allocates dozens of small Rust `Vec`s on the heap.
//
// In a high-frequency systems engine:
//   1. `BumpArena` allocates variable-sized temporary data in 2 CPU instructions
//      (align pointer + compare against end) and frees EVERYTHING in O(1) at the
//      end of a transaction or block by resetting `offset = 0`.
//   2. `SlabPool<T>` serves fixed-size objects (MVCC account versions, DAG nodes)
//      with zero heap fragmentation and tight spatial locality.
//   3. Backing memory is allocated via `mmap` (with huge-page advice where
//      available) so TLB misses stay near zero across multi-gigabyte tables.
// ============================================================================

#include "primitives/types.hpp"

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>
#include <sys/mman.h>
#include <utility>

namespace solana::mem {

// Allocate page-aligned memory backed by anonymous mmap.
// On Linux, advises MADV_HUGEPAGE so 2 MiB transparent huge pages slash dTLB misses.
[[nodiscard]] inline void* mmap_alloc(std::size_t bytes) noexcept {
    if (bytes == 0) return nullptr;
    constexpr std::size_t kPage = 16384; // Safe alignment for both 4KB (x86/Linux) and 16KB (Apple Silicon)
    std::size_t aligned = (bytes + kPage - 1) & ~(kPage - 1);
    void* ptr = ::mmap(nullptr, aligned, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANON, -1, 0);
    if (ptr == MAP_FAILED) return nullptr;
#if defined(MADV_HUGEPAGE)
    if (aligned >= (2ULL << 20)) {
        ::madvise(ptr, aligned, MADV_HUGEPAGE);
    }
#endif
    return ptr;
}

inline void mmap_free(void* ptr, std::size_t bytes) noexcept {
    if (!ptr || bytes == 0) return;
    constexpr std::size_t kPage = 16384;
    std::size_t aligned = (bytes + kPage - 1) & ~(kPage - 1);
    ::munmap(ptr, aligned);
}

// ----------------------------------------------------------------------------
// BumpArena: Ultra-fast linear scratchpad allocator with O(1) bulk reset.
// ----------------------------------------------------------------------------
class BumpArena {
public:
    explicit BumpArena(std::size_t capacity_bytes = 4ULL << 20)
        : cap_(capacity_bytes) {
        base_ = static_cast<std::uint8_t*>(mmap_alloc(cap_));
        if (!base_) throw std::bad_alloc();
    }

    ~BumpArena() {
        mmap_free(base_, cap_);
    }

    BumpArena(const BumpArena&) = delete;
    BumpArena& operator=(const BumpArena&) = delete;

    BumpArena(BumpArena&& o) noexcept
        : base_(std::exchange(o.base_, nullptr)),
          cap_(std::exchange(o.cap_, 0)),
          off_(std::exchange(o.off_, 0)) {}

    BumpArena& operator=(BumpArena&& o) noexcept {
        if (this != &o) {
            mmap_free(base_, cap_);
            base_ = std::exchange(o.base_, nullptr);
            cap_  = std::exchange(o.cap_, 0);
            off_  = std::exchange(o.off_, 0);
        }
        return *this;
    }

    // Allocate `bytes` aligned to `align` (must be power of 2). Returns nullptr if full.
    [[nodiscard]] void* alloc_raw(std::size_t bytes, std::size_t align = 16) noexcept {
        std::size_t aligned = (off_ + (align - 1)) & ~(align - 1);
        if (aligned + bytes > cap_) [[unlikely]] {
            return nullptr;
        }
        void* p = base_ + aligned;
        off_ = aligned + bytes;
        return p;
    }

    template <typename T>
    [[nodiscard]] T* alloc_array(std::size_t count) noexcept {
        void* p = alloc_raw(sizeof(T) * count, alignof(T));
        return static_cast<T*>(p);
    }

    template <typename T, typename... Args>
    [[nodiscard]] T* emplace(Args&&... args) {
        void* p = alloc_raw(sizeof(T), alignof(T));
        if (!p) throw std::bad_alloc();
        return ::new (p) T(std::forward<Args>(args)...);
    }

    // Save/restore mark for nested temporary scopes (e.g., CPI frame scratch).
    [[nodiscard]] std::size_t mark() const noexcept { return off_; }
    void rewind(std::size_t saved_mark) noexcept {
        assert(saved_mark <= off_);
        off_ = saved_mark;
    }

    void reset() noexcept { off_ = 0; }
    [[nodiscard]] std::size_t used() const noexcept { return off_; }
    [[nodiscard]] std::size_t capacity() const noexcept { return cap_; }

private:
    std::uint8_t* base_ = nullptr;
    std::size_t   cap_  = 0;
    std::size_t   off_  = 0;
};

// ----------------------------------------------------------------------------
// SlabPool<T>: Fixed-slot contiguous arena with intrusive O(1) free list.
// Ideal for high-churn fixed-size structs (e.g., MVCC account version nodes).
// ----------------------------------------------------------------------------
template <typename T>
class SlabPool {
    static_assert(sizeof(T) >= sizeof(std::uint32_t));
public:
    explicit SlabPool(std::uint32_t capacity)
        : cap_(capacity) {
        std::size_t bytes = static_cast<std::size_t>(cap_) * sizeof(SlotStorage);
        slots_ = static_cast<SlotStorage*>(mmap_alloc(bytes));
        if (!slots_) throw std::bad_alloc();
    }

    ~SlabPool() {
        mmap_free(slots_, static_cast<std::size_t>(cap_) * sizeof(SlotStorage));
    }

    SlabPool(const SlabPool&) = delete;
    SlabPool& operator=(const SlabPool&) = delete;

    static constexpr std::uint32_t INVALID_IDX = 0xFFFFFFFFU;

    // Allocates an uninitialized slot index in O(1).
    [[nodiscard]] std::uint32_t alloc_index() noexcept {
        if (free_head_ != INVALID_IDX) {
            std::uint32_t idx = free_head_;
            free_head_ = slots_[idx].next_free;
            ++live_count_;
            return idx;
        }
        if (bump_ < cap_) [[likely]] {
            ++live_count_;
            return bump_++;
        }
        return INVALID_IDX;
    }

    void free_index(std::uint32_t idx) noexcept {
        assert(idx < bump_);
        slots_[idx].next_free = free_head_;
        free_head_ = idx;
        --live_count_;
    }

    [[nodiscard]] T&       get(std::uint32_t idx) noexcept       { return slots_[idx].obj; }
    [[nodiscard]] const T& get(std::uint32_t idx) const noexcept { return slots_[idx].obj; }
    [[nodiscard]] std::uint32_t live_count() const noexcept      { return live_count_; }
    [[nodiscard]] std::uint32_t capacity() const noexcept        { return cap_; }

private:
    union SlotStorage {
        T             obj;
        std::uint32_t next_free;
        SlotStorage() noexcept {}
        ~SlotStorage() noexcept {}
    };

    SlotStorage*  slots_      = nullptr;
    std::uint32_t cap_        = 0;
    std::uint32_t bump_       = 0;
    std::uint32_t free_head_  = INVALID_IDX;
    std::uint32_t live_count_ = 0;
};

} // namespace solana::mem
