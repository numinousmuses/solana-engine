#pragma once
// ============================================================================
// common/concurrency/rings.hpp — Lock-Free SPSC/MPMC Rings, SeqLock & Pool
// ============================================================================
// TEACHING NOTE (Why Firedancer's tile architecture is so fast):
// Passing messages through `std::mutex` + `std::queue` costs ~80-300 ns per
// operation and causes OS futex context switches under contention.
//
// Our `SpscRing<T, Capacity>` implements two classic low-latency tricks:
//   1. Cache-line isolation (`alignas(128)`): producer's `tail_` and consumer's
//      `head_` live on separate 128-byte cache lines so writes on core A NEVER
//      invalidate the cache line read on core B (zero false sharing).
//   2. Shadow index caching (`cached_head_`, `cached_tail_`): the producer only
//      performs a cross-core acquire load of `head_` when its local shadow says
//      the ring *might* be full. Under steady flow, push/pop takes ~2-4 ns!
//
// Linearization / Safety Invariant (SPSC):
//   - Producer owns `tail_` exclusively; consumer owns `head_` exclusively.
//   - Producer writes `buf_[t & MASK]` BEFORE `tail_.store(t + 1, release)`.
//   - Consumer loads `tail_.load(acquire)` BEFORE reading `buf_[h & MASK]`.
//   - Happens-before guarantees complete visibility with zero locks.
// ============================================================================

#include "primitives/types.hpp"

#include <array>
#include <atomic>
#include <cassert>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <thread>
#include <type_traits>
#include <vector>

namespace solana::conc {

// Architecture-specific spin-wait pause hint (reduces power & pipeline flush penalty)
inline void cpu_relax() noexcept {
#if defined(__aarch64__) || defined(__arm64__)
    asm volatile("yield" ::: "memory");
#elif defined(__x86_64__)
    asm volatile("pause" ::: "memory");
#else
    std::atomic_signal_fence(std::memory_order_seq_cst);
#endif
}

// ----------------------------------------------------------------------------
// SpscRing<T, Capacity>: Wait-free single-producer single-consumer ring buffer.
// ----------------------------------------------------------------------------
template <typename T, std::size_t Capacity>
class SpscRing {
    static_assert((Capacity >= 2) && ((Capacity & (Capacity - 1)) == 0),
                  "SpscRing Capacity must be a power of 2 >= 2");
    static_assert(std::is_trivially_copyable_v<T> || std::is_nothrow_move_assignable_v<T>,
                  "SpscRing element type should be trivially copyable or nothrow-movable");

    static constexpr std::size_t kMask = Capacity - 1;

public:
    SpscRing() noexcept = default;
    SpscRing(const SpscRing&) = delete;
    SpscRing& operator=(const SpscRing&) = delete;

    [[nodiscard]] bool try_push(const T& item) noexcept {
        const std::size_t tail = tail_.load(std::memory_order_relaxed);
        if (tail - cached_head_ >= Capacity) [[unlikely]] {
            cached_head_ = head_.load(std::memory_order_acquire);
            if (tail - cached_head_ >= Capacity) {
                return false;
            }
        }
        buf_[tail & kMask] = item;
        tail_.store(tail + 1, std::memory_order_release);
        return true;
    }

    // Batch push: amortizes the single atomic release store across `n` items!
    [[nodiscard]] std::size_t try_push_batch(const T* items, std::size_t count) noexcept {
        const std::size_t tail = tail_.load(std::memory_order_relaxed);
        std::size_t avail = Capacity - (tail - cached_head_);
        if (avail < count) {
            cached_head_ = head_.load(std::memory_order_acquire);
            avail = Capacity - (tail - cached_head_);
        }
        const std::size_t n = (count < avail) ? count : avail;
        for (std::size_t i = 0; i < n; ++i) {
            buf_[(tail + i) & kMask] = items[i];
        }
        if (n > 0) {
            tail_.store(tail + n, std::memory_order_release);
        }
        return n;
    }

    [[nodiscard]] bool try_pop(T& out) noexcept {
        const std::size_t head = head_.load(std::memory_order_relaxed);
        if (cached_tail_ == head) [[unlikely]] {
            cached_tail_ = tail_.load(std::memory_order_acquire);
            if (cached_tail_ == head) {
                return false;
            }
        }
        out = std::move(buf_[head & kMask]);
        head_.store(head + 1, std::memory_order_release);
        return true;
    }

    [[nodiscard]] std::size_t try_pop_batch(T* out, std::size_t max_count) noexcept {
        const std::size_t head = head_.load(std::memory_order_relaxed);
        std::size_t avail = cached_tail_ - head;
        if (avail < max_count) {
            cached_tail_ = tail_.load(std::memory_order_acquire);
            avail = cached_tail_ - head;
        }
        const std::size_t n = (max_count < avail) ? max_count : avail;
        for (std::size_t i = 0; i < n; ++i) {
            out[i] = std::move(buf_[(head + i) & kMask]);
        }
        if (n > 0) {
            head_.store(head + n, std::memory_order_release);
        }
        return n;
    }

    [[nodiscard]] std::size_t size_approx() const noexcept {
        return tail_.load(std::memory_order_acquire) - head_.load(std::memory_order_acquire);
    }

    [[nodiscard]] constexpr std::size_t capacity() const noexcept { return Capacity; }

private:
    // Producer-exclusive cache line
    alignas(CACHE_LINE_SIZE) std::atomic<std::size_t> tail_{0};
    std::size_t cached_head_{0};

    // Consumer-exclusive cache line
    alignas(CACHE_LINE_SIZE) std::atomic<std::size_t> head_{0};
    std::size_t cached_tail_{0};

    // Data ring on its own cache line
    alignas(CACHE_LINE_SIZE) std::array<T, Capacity> buf_{};
};

// ----------------------------------------------------------------------------
// MpmcRing<T, Capacity>: Dmitry Vyukov's bounded lock-free MPMC queue.
// Used by the parallel transaction scheduler's ready-work queue across cores.
// ----------------------------------------------------------------------------
template <typename T, std::size_t Capacity>
class MpmcRing {
    static_assert((Capacity >= 2) && ((Capacity & (Capacity - 1)) == 0),
                  "MpmcRing Capacity must be a power of 2 >= 2");
    static constexpr std::size_t kMask = Capacity - 1;

    struct Cell {
        std::atomic<std::size_t> seq;
        T data;
    };

public:
    MpmcRing() {
        for (std::size_t i = 0; i < Capacity; ++i) {
            cells_[i].seq.store(i, std::memory_order_relaxed);
        }
    }

    [[nodiscard]] bool try_push(const T& item) noexcept {
        Cell* cell;
        std::size_t pos = enqueue_pos_.load(std::memory_order_relaxed);
        for (;;) {
            cell = &cells_[pos & kMask];
            std::size_t seq = cell->seq.load(std::memory_order_acquire);
            std::intptr_t diff = static_cast<std::intptr_t>(seq) - static_cast<std::intptr_t>(pos);
            if (diff == 0) {
                if (enqueue_pos_.compare_exchange_weak(pos, pos + 1, std::memory_order_relaxed)) {
                    break;
                }
            } else if (diff < 0) {
                return false; // Queue full
            } else {
                pos = enqueue_pos_.load(std::memory_order_relaxed);
            }
        }
        cell->data = item;
        cell->seq.store(pos + 1, std::memory_order_release);
        return true;
    }

    [[nodiscard]] bool try_pop(T& out) noexcept {
        Cell* cell;
        std::size_t pos = dequeue_pos_.load(std::memory_order_relaxed);
        for (;;) {
            cell = &cells_[pos & kMask];
            std::size_t seq = cell->seq.load(std::memory_order_acquire);
            std::intptr_t diff = static_cast<std::intptr_t>(seq) - static_cast<std::intptr_t>(pos + 1);
            if (diff == 0) {
                if (dequeue_pos_.compare_exchange_weak(pos, pos + 1, std::memory_order_relaxed)) {
                    break;
                }
            } else if (diff < 0) {
                return false; // Queue empty
            } else {
                pos = dequeue_pos_.load(std::memory_order_relaxed);
            }
        }
        out = std::move(cell->data);
        cell->seq.store(pos + kMask + 1, std::memory_order_release);
        return true;
    }

private:
    alignas(CACHE_LINE_SIZE) std::atomic<std::size_t> enqueue_pos_{0};
    alignas(CACHE_LINE_SIZE) std::atomic<std::size_t> dequeue_pos_{0};
    alignas(CACHE_LINE_SIZE) std::array<Cell, Capacity> cells_;
};

// ----------------------------------------------------------------------------
// SeqLock<T>: Optimistic lock-free reader synchronization for small structs.
//
// TEACHING NOTE (Formal C++23 Memory Model & Hans Boehm's Seqlock Rule):
// Readers NEVER perform an atomic write (zero cache-line bouncing across 18
// cores!). Even sequence numbers mean "consistent"; odd means "writer active".
//
// Subtle C++ detail: a naive seqlock that uses plain `std::memcpy` on `T` has
// formal undefined behavior (a C++ data race caught by ThreadSanitizer!) when
// a reader speculatively reads bytes concurrently written by the writer, even
// though the reader discards torn copies via `s0 == s1`. Storing the payload
// as an array of `std::atomic<std::uint64_t>` accessed with `memory_order_relaxed`
// compiles to the EXACT same `ldr`/`str` instructions on ARM64/x86_64 while
// being 100% data-race-free under the C++23 memory model and TSan!
// ----------------------------------------------------------------------------
template <typename T>
class SeqLock {
    static_assert(std::is_trivially_copyable_v<T>);
    static constexpr std::size_t kWords = (sizeof(T) + sizeof(std::uint64_t) - 1) / sizeof(std::uint64_t);

public:
    SeqLock() noexcept {
        for (auto& w : words_) w.store(0, std::memory_order_relaxed);
    }
    explicit SeqLock(const T& initial) noexcept { write(initial); }

    // Single-writer update (external writer serialization required if multiple writers).
    // Note on ARM64 weak memory ordering:
    //   `seq_.store(s + 1)` MUST become globally visible BEFORE any `words_[i].store`,
    //   and all `words_[i].store` MUST become visible BEFORE `seq_.store(s + 2)`.
    //   Using `std::atomic_thread_fence(std::memory_order_seq_cst)` emits `dmb ish`
    //   on ARM64, preventing BOTH compiler hoisting and out-of-order store buffering!
    void write(const T& v) noexcept {
        std::uint64_t tmp[kWords]{};
        std::memcpy(tmp, &v, sizeof(T));
        std::uint64_t s = seq_.load(std::memory_order_relaxed);
        seq_.store(s + 1, std::memory_order_relaxed); // Odd: write in progress
        std::atomic_thread_fence(std::memory_order_seq_cst);
        for (std::size_t i = 0; i < kWords; ++i) {
            words_[i].store(tmp[i], std::memory_order_relaxed);
        }
        std::atomic_thread_fence(std::memory_order_release);
        seq_.store(s + 2, std::memory_order_release); // Even: consistent
    }

    // Lock-free wait-free-under-no-writer read.
    [[nodiscard]] T read() const noexcept {
        std::uint64_t tmp[kWords];
        T copy;
        for (;;) {
            std::uint64_t s0 = seq_.load(std::memory_order_acquire);
            if (s0 & 1ULL) [[unlikely]] {
                cpu_relax();
                continue;
            }
            for (std::size_t i = 0; i < kWords; ++i) {
                tmp[i] = words_[i].load(std::memory_order_relaxed);
            }
            std::atomic_thread_fence(std::memory_order_seq_cst);
            std::uint64_t s1 = seq_.load(std::memory_order_relaxed);
            if (s0 == s1) [[likely]] {
                std::memcpy(&copy, tmp, sizeof(T));
                return copy;
            }
        }
    }

private:
    std::atomic<std::uint64_t>                seq_{0};
    std::array<std::atomic<std::uint64_t>, kWords> words_;
};

// ----------------------------------------------------------------------------
// WorkerPool: Low-overhead persistent thread pool for parallel_for batches.
// Avoids spawning/joining std::thread on every block or FEC batch (~50us saved).
// ----------------------------------------------------------------------------
class WorkerPool {
public:
    explicit WorkerPool(std::size_t num_threads = 0) {
        if (num_threads == 0) {
            num_threads = std::thread::hardware_concurrency();
            if (num_threads == 0) num_threads = 4;
        }
        num_threads_ = num_threads;
        // Main thread acts as worker 0, spawn num_threads - 1 background workers.
        workers_.reserve(num_threads_ > 0 ? num_threads_ - 1 : 0);
        for (std::size_t t = 1; t < num_threads_; ++t) {
            workers_.emplace_back([this, t]() { worker_loop(t); });
        }
    }

    ~WorkerPool() {
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = true;
            ++epoch_;
        }
        cv_.notify_all();
        for (auto& th : workers_) {
            if (th.joinable()) th.join();
        }
    }

    WorkerPool(const WorkerPool&) = delete;
    WorkerPool& operator=(const WorkerPool&) = delete;

    [[nodiscard]] std::size_t thread_count() const noexcept { return num_threads_; }

    // Executes `fn(tid, num_threads)` concurrently on all threads (including caller as tid=0).
    void dispatch(std::function<void(std::size_t, std::size_t)> fn) {
        if (num_threads_ <= 1) {
            fn(0, 1);
            return;
        }
        {
            std::lock_guard<std::mutex> lk(mu_);
            current_fn_ = &fn;
            remaining_.store(num_threads_ - 1, std::memory_order_relaxed);
            ++epoch_;
        }
        cv_.notify_all();

        // Caller participates as worker 0!
        fn(0, num_threads_);

        // Spin briefly for workers to finish (sub-microsecond wakeups on M5 Pro).
        while (remaining_.load(std::memory_order_acquire) != 0) {
            cpu_relax();
        }
    }

    // Executes `fn(index)` for every index in [0, count) using dynamic atomic chunking.
    template <typename Fn>
    void parallel_for(std::size_t count, std::size_t chunk_size, Fn&& fn) {
        if (count == 0) return;
        if (num_threads_ <= 1 || count <= chunk_size) {
            for (std::size_t i = 0; i < count; ++i) fn(i);
            return;
        }
        std::atomic<std::size_t> next{0};
        dispatch([&](std::size_t, std::size_t) {
            for (;;) {
                std::size_t start = next.fetch_add(chunk_size, std::memory_order_relaxed);
                if (start >= count) break;
                std::size_t end = (start + chunk_size < count) ? (start + chunk_size) : count;
                for (std::size_t i = start; i < end; ++i) {
                    fn(i);
                }
            }
        });
    }

private:
    void worker_loop(std::size_t tid) {
        std::uint64_t seen_epoch = 0;
        for (;;) {
            std::function<void(std::size_t, std::size_t)>* fn = nullptr;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_.wait(lk, [&] { return stop_ || epoch_ != seen_epoch; });
                if (stop_) return;
                seen_epoch = epoch_;
                fn = current_fn_;
            }
            (*fn)(tid, num_threads_);
            remaining_.fetch_sub(1, std::memory_order_release);
        }
    }

    std::size_t num_threads_{1};
    std::vector<std::thread> workers_;
    std::mutex mu_;
    std::condition_variable cv_;
    bool stop_{false};
    std::uint64_t epoch_{0};
    std::function<void(std::size_t, std::size_t)>* current_fn_{nullptr};
    alignas(CACHE_LINE_SIZE) std::atomic<std::size_t> remaining_{0};
};

} // namespace solana::conc
