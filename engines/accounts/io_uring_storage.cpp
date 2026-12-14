// ============================================================================
// engines/accounts/io_uring_storage.cpp — Linux io_uring Async NVMe & MMap Tier
// ============================================================================

#include "io_uring_storage.hpp"

#include <algorithm>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__linux__) && __has_include(<liburing.h>)
#define SOLANA_HAS_LIBURING 1
#include <liburing.h>
#else
#define SOLANA_HAS_LIBURING 0
#endif

namespace solana::accounts {

namespace {

inline void encode_record(const DiskWriteBatchItem& it, std::vector<std::uint8_t>& dst) {
    const std::size_t total = 100 + it.data.size();
    const std::size_t base  = dst.size();
    dst.resize(base + total);
    std::uint8_t* p = dst.data() + base;
    store_le32(p + 0,  0x53414354U);
    std::memcpy(p + 4, it.key.data(), 32);
    store_le64(p + 36, it.slot);
    store_le64(p + 44, it.lamports);
    std::memcpy(p + 52, it.owner.data(), 32);
    store_le64(p + 84, it.rent_epoch);
    store_le32(p + 92, static_cast<std::uint32_t>(it.data.size()));
    store_le32(p + 96, it.executable ? 1U : 0U);
    if (!it.data.empty()) std::memcpy(p + 100, it.data.data(), it.data.size());
}

inline std::optional<Account> decode_record(std::span<const std::uint8_t> raw) {
    if (raw.size() < 100) return std::nullopt;
    if (load_le32(raw.data() + 0) != 0x53414354U) return std::nullopt;
    const std::uint32_t dlen = load_le32(raw.data() + 92);
    if (100ULL + dlen > raw.size()) return std::nullopt;
    Account acc;
    acc.lamports   = load_le64(raw.data() + 44);
    std::memcpy(acc.owner.data(), raw.data() + 52, 32);
    acc.rent_epoch = load_le64(raw.data() + 84);
    acc.executable = (load_le32(raw.data() + 96) != 0);
    acc.data.assign(raw.data() + 100, raw.data() + 100 + dlen);
    return acc;
}

} // namespace

IoUringAccountTier::IoUringAccountTier(std::uint32_t queue_depth)
    : queue_depth_(std::max<std::uint32_t>(16, queue_depth)) {}

IoUringAccountTier::~IoUringAccountTier() {
    close();
}

bool IoUringAccountTier::open(const std::string& path, std::size_t initial_reserve_bytes) {
    close();
    fd_ = ::open(path.c_str(), O_RDWR | O_CREAT, 0600);
    if (fd_ < 0) return false;

    struct stat st{};
    if (::fstat(fd_, &st) != 0) { close(); return false; }
    file_capacity_ = static_cast<std::size_t>(st.st_size);
    write_offset_  = 0;

    if (file_capacity_ < initial_reserve_bytes) {
        if (::ftruncate(fd_, static_cast<off_t>(initial_reserve_bytes)) != 0) {
            close();
            return false;
        }
        file_capacity_ = initial_reserve_bytes;
    }

#if SOLANA_HAS_LIBURING
    auto* ring = new ::io_uring{};
    if (::io_uring_queue_init(queue_depth_, ring, 0) == 0) {
        uring_state_  = ring;
        uring_active_ = true;
    } else {
        delete ring;
        uring_state_  = nullptr;
        uring_active_ = false;
    }
#endif

    (void)remap_ro();
    return true;
}

bool IoUringAccountTier::remap_ro() {
    if (mmap_ro_ && mmap_ro_ != MAP_FAILED) {
        ::munmap(mmap_ro_, mmap_len_);
        mmap_ro_  = nullptr;
        mmap_len_ = 0;
    }
    if (fd_ < 0 || file_capacity_ == 0) return false;
    void* p = ::mmap(nullptr, file_capacity_, PROT_READ, MAP_SHARED, fd_, 0);
    if (p == MAP_FAILED) return false;
    ::madvise(p, file_capacity_, MADV_RANDOM);
    mmap_ro_  = p;
    mmap_len_ = file_capacity_;
    return true;
}

void IoUringAccountTier::close() {
    if (mmap_ro_ && mmap_ro_ != MAP_FAILED) {
        ::munmap(mmap_ro_, mmap_len_);
        mmap_ro_  = nullptr;
        mmap_len_ = 0;
    }
#if SOLANA_HAS_LIBURING
    if (uring_state_) {
        auto* ring = static_cast<::io_uring*>(uring_state_);
        ::io_uring_queue_exit(ring);
        delete ring;
        uring_state_  = nullptr;
        uring_active_ = false;
    }
#endif
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

std::vector<DiskAccountLoc>
IoUringAccountTier::write_batch(std::span<const DiskWriteBatchItem> items) {
    std::vector<DiskAccountLoc> locs;
    if (fd_ < 0 || items.empty()) return locs;
    locs.reserve(items.size());

    // Pack all records into one contiguous slab (1 zero-copy staging buffer)
    std::vector<std::uint8_t> slab;
    slab.reserve(items.size() * 256);
    std::vector<std::size_t> slab_offsets;
    slab_offsets.reserve(items.size());

    std::uint64_t cur_file_off = write_offset_;
    for (const auto& it : items) {
        slab_offsets.push_back(slab.size());
        encode_record(it, slab);
        const std::uint32_t rlen = static_cast<std::uint32_t>(slab.size() - slab_offsets.back());
        locs.push_back(DiskAccountLoc{cur_file_off, rlen, it.slot});
        cur_file_off += rlen;
    }

    if (cur_file_off > file_capacity_) {
        std::size_t new_cap = std::max<std::size_t>(file_capacity_ * 2, cur_file_off + 4096);
        if (::ftruncate(fd_, static_cast<off_t>(new_cap)) == 0) {
            file_capacity_ = new_cap;
            (void)remap_ro();
        }
    }

#if SOLANA_HAS_LIBURING
    if (uring_active_) {
        auto* ring = static_cast<::io_uring*>(uring_state_);
        std::size_t idx = 0;
        while (idx < items.size()) {
            const std::size_t chunk = std::min<std::size_t>(items.size() - idx, queue_depth_);
            for (std::size_t k = 0; k < chunk; ++k) {
                ::io_uring_sqe* sqe = ::io_uring_get_sqe(ring);
                const auto& loc = locs[idx + k];
                ::io_uring_prep_write(sqe, fd_,
                                      slab.data() + slab_offsets[idx + k],
                                      loc.record_bytes,
                                      loc.file_offset);
                ::io_uring_sqe_set_data64(sqe, idx + k);
            }
            ::io_uring_submit_and_wait(ring, static_cast<unsigned>(chunk));
            for (std::size_t k = 0; k < chunk; ++k) {
                ::io_uring_cqe* cqe = nullptr;
                if (::io_uring_wait_cqe(ring, &cqe) == 0 && cqe) {
                    ::io_uring_cqe_seen(ring, cqe);
                }
            }
            idx += chunk;
        }
        write_offset_ = cur_file_off;
        return locs;
    }
#endif

    // Portable single-syscall contiguous pwrite fallback
    (void)::pwrite(fd_, slab.data(), slab.size(), static_cast<off_t>(write_offset_));
    write_offset_ = cur_file_off;
    return locs;
}

std::vector<std::optional<Account>>
IoUringAccountTier::read_batch(std::span<const DiskAccountLoc> locs) {
    std::vector<std::optional<Account>> out(locs.size());
    if (fd_ < 0 || locs.empty()) return out;

    std::vector<std::vector<std::uint8_t>> bufs(locs.size());
    for (std::size_t i = 0; i < locs.size(); ++i) {
        bufs[i].resize(locs[i].record_bytes);
    }

#if SOLANA_HAS_LIBURING
    if (uring_active_) {
        auto* ring = static_cast<::io_uring*>(uring_state_);
        std::size_t idx = 0;
        while (idx < locs.size()) {
            const std::size_t chunk = std::min<std::size_t>(locs.size() - idx, queue_depth_);
            for (std::size_t k = 0; k < chunk; ++k) {
                ::io_uring_sqe* sqe = ::io_uring_get_sqe(ring);
                const auto& loc = locs[idx + k];
                ::io_uring_prep_read(sqe, fd_, bufs[idx + k].data(), loc.record_bytes, loc.file_offset);
                ::io_uring_sqe_set_data64(sqe, idx + k);
            }
            ::io_uring_submit_and_wait(ring, static_cast<unsigned>(chunk));
            for (std::size_t k = 0; k < chunk; ++k) {
                ::io_uring_cqe* cqe = nullptr;
                if (::io_uring_wait_cqe(ring, &cqe) == 0 && cqe) {
                    const std::size_t i = static_cast<std::size_t>(::io_uring_cqe_get_data64(cqe));
                    if (cqe->res == static_cast<int>(locs[i].record_bytes)) {
                        out[i] = decode_record(bufs[i]);
                    }
                    ::io_uring_cqe_seen(ring, cqe);
                }
            }
            idx += chunk;
        }
        return out;
    }
#endif

    for (std::size_t i = 0; i < locs.size(); ++i) {
        ssize_t n = ::pread(fd_, bufs[i].data(), locs[i].record_bytes,
                            static_cast<off_t>(locs[i].file_offset));
        if (n == static_cast<ssize_t>(locs[i].record_bytes)) {
            out[i] = decode_record(bufs[i]);
        }
    }
    return out;
}

std::optional<Account> IoUringAccountTier::read_mmap(const DiskAccountLoc& loc) const {
    if (!mmap_ro_ || loc.file_offset + loc.record_bytes > mmap_len_) return std::nullopt;
    const auto* base = static_cast<const std::uint8_t*>(mmap_ro_) + loc.file_offset;
    return decode_record({base, loc.record_bytes});
}

bool IoUringAccountTier::sync() {
    if (fd_ < 0) return false;
#if SOLANA_HAS_LIBURING
    if (uring_active_) {
        auto* ring = static_cast<::io_uring*>(uring_state_);
        ::io_uring_sqe* sqe = ::io_uring_get_sqe(ring);
        ::io_uring_prep_fsync(sqe, fd_, IORING_FSYNC_DATASYNC);
        ::io_uring_submit_and_wait(ring, 1);
        ::io_uring_cqe* cqe = nullptr;
        bool ok = false;
        if (::io_uring_wait_cqe(ring, &cqe) == 0 && cqe) {
            ok = (cqe->res == 0);
            ::io_uring_cqe_seen(ring, cqe);
        }
        return ok;
    }
#endif
    return ::fsync(fd_) == 0;
}

} // namespace solana::accounts
