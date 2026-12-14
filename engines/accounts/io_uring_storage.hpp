#pragma once
// ============================================================================
// engines/accounts/io_uring_storage.hpp — Linux io_uring Async NVMe & MMap Tier
// ============================================================================
// TEACHING NOTE (Scaling Solana Accounts DB to 500M+ Accounts / >500 GiB NVMe):
// Mainnet Solana holds hundreds of millions of accounts (~300–500 GiB on disk).
// Relying on synchronous `pwrite()`/`pread()` stalls execution threads on kernel
// syscalls and page faults.
//
// `IoUringAccountTier` implements a two-layer storage backend:
//   1. **Batched Linux `io_uring` Async I/O Ring** (`#ifdef __linux__`):
//      Submits up to 256 account reads or writes in a SINGLE `io_uring_enter`
//      syscall via shared kernel/user SQE/CQE ring buffers (zero syscall per
//      op!). Falls back cleanly to batched `pread`/`pwrite` on non-Linux hosts.
//   2. **Sparse `mmap` Cold AppendVec Store**:
//      Maps large fixed-capacity append-only account storage files directly
//      into virtual address space (`MAP_SHARED` + `MADV_RANDOM`), enabling
//      O(1) zero-copy cold lookups without consuming RAM for untouched pages!
// ============================================================================

#include "accounts_db.hpp"
#include "primitives/types.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace solana::accounts {

struct DiskAccountLoc {
    std::uint64_t file_offset{0};
    std::uint32_t record_bytes{0};
    Slot          slot{0};
};

struct DiskWriteBatchItem {
    Pubkey        key{};
    Slot          slot{0};
    Lamports      lamports{0};
    Pubkey        owner{};
    bool          executable{false};
    Epoch         rent_epoch{0};
    std::span<const std::uint8_t> data{};
};

class IoUringAccountTier {
public:
    explicit IoUringAccountTier(std::uint32_t queue_depth = 256);
    ~IoUringAccountTier();

    IoUringAccountTier(const IoUringAccountTier&) = delete;
    IoUringAccountTier& operator=(const IoUringAccountTier&) = delete;

    // Open or create an AppendVec-style flat account file on disk.
    bool open(const std::string& path, std::size_t initial_reserve_bytes = 16ULL * 1024 * 1024);
    void close();

    [[nodiscard]] bool is_open() const noexcept { return fd_ >= 0; }
    [[nodiscard]] bool using_io_uring() const noexcept { return uring_active_; }
    [[nodiscard]] std::uint64_t bytes_written() const noexcept { return write_offset_; }

    // Submit a batch of account writes asynchronously in ONE io_uring_submit_and_wait()!
    // Returns the exact DiskAccountLoc (file_offset, record_bytes) for each item.
    std::vector<DiskAccountLoc> write_batch(std::span<const DiskWriteBatchItem> items);

    // Submit a batch of random account reads asynchronously in ONE io_uring_submit_and_wait()!
    std::vector<std::optional<Account>> read_batch(std::span<const DiskAccountLoc> locs);

    // Zero-copy mmap cold lookup (maps file read-only on demand for multi-hundred-GB sets).
    [[nodiscard]] std::optional<Account> read_mmap(const DiskAccountLoc& loc) const;

    // Flush OS page cache to durable storage (`fdatasync` / `IORING_OP_FSYNC`).
    bool sync();

private:
    static constexpr std::uint32_t kRecMagic = 0x53414354U; // "SACT"
    static constexpr std::size_t   kRecHdrSize = 4 + 32 + 8 + 8 + 32 + 8 + 4 + 4; // 100 bytes

    bool remap_ro();

    int           fd_{-1};
    [[maybe_unused]] std::uint32_t queue_depth_{256};
    bool          uring_active_{false};
    [[maybe_unused]] void* uring_state_{nullptr}; // Opaque `io_uring*` on Linux
    std::uint64_t write_offset_{0};
    std::size_t   file_capacity_{0};
    void*         mmap_ro_{nullptr};
    std::size_t   mmap_len_{0};
};

} // namespace solana::accounts
