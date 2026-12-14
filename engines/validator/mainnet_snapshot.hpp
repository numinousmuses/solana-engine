#pragma once
// ============================================================================
// engines/validator/mainnet_snapshot.hpp — Mainnet .tar.zst + AppendVec Codec
// ============================================================================
// TEACHING NOTE (Exact Agave/Firedancer Mainnet Snapshot Format):
// Official Solana mainnet snapshots are Zstandard-compressed POSIX `ustar`
// tarballs (`snapshot-<slot>-<hash>.tar.zst`) containing:
//   - `version`                  : ASCII `"1.2.0"`
//   - `snapshots/<slot>/<slot>`  : BankFields metadata (slot, bank_hash, poh_hash)
//   - `accounts/<slot>.<id>`     : 8-byte aligned Agave `AppendVec` files!
//
// Each account entry inside an Agave `AppendVec` (`accounts/<slot>.<id>`) is:
//   - `StoredMeta` (48B): write_version_obsolete(u64), data_len(u64), pubkey(32B)
//   - `AccountMeta` (49B + 7B pad): lamports(u64), rent_epoch(u64), owner(32B), executable(u8)
//   - `AccountHash` (32B): 32-byte account hash
//   - `data` (`data_len` bytes, padded to 8-byte boundary)
//
// On Linux (`libzstd-dev`), this writes and reads REAL Zstandard `.tar.zst`
// archives (`ZSTD_compress` / `ZSTD_decompress`), interoperating cleanly with
// standard `zstd -d | tar -tvf -` tools!
// ============================================================================

#include "accounts/accounts_db.hpp"
#include "primitives/types.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace solana::mainnet {

struct MainnetSnapshotMeta {
    Slot          slot{0};
    Hash          bank_hash{};
    Hash          poh_hash{};
    std::uint64_t account_count{0};
    bool          zstd_compressed{false};
};

// Export an `AccountsDb` fork into a real Agave-compatible `.tar.zst` snapshot
// (`version`, `snapshots/<slot>/<slot>`, `accounts/<slot>.0` AppendVec)!
[[nodiscard]] std::vector<std::uint8_t>
create_mainnet_tar_zst_snapshot(const accounts::AccountsDb& db,
                                ForkId fork_id,
                                Slot slot,
                                const Hash& bank_hash,
                                const Hash& poh_hash,
                                int zstd_level = 3);

// Stream-decompress a `.tar.zst` (or uncompressed `.tar`) Agave AppendVec
// snapshot directly into `AccountsDb` at `target_fork`!
[[nodiscard]] std::optional<MainnetSnapshotMeta>
restore_mainnet_tar_zst_snapshot(std::span<const std::uint8_t> archive_bytes,
                                 accounts::AccountsDb& db,
                                 ForkId target_fork);

} // namespace solana::mainnet
