#pragma once
// ============================================================================
// engines/validator/snapshot.hpp — Snapshot Creation, Verification & TCP Sync
// ============================================================================
// TEACHING NOTE (How New Solana Validators Join Without Replaying From Genesis):
// Replaying 300+ million historical slots from slot 0 would take months.
// Instead, validators periodically export a **Snapshot** of their rooted
// `AccountsDb` state at a finalized slot `S` along with `(S, bank_hash, poh_hash)`
// and a SHA-256 integrity checksum. A newly joining validator downloads this
// snapshot over TCP, loads it into its local `AccountsDb`, and then uses
// UDP Shred Repair to catch up the remaining handful of slots to the live tip!
// ============================================================================

#include "accounts/accounts_db.hpp"
#include "primitives/types.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <vector>

namespace solana::validator {

struct SnapshotMeta {
    Slot          slot{0};
    Hash          bank_hash{};
    Hash          poh_hash{};
    std::uint64_t num_accounts{0};
    Hash          archive_sha256{};
};

// Serialize every live account on `fork` + metadata + SHA-256 trailer into a binary archive.
[[nodiscard]] std::vector<std::uint8_t>
create_snapshot_archive(const accounts::AccountsDb& db,
                        ForkId fork,
                        Slot slot,
                        const Hash& bank_hash,
                        const Hash& poh_hash);

// Verify SHA-256 checksum & restore all accounts into `db` at `target_fork`.
[[nodiscard]] std::optional<SnapshotMeta>
restore_snapshot_archive(std::span<const std::uint8_t> archive,
                         accounts::AccountsDb& db,
                         ForkId target_fork);

bool save_snapshot_file(const std::string& path, std::span<const std::uint8_t> archive);
[[nodiscard]] std::optional<std::vector<std::uint8_t>> load_snapshot_file(const std::string& path);

// ----------------------------------------------------------------------------
// SnapshotServer & TCP Client: Real TCP Snapshot Distribution Between Nodes!
// Wire protocol: [8B length_le64][length bytes of snapshot archive]
// ----------------------------------------------------------------------------
class SnapshotServer {
public:
    SnapshotServer() = default;
    ~SnapshotServer();

    SnapshotServer(const SnapshotServer&) = delete;
    SnapshotServer& operator=(const SnapshotServer&) = delete;

    // Starts a background TCP listener that calls `provider()` on each peer download!
    bool start(std::uint16_t port,
               std::function<std::vector<std::uint8_t>()> provider,
               bool loopback_only = true);
    void stop();

    [[nodiscard]] std::uint16_t bound_port() const noexcept { return port_; }

private:
    void accept_loop();

    int                                        listen_fd_{-1};
    std::uint16_t                              port_{0};
    std::atomic<bool>                          running_{false};
    std::function<std::vector<std::uint8_t>()> provider_;
    std::thread                                thread_;
};

// Download a full snapshot archive over TCP from `(ipv4_host_order, port)`!
[[nodiscard]] std::optional<std::vector<std::uint8_t>>
fetch_snapshot_tcp(std::uint32_t ipv4, std::uint16_t port);

} // namespace solana::validator
