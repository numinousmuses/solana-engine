#pragma once
// ============================================================================
// engines/validator/gossip.hpp — Cluster Gossip CRDS Protocol Over Real UDP
// ============================================================================
// TEACHING NOTE (How Solana Validators Discover Peers & Propagate Votes):
// Solana's Gossip layer maintains a **CRDS (Cluster Replicated Data Store)** —
// an eventually consistent, Ed25519-authenticated key-value store replicated
// across all nodes over UDP:
//   - `ContactInfo`: announces a validator's identity pubkey and its 6 network
//     endpoints (Gossip, TPU, TVU/Turbine, Repair, Snapshot TCP, JSON-RPC).
//   - `VoteRecord`: gossips Tower BFT votes rapidly across the cluster so
//     optimistic confirmation (>2/3 stake) completes within ~1 RTT!
//   - `PullRequest`: allows any new validator joining via an `--entrypoint` to
//     pull the full live cluster ContactInfo table immediately.
//
// Security invariant: EVERY ContactInfo and VoteRecord is Ed25519-signed by
// its originator; forged or stale (older wallclock) records are dropped.
// ============================================================================

#include "consensus.hpp"
#include "cryptography/ed25519.hpp"
#include "primitives/types.hpp"

#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <span>
#include <unordered_map>
#include <vector>

namespace solana::validator {

struct ContactInfo {
    Pubkey        identity{};
    std::uint32_t ipv4{0x7F000001U}; // Host byte order (default 127.0.0.1)
    std::uint16_t gossip_port{0};
    std::uint16_t tpu_port{0};
    std::uint16_t tvu_port{0};
    std::uint16_t repair_port{0};
    std::uint16_t snapshot_port{0};
    std::uint16_t rpc_port{0};
    std::uint16_t shred_version{1};
    std::uint64_t wallclock_ms{0};
    Signature     signature{};

    static constexpr std::size_t kWireSize = 32 + 4 + 14 + 8 + 64; // 122 bytes

    void sign(const crypto::Keypair& kp) noexcept;
    [[nodiscard]] bool verify() const noexcept;
    void serialize(std::uint8_t out[kWireSize]) const noexcept;
    [[nodiscard]] static std::optional<ContactInfo> deserialize(std::span<const std::uint8_t> in) noexcept;
};

enum class GossipMsgType : std::uint8_t {
    PushContactInfo = 1,
    PushVote        = 2,
    PullRequest     = 3,
};

class GossipService {
public:
    GossipService(const crypto::Keypair& identity, ContactInfo self_info);
    ~GossipService();

    GossipService(const GossipService&) = delete;
    GossipService& operator=(const GossipService&) = delete;

    // Bind real non-blocking UDP gossip socket.
    bool start(std::uint16_t port = 0, bool loopback_only = true);
    void stop();

    // Update advertised TPU/TVU/Repair/Snapshot/RPC ports (e.g., after ephemeral port binding).
    void set_endpoints(std::uint16_t tpu_port, std::uint16_t tvu_port,
                       std::uint16_t repair_port, std::uint16_t snapshot_port,
                       std::uint16_t rpc_port);

    [[nodiscard]] std::uint16_t bound_port() const noexcept { return self_info_.gossip_port; }
    [[nodiscard]] ContactInfo   self_info() const noexcept;

    // Seed bootstrap entrypoint peer (e.g., 127.0.0.1:8001) and send PullRequest + self ContactInfo!
    void add_entrypoint(std::uint32_t ipv4, std::uint16_t gossip_port);

    // Broadcast our signed ContactInfo to all known peers + entrypoints.
    void broadcast_self();

    // Broadcast a signed Tower BFT VoteRecord to all known peers!
    void broadcast_vote(const VoteRecord& vote);

    // Drain incoming UDP gossip packets, verify Ed25519 signatures, update CRDS,
    // respond to PullRequests, and invoke `on_vote(VoteRecord)` for verified votes!
    std::size_t poll_once(const std::function<void(const VoteRecord&)>& on_vote);

    [[nodiscard]] std::vector<ContactInfo> peers() const;
    [[nodiscard]] std::optional<ContactInfo> lookup_peer(const Pubkey& id) const;
    [[nodiscard]] std::size_t peer_count() const;

private:
    void send_raw(std::uint32_t ipv4, std::uint16_t port, std::span<const std::uint8_t> buf) noexcept;
    bool upsert_contact_locked(const ContactInfo& ci);

    crypto::Keypair                                     identity_;
    mutable std::mutex                                  mu_;
    ContactInfo                                         self_info_;
    int                                                 fd_{-1};
    std::vector<std::pair<std::uint32_t, std::uint16_t>> entrypoints_;
    std::unordered_map<Pubkey, ContactInfo, PubkeyHash> crds_contacts_;
};

} // namespace solana::validator
