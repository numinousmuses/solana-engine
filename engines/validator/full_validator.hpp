#pragma once
// ============================================================================
// engines/validator/full_validator.hpp — Complete Standalone Solana Validator
// ============================================================================
// TEACHING NOTE:
// `FullValidator` unifies ALL EIGHT high-performance core engines with the
// complete Solana validator protocol layers:
//   - CRDS Gossip peer discovery & vote propagation over UDP
//   - Stake-weighted Epoch Leader Schedule
//   - Tower BFT lockout voting, Ghost fork choice & >2/3 optimistic confirmation
//   - Persistent Blockstore + Turbine broadcast + Ed25519-signed UDP Shred Repair
//   - TCP Snapshot export & late-join node bootstrap
//   - QUIC TPU transaction ingress + HTTP/1.1 Solana JSON-RPC 2.0 server
// ============================================================================

#include "accounts/accounts_db.hpp"
#include "blockstore_repair.hpp"
#include "consensus.hpp"
#include "execution/execution_engine.hpp"
#include "gossip.hpp"
#include "leader_schedule.hpp"
#include "networking/networking_engine.hpp"
#include "production/production_engine.hpp"
#include "replay/replay_engine.hpp"
#include "rpc_server.hpp"
#include "shred/shred_engine.hpp"
#include "snapshot.hpp"
#include "validator.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace solana::validator {

struct FullValidatorConfig {
    crypto::Keypair             identity{};
    Hash                        genesis_bank_hash{};
    Hash                        genesis_poh_hash{};
    LeaderSchedule              leader_schedule{};
    std::uint16_t               gossip_port{0};
    std::uint16_t               tpu_port{0};
    std::uint16_t               tvu_port{0};
    std::uint16_t               repair_port{0};
    std::uint16_t               snapshot_port{0};
    std::uint16_t               rpc_port{0};
    std::size_t                 tower_max_lockout_history{MAINNET_MAX_LOCKOUT_HISTORY};
    std::uint64_t               ticks_per_slot{4};
    std::uint64_t               hashes_per_tick{1000};
    std::uint32_t               turbine_drop_percent{0}; // For testing lossy networks!
    bool                        allow_airdrop{true};
    bool                        verify_tx_sigs{true};
    bool                        loopback_only{true};
    std::string                 ledger_dir{}; // Optional persistent WAL directory
};

class FullValidator {
public:
    explicit FullValidator(FullValidatorConfig cfg);
    ~FullValidator();

    FullValidator(const FullValidator&) = delete;
    FullValidator& operator=(const FullValidator&) = delete;

    // Bind all network services (Gossip UDP, TPU UDP/QUIC, TVU UDP, Repair UDP,
    // Snapshot TCP, JSON-RPC HTTP).
    bool start();
    void stop();

    // Connect to cluster entrypoint (triggers CRDS PullRequest + self announcement).
    void connect_entrypoint(std::uint32_t ipv4, std::uint16_t gossip_port);

    // Late-join bootstrap: download a verified snapshot from a live peer over TCP,
    // restore `AccountsDb`, and advance tip/root/fork-choice to the snapshot slot!
    bool bootstrap_from_peer_snapshot(std::uint32_t peer_ipv4, std::uint16_t peer_snapshot_port);

    // Submit a signed wire transaction directly (also called by QUIC TPU & JSON-RPC!).
    std::optional<std::string> submit_wire_transaction(std::span<const std::uint8_t> wire_tx);

    // Pump all network sockets once (Gossip + Votes, TPU QUIC, TVU Turbine + Repair),
    // and replay any newly completed slots!
    std::size_t poll_and_process();

    // If this validator is the scheduled leader for `slot`, produce the block,
    // store in Blockstore, broadcast over Turbine UDP, vote via Tower BFT, and gossip vote!
    bool produce_slot_if_leader(Slot slot);

    // Explicitly request UDP Repair from peers for a missing slot `slot`.
    void request_repair_for_slot(Slot slot);

    // Accessors for inspection, RPC, and cluster tests
    accounts::AccountsDb& db() noexcept              { return db_; }
    exec::ProgramCache&   programs() noexcept        { return programs_; }
    Blockstore&           blockstore() noexcept      { return blockstore_; }
    const ForkChoice&     fork_choice() const noexcept { return fork_choice_; }
    const TowerBft&       tower() const noexcept     { return tower_; }
    const GossipService&  gossip() const noexcept    { return gossip_; }
    ContactInfo           contact_info() const noexcept { return gossip_.self_info(); }
    const Pubkey&         pubkey() const noexcept    { return cfg_.identity.pubkey; }
    std::uint16_t         rpc_port() const noexcept  { return rpc_.bound_port(); }
    std::uint16_t         snapshot_port() const noexcept { return snap_server_.bound_port(); }
    std::uint16_t         tpu_port() const noexcept  { return tpu_sock_.local_port(); }
    Slot                  tip_slot() const noexcept;
    Slot                  root_slot() const noexcept;
    Hash                  tip_bank_hash() const noexcept;
    Hash                  tip_poh_hash() const noexcept;
    ForkId                tip_fork_id() const noexcept;
    std::optional<Hash>   bank_hash_at(Slot slot) const;

private:
    void cast_and_broadcast_vote_locked(Slot slot, const Hash& bank_hash);
    bool try_replay_slot_locked(Slot slot);

    FullValidatorConfig      cfg_;
    accounts::AccountsDb     db_;
    exec::ProgramCache       programs_;
    prod::BlockProducer      producer_;
    replay::ReplayEngine     replayer_;
    shred::Shredder          shredder_;
    shred::ShredAssembler    assembler_;
    Blockstore               blockstore_;
    TowerBft                 tower_;
    ForkChoice               fork_choice_;

    GossipService            gossip_;
    RepairAndTurbineService  repair_turbine_;
    net::UdpBatchSocket      tpu_sock_;
    net::QuicEngine          quic_;
    net::PacketPool<1024>    tpu_pool_;
    SnapshotServer           snap_server_;
    JsonRpcServer            rpc_;

    mutable std::mutex                      state_mu_;
    std::vector<proto::Transaction>         mempool_;
    SlotCommitment                          tip_{};
    std::unordered_map<Slot, SlotCommitment> slots_;

    // Tracking in-flight received shreds per slot until all FEC sets complete
    struct PendingSlot {
        std::size_t                expected_block_bytes{0};
        std::vector<std::uint32_t> completed_fecs;
        std::vector<shred::ShredPacket> raw_shreds;
        bool                       replayed{false};
    };
    std::unordered_map<Slot, PendingSlot> pending_slots_;
    bool running_{false};
};

} // namespace solana::validator
