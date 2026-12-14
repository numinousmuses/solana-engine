#pragma once
// ============================================================================
// engines/validator/validator.hpp — End-to-End Integrated Solana Validator Node
// ============================================================================
// TEACHING NOTE:
// This module integrates ALL EIGHT independently verified engines into a real,
// functioning Solana Leader + Follower Validator pipeline:
//
//   Client QUIC Stream -> [Networking] -> Zero-Copy Parse & SigVerify
//     -> [Production + Scheduler + Execution + sBPF ARM64 JIT + Accounts DB]
//     -> Hardware SHA-256 PoH -> [Shredder: NEON Additive FFT RS + Merkle]
//     -> Real UDP Lossy Broadcast (35% packet loss!)
//     -> Follower [Networking] -> [ShredAssembler: Merkle + RS Recovery]
//     -> [Replay: Parallel PoH + Parallel DAG Execution + Accounts DB]
//     -> Bit-Exact Consensus Bank Hash + Fork Vote / Root Finalization!
//
// Note: Honest engineering boundary (documented in LIMITATIONS.md):
// This validator implements the complete local execution, PoH, shred/FEC,
// QUIC/UDP ingress, replay, and local Tower-style fork voting pipeline.
// Wide-area gossip discovery, snapshot streaming over HTTP, and mainnet
// vote-program staking consensus are cleanly extensible on these interfaces.
// ============================================================================

#include "accounts/accounts_db.hpp"
#include "execution/execution_engine.hpp"
#include "networking/networking_engine.hpp"
#include "production/production_engine.hpp"
#include "replay/replay_engine.hpp"
#include "shred/shred_engine.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <unordered_map>
#include <vector>

namespace solana::validator {

// Compact binary codec for serializing/deserializing `replay::Block` into Shred payloads!
[[nodiscard]] std::vector<std::uint8_t> serialize_block(const replay::Block& blk);
[[nodiscard]] std::optional<replay::Block> deserialize_block(std::span<const std::uint8_t> bytes);

struct SlotCommitment {
    Slot   slot{0};
    ForkId fork_id{0};
    Hash   bank_hash{};
    Hash   poh_hash{};
    bool   rooted{false};
};

// ----------------------------------------------------------------------------
// ValidatorNode: Full integrated node capable of acting as Leader OR Follower!
// ----------------------------------------------------------------------------
class ValidatorNode {
public:
    ValidatorNode(const crypto::Keypair& identity,
                  const Hash& genesis_bank_hash,
                  const Hash& genesis_poh_hash);

    accounts::AccountsDb& db() noexcept       { return db_; }
    exec::ProgramCache&   programs() noexcept { return programs_; }
    const Pubkey&         pubkey() const noexcept { return identity_.pubkey; }

    // 1. Ingest a batch of raw QUIC packets carrying serialized Solana transactions!
    //    Returns count of structurally valid, signature-verified txs admitted to mempool.
    std::size_t ingest_quic_packets(std::span<const std::vector<std::uint8_t>> quic_packets,
                                    bool verify_sigs = true);

    // 2. Leader role: produce next slot from mempool, shred it into 32+32 Merkle FEC shreds!
    struct LeaderSlotOutput {
        prod::ProducedBlock             produced;
        std::vector<shred::ShredPacket> shreds;
        std::size_t                     serialized_block_bytes{0};
    };
    LeaderSlotOutput produce_and_shred_slot(Slot slot, const prod::ProducerConfig& cfg = {});

    // 3. Follower role: ingest shreds (possibly lossy / out-of-order), recover block,
    //    replay in parallel, verify PoH + compute consensus bank_hash!
    std::optional<replay::ReplayResult>
    receive_shreds_and_replay(Slot slot,
                              std::span<const shred::ShredPacket> shreds,
                              const Pubkey& leader_pk,
                              std::size_t expected_block_bytes,
                              bool verify_shred_sigs = true);

    // 4. Tower-style fork finalization: root a confirmed slot in AccountsDb!
    bool finalize_root(Slot slot);

    [[nodiscard]] const SlotCommitment& tip() const noexcept { return tip_; }
    [[nodiscard]] std::size_t mempool_size() const noexcept  { return mempool_.size(); }

private:
    crypto::Keypair               identity_;
    accounts::AccountsDb          db_;
    exec::ProgramCache            programs_;
    prod::BlockProducer           producer_;
    replay::ReplayEngine          replayer_;
    shred::Shredder               shredder_;
    shred::ShredAssembler         assembler_;
    net::QuicEngine               quic_;

    std::vector<proto::Transaction>          mempool_;
    SlotCommitment                           tip_{};
    std::unordered_map<Slot, SlotCommitment> slot_forks_;
};

} // namespace solana::validator
