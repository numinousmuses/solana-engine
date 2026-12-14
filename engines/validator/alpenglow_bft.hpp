#pragma once
// ============================================================================
// engines/validator/alpenglow_bft.hpp — Alpenglow / Votor (SIMD-0326) Consensus
// ============================================================================
// TEACHING NOTE (Next-Gen Sub-150ms Single-Round Finality for Solana & SVM L1):
// Classic Tower BFT takes 31 sequential slot confirmations (~12.8 seconds!) to
// reach deterministic finality. Solana's **Alpenglow (Votor)** consensus
// collapses finality into **1 network round-trip (~100–150 ms!)**:
//   - **Fast-Path Finality (1 Round)**:
//     If `>= 80%` of active stake signs a `NotarizeVote(slot, block_hash)`,
//     the block achieves **instant deterministic finality** in ONE round!
//   - **Fallback Finality (2 Rounds)**:
//     If `>= 60%` (but `< 80%`) of active stake signs `NotarizeVote`, the node
//     emits a `NotarizationCertificate` and votes `FinalizeVote(slot)`; once
//     `>= 60%` of active stake signs `FinalizeVote`, the block is **finalized**!
//   - **Skip Certificate**:
//     If a leader times out and `>= 60%` of stake signs `SkipVote(slot)`, a
//     `SkipCertificate` advances the cluster safely without stalling!
//   - **Safety Invariant (Quorum Intersection)**:
//     Because `80% + 60% - 100% = 40% > 20%` (Byzantine threshold `f < 20%`),
//     a fast-finalized block and a conflicting skip/notarization certificate can
//     NEVER both exist under `< 20%` adversarial stake!
// ============================================================================

#include "cryptography/ed25519.hpp"
#include "leader_schedule.hpp"
#include "primitives/types.hpp"

#include <cstdint>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace solana::validator {

enum class VotorVoteKind : std::uint8_t {
    Notarize = 1,
    Finalize = 2,
    Skip     = 3,
};

struct VotorVote {
    VotorVoteKind kind{VotorVoteKind::Notarize};
    Slot          slot{0};
    Hash          block_hash{}; // Zero for Skip votes
    Pubkey        voter{};
    Signature     signature{};

    [[nodiscard]] static VotorVote create_signed(const crypto::Keypair& kp,
                                                 VotorVoteKind kind,
                                                 Slot slot,
                                                 const Hash& block_hash) noexcept;
    [[nodiscard]] bool verify() const noexcept;
};

enum class FinalityPath : std::uint8_t {
    None            = 0,
    FastOneRound80  = 1, // >= 80% Notarize -> instant 1-round finality!
    SlowTwoRound60  = 2, // >= 60% Notarize + >= 60% Finalize -> 2-round finality!
    Skipped60       = 3, // >= 60% Skip -> slot safely skipped!
};

struct SlotCertificate {
    Slot         slot{0};
    Hash         block_hash{};
    FinalityPath path{FinalityPath::None};
    std::uint64_t notarize_stake{0};
    std::uint64_t finalize_stake{0};
    std::uint64_t skip_stake{0};
    std::size_t   signer_count{0};
};

class AlpenglowVotor {
public:
    explicit AlpenglowVotor(const LeaderSchedule& schedule);

    // Process an incoming Ed25519-signed Votor vote.
    // Rejects invalid signatures, non-staked voters, and equivocators (conflicting
    // Notarize hashes on the same slot!).
    bool process_vote(const VotorVote& vote);

    [[nodiscard]] bool is_notarized(Slot slot, const Hash& block_hash) const;
    [[nodiscard]] bool is_finalized(Slot slot) const;
    [[nodiscard]] bool is_skipped(Slot slot) const;
    [[nodiscard]] Slot highest_finalized_slot() const;
    [[nodiscard]] std::optional<SlotCertificate> certificate_for(Slot slot) const;
    [[nodiscard]] std::size_t equivocator_count() const;

private:
    struct HashKey {
        Slot slot;
        Hash hash;
        bool operator==(const HashKey& o) const noexcept { return slot == o.slot && hash == o.hash; }
    };
    struct HashKeyHash {
        std::size_t operator()(const HashKey& k) const noexcept {
            return static_cast<std::size_t>(wymix64(k.hash.fast_hash(), k.slot));
        }
    };
    struct VoterSlotKey {
        Pubkey voter;
        Slot   slot;
        bool operator==(const VoterSlotKey& o) const noexcept { return slot == o.slot && voter == o.voter; }
    };
    struct VoterSlotHash {
        std::size_t operator()(const VoterSlotKey& k) const noexcept {
            return static_cast<std::size_t>(wymix64(k.voter.fast_hash(), k.slot));
        }
    };

    mutable std::mutex                                           mu_;
    LeaderSchedule                                               schedule_;
    std::unordered_map<VoterSlotKey, Hash, VoterSlotHash>        notarize_seen_;
    std::unordered_set<Pubkey, PubkeyHash>                       equivocators_;
    std::unordered_map<HashKey, std::unordered_set<Pubkey, PubkeyHash>, HashKeyHash> notarize_voters_;
    std::unordered_map<HashKey, std::unordered_set<Pubkey, PubkeyHash>, HashKeyHash> finalize_voters_;
    std::unordered_map<Slot,    std::unordered_set<Pubkey, PubkeyHash>>              skip_voters_;
    std::unordered_map<Slot, SlotCertificate>                    certs_;
    Slot                                                         highest_finalized_{0};
};

} // namespace solana::validator
