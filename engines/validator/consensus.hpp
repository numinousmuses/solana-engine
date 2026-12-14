#pragma once
// ============================================================================
// engines/validator/consensus.hpp — Tower BFT, Signed Votes & Ghost Fork Choice
// ============================================================================
// TEACHING NOTE (How Solana Reaches Asynchronous BFT Finality):
// Solana's consensus combines two tightly linked mechanisms:
//   1. **Tower BFT (`TowerBft`)**:
//      Each validator maintains a local stack of voted slots (`Lockout` entries).
//      Every time a validator votes on a descendant slot `s`, its prior votes
//      gain +1 confirmation count (`c`), DOUBLING their lockout horizon (`2^c`
//      slots!). A validator is cryptographically forbidden from switching to a
//      competing fork while any locked-out ancestor on its tower has not expired.
//      Once a vote reaches depth `MAX_LOCKOUT_HISTORY` (31 on mainnet -> 2^31
//      slots lockout!), it is popped off the bottom as a **FINALIZED ROOT**!
//   2. **Stake-Weighted Heaviest-Subtree Fork Choice (`ForkChoice`)**:
//      Validators broadcast Ed25519-signed `VoteRecord`s over gossip/TPU.
//      Every node verifies incoming votes, rejects equivocating double-votes
//      (same voter, same slot, two different bank hashes!), computes cumulative
//      subtree stake weight for every fork, tracks **Optimistic Confirmation**
//      (>2/3 supermajority stake!), and selects the heaviest valid fork as tip.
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

inline constexpr std::size_t MAINNET_MAX_LOCKOUT_HISTORY = 31;

struct Lockout {
    Slot          slot{0};
    std::uint32_t confirmation_count{1};

    [[nodiscard]] std::uint64_t lockout_slots() const noexcept {
        return (confirmation_count >= 63) ? ~0ULL : (1ULL << confirmation_count);
    }
    [[nodiscard]] Slot expiration_slot() const noexcept {
        std::uint64_t l = lockout_slots();
        return (slot > (~0ULL - l)) ? ~0ULL : (slot + l);
    }
};

// Wire-serializable, Ed25519-signed Validator Vote Record (144 bytes fixed!)
struct VoteRecord {
    Pubkey        voter{};
    Slot          slot{0};
    Hash          bank_hash{};
    std::uint64_t timestamp_ms{0};
    Signature     signature{};

    static constexpr std::size_t kWireSize = 32 + 8 + 32 + 8 + 64; // 144 bytes

    [[nodiscard]] static VoteRecord create_signed(const crypto::Keypair& kp,
                                                  Slot slot,
                                                  const Hash& bank_hash,
                                                  std::uint64_t timestamp_ms = 0) noexcept;

    [[nodiscard]] bool verify() const noexcept;
    void serialize(std::uint8_t out[kWireSize]) const noexcept;
    [[nodiscard]] static std::optional<VoteRecord> deserialize(std::span<const std::uint8_t> in) noexcept;
};

// ----------------------------------------------------------------------------
// TowerBft: Local Validator Lockout Tower & Root Finalization State Machine
// ----------------------------------------------------------------------------
class TowerBft {
public:
    explicit TowerBft(std::size_t max_lockout_history = MAINNET_MAX_LOCKOUT_HISTORY) noexcept
        : max_lockout_history_(max_lockout_history) {}

    // Returns true iff voting on `candidate_slot` respects every active lockout
    // in the tower (given an `is_ancestor(anc_slot, candidate_slot)` predicate!).
    template <typename AncestorFn>
    [[nodiscard]] bool can_vote(Slot candidate_slot, AncestorFn&& is_ancestor) const noexcept {
        if (!votes_.empty() && candidate_slot <= votes_.back().slot) {
            return false; // Votes must strictly increase in slot height!
        }
        // Check every non-expired lockout in the tower: candidate MUST descend from it!
        for (const auto& lo : votes_) {
            if (lo.expiration_slot() > candidate_slot) {
                if (!is_ancestor(lo.slot, candidate_slot)) {
                    return false; // Locked out on a conflicting fork!
                }
            }
        }
        return true;
    }

    // Record a vote on `slot`, cascading lockout doublings per Solana Tower BFT!
    // Returns a newly finalized root slot if the tower exceeded `max_lockout_history_`.
    std::optional<Slot> record_vote(Slot slot);

    [[nodiscard]] Slot last_voted_slot() const noexcept {
        return votes_.empty() ? root_slot_ : votes_.back().slot;
    }
    [[nodiscard]] Slot root_slot() const noexcept { return root_slot_; }
    [[nodiscard]] const std::vector<Lockout>& lockouts() const noexcept { return votes_; }

private:
    std::size_t          max_lockout_history_;
    Slot                 root_slot_{0};
    std::vector<Lockout> votes_;
};

// ----------------------------------------------------------------------------
// ForkChoice: Stake-Weighted Heaviest-Subtree (Ghost) + Optimistic Confirmation
// ----------------------------------------------------------------------------
class ForkChoice {
public:
    struct ForkMeta {
        Slot          slot{0};
        Slot          parent_slot{0};
        ForkId        fork_id{0};
        Hash          bank_hash{};
        std::uint64_t direct_stake{0};
        std::uint64_t subtree_stake{0};
        bool          optimistically_confirmed{false};
        bool          rooted{false};
    };

    ForkChoice(const LeaderSchedule& schedule,
               Slot genesis_slot,
               ForkId genesis_fork_id,
               const Hash& genesis_bank_hash);

    // Register a newly replayed valid block into the fork tree.
    void add_fork(Slot slot, Slot parent_slot, ForkId fork_id, const Hash& bank_hash);

    // Process an incoming Ed25519-signed validator vote.
    // Returns true if valid & accepted; detects and flags equivocation!
    bool process_vote(const VoteRecord& vote);

    // Mark `slot` as finalized root (prunes stale non-descendant tracking).
    void set_root(Slot slot);

    // Returns true iff `ancestor` is on the ancestry chain of `descendant` (inclusive).
    [[nodiscard]] bool is_ancestor(Slot ancestor, Slot descendant) const;

    // Heaviest-subtree fork choice walking down from `root_slot_`.
    [[nodiscard]] Slot best_slot() const;

    [[nodiscard]] bool is_optimistically_confirmed(Slot slot) const;
    [[nodiscard]] std::uint64_t subtree_stake(Slot slot) const;
    [[nodiscard]] std::size_t equivocator_count() const;
    [[nodiscard]] std::optional<ForkMeta> get_fork(Slot slot) const;
    [[nodiscard]] Slot root_slot() const noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        return root_slot_;
    }

private:
    void recompute_weights_locked();

    mutable std::mutex                             mu_;
    LeaderSchedule                                 schedule_;
    Slot                                           root_slot_{0};
    std::unordered_map<Slot, ForkMeta>             forks_;
    std::unordered_map<Slot, std::vector<Slot>>    children_;
    // Latest vote per validator (for stake weighting)
    std::unordered_map<Pubkey, Slot, PubkeyHash>   latest_vote_;
    // Verified votes that arrived over Gossip BEFORE our local replay of `slot`
    // finished (classic async BFT race: the leader broadcasts its vote right as
    // shreds enter Turbine!). Buffered here and drained as soon as `add_fork`
    // registers `slot`.
    std::unordered_map<Slot, std::vector<VoteRecord>> pending_votes_;
    // Equivocation detector: (voter, slot) -> first seen bank_hash
    struct VoterSlotKey {
        Pubkey voter;
        Slot   slot;
        bool operator==(const VoterSlotKey& o) const noexcept {
            return slot == o.slot && voter == o.voter;
        }
    };
    struct VoterSlotHash {
        std::size_t operator()(const VoterSlotKey& k) const noexcept {
            return static_cast<std::size_t>(wymix64(k.voter.fast_hash(), k.slot));
        }
    };
    std::unordered_map<VoterSlotKey, Hash, VoterSlotHash> seen_votes_;
    std::unordered_set<Pubkey, PubkeyHash>                equivocators_;
};

} // namespace solana::validator
