// ============================================================================
// engines/validator/consensus.cpp — Tower BFT & Stake-Weighted Ghost Fork Choice
// ============================================================================

#include "consensus.hpp"

#include <algorithm>
#include <cstring>

namespace solana::validator {

namespace {
void build_vote_signing_msg(Slot slot, const Hash& bank_hash, std::uint8_t out[44]) noexcept {
    std::memcpy(out + 0, "vote", 4);
    store_le64(out + 4, slot);
    std::memcpy(out + 12, bank_hash.data(), 32);
}
} // namespace

// ============================================================================
// VoteRecord
// ============================================================================
VoteRecord VoteRecord::create_signed(const crypto::Keypair& kp,
                                     Slot slot,
                                     const Hash& bank_hash,
                                     std::uint64_t timestamp_ms) noexcept {
    VoteRecord v;
    v.voter        = kp.pubkey;
    v.slot         = slot;
    v.bank_hash    = bank_hash;
    v.timestamp_ms = timestamp_ms;
    std::uint8_t msg[44];
    build_vote_signing_msg(slot, bank_hash, msg);
    v.signature = crypto::ed25519_sign(kp, msg);
    return v;
}

bool VoteRecord::verify() const noexcept {
    std::uint8_t msg[44];
    build_vote_signing_msg(slot, bank_hash, msg);
    return crypto::ed25519_verify(voter, msg, signature);
}

void VoteRecord::serialize(std::uint8_t out[kWireSize]) const noexcept {
    std::memcpy(out + 0, voter.data(), 32);
    store_le64(out + 32, slot);
    std::memcpy(out + 40, bank_hash.data(), 32);
    store_le64(out + 72, timestamp_ms);
    std::memcpy(out + 80, signature.data(), 64);
}

std::optional<VoteRecord> VoteRecord::deserialize(std::span<const std::uint8_t> in) noexcept {
    if (in.size() < kWireSize) return std::nullopt;
    VoteRecord v;
    std::memcpy(v.voter.data(), in.data() + 0, 32);
    v.slot = load_le64(in.data() + 32);
    std::memcpy(v.bank_hash.data(), in.data() + 40, 32);
    v.timestamp_ms = load_le64(in.data() + 72);
    std::memcpy(v.signature.data(), in.data() + 80, 64);
    return v;
}

// ============================================================================
// TowerBft (Exact Solana Lockout Doubling + Root Popping)
// ============================================================================
std::optional<Slot> TowerBft::record_vote(Slot slot) {
    // 1. Pop any top-of-stack votes whose lockout expired at `slot`
    while (!votes_.empty() && votes_.back().expiration_slot() <= slot) {
        votes_.pop_back();
    }

    // 2. Push new vote at confirmation count 1 and cascade confirmation increments!
    //    Solana rule: starting from the newest vote, whenever two adjacent stack
    //    entries share the same confirmation count, increment the older one!
    votes_.push_back(Lockout{slot, 1});
    for (std::size_t i = votes_.size() - 1; i > 0; --i) {
        if (votes_[i - 1].confirmation_count <= votes_[i].confirmation_count) {
            votes_[i - 1].confirmation_count += 1;
        } else {
            break;
        }
    }

    // 3. If tower exceeds max_lockout_history, pop oldest entry as finalized ROOT!
    if (votes_.size() > max_lockout_history_) {
        Slot new_root = votes_.front().slot;
        votes_.erase(votes_.begin());
        if (new_root > root_slot_) {
            root_slot_ = new_root;
            return root_slot_;
        }
    }
    return std::nullopt;
}

// ============================================================================
// ForkChoice (Stake-Weighted Ghost + Optimistic Confirmation + Equivocation)
// ============================================================================
ForkChoice::ForkChoice(const LeaderSchedule& schedule,
                       Slot genesis_slot,
                       ForkId genesis_fork_id,
                       const Hash& genesis_bank_hash)
    : schedule_(schedule), root_slot_(genesis_slot) {
    ForkMeta g;
    g.slot      = genesis_slot;
    g.parent_slot = genesis_slot;
    g.fork_id   = genesis_fork_id;
    g.bank_hash = genesis_bank_hash;
    g.optimistically_confirmed = true;
    g.rooted    = true;
    forks_[genesis_slot] = g;
}

void ForkChoice::add_fork(Slot slot, Slot parent_slot, ForkId fork_id, const Hash& bank_hash) {
    std::lock_guard<std::mutex> lk(mu_);
    if (forks_.contains(slot)) return;
    ForkMeta fm;
    fm.slot        = slot;
    fm.parent_slot = parent_slot;
    fm.fork_id     = fork_id;
    fm.bank_hash   = bank_hash;
    forks_[slot]   = fm;
    children_[parent_slot].push_back(slot);

    // Drain any verified votes that arrived over Gossip before local replay
    // finished for `slot`, applying those that match our replayed `bank_hash`.
    if (auto pit = pending_votes_.find(slot); pit != pending_votes_.end()) {
        for (const auto& pv : pit->second) {
            if (pv.bank_hash == bank_hash) {
                auto lit = latest_vote_.find(pv.voter);
                if (lit == latest_vote_.end() || pv.slot > lit->second) {
                    latest_vote_[pv.voter] = pv.slot;
                }
            }
        }
        pending_votes_.erase(pit);
    }

    recompute_weights_locked();
}

bool ForkChoice::process_vote(const VoteRecord& vote) {
    if (!vote.verify()) return false;

    std::lock_guard<std::mutex> lk(mu_);
    if (schedule_.stake_of(vote.voter) == 0) return false; // Non-staked voter ignored

    // Check for equivocation (same voter, same slot, DIFFERENT bank hash!)
    VoterSlotKey vsk{vote.voter, vote.slot};
    auto seen_it = seen_votes_.find(vsk);
    if (seen_it != seen_votes_.end()) {
        if (seen_it->second != vote.bank_hash) {
            equivocators_.insert(vote.voter);
            recompute_weights_locked();
            return false; // Equivocation detected & rejected!
        }
        return true; // Benign duplicate vote
    }
    seen_votes_[vsk] = vote.bank_hash;

    // If we have not finished replaying `vote.slot` yet, buffer this verified
    // vote until `add_fork(vote.slot, ...)` lands! (Matches Agave's early-vote
    // buffering when Gossip delivers a leader's vote ahead of Turbine shreds.)
    auto fit = forks_.find(vote.slot);
    if (fit == forks_.end()) {
        pending_votes_[vote.slot].push_back(vote);
        return true;
    }
    if (fit->second.bank_hash != vote.bank_hash) {
        return false;
    }

    // Only advance a voter's active vote forward (monotonic)
    auto lit = latest_vote_.find(vote.voter);
    if (lit == latest_vote_.end() || vote.slot > lit->second) {
        latest_vote_[vote.voter] = vote.slot;
        recompute_weights_locked();
    }
    return true;
}

void ForkChoice::recompute_weights_locked() {
    for (auto& [_, fm] : forks_) {
        fm.direct_stake  = 0;
        fm.subtree_stake = 0;
    }

    // Accumulate direct stake on each voted slot, then propagate up to root!
    for (const auto& [voter, vslot] : latest_vote_) {
        if (equivocators_.contains(voter)) continue; // Zero weight for equivocators!
        std::uint64_t st = schedule_.stake_of(voter);
        auto it = forks_.find(vslot);
        if (it == forks_.end()) continue;
        it->second.direct_stake += st;

        // Propagate stake weight along ancestor chain up to root_slot_
        Slot cur = vslot;
        for (;;) {
            auto cit = forks_.find(cur);
            if (cit == forks_.end()) break;
            cit->second.subtree_stake += st;
            if (cur == root_slot_ || cit->second.parent_slot == cur) break;
            cur = cit->second.parent_slot;
        }
    }

    // Optimistic confirmation threshold: strictly > 2/3 of total active stake!
    const std::uint64_t total = schedule_.total_active_stake();
    const std::uint64_t supermajority = (total * 2ULL) / 3ULL;
    for (auto& [_, fm] : forks_) {
        if (total > 0 && fm.subtree_stake > supermajority) {
            fm.optimistically_confirmed = true;
        }
    }
}

void ForkChoice::set_root(Slot slot) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = forks_.find(slot);
    if (it == forks_.end()) return;
    root_slot_ = slot;
    it->second.rooted = true;
    it->second.optimistically_confirmed = true;
}

bool ForkChoice::is_ancestor(Slot ancestor, Slot descendant) const {
    std::lock_guard<std::mutex> lk(mu_);
    Slot cur = descendant;
    while (cur != ancestor) {
        auto it = forks_.find(cur);
        if (it == forks_.end() || it->second.parent_slot == cur) return false;
        cur = it->second.parent_slot;
    }
    return true;
}

Slot ForkChoice::best_slot() const {
    std::lock_guard<std::mutex> lk(mu_);
    Slot cur = root_slot_;
    for (;;) {
        auto cit = children_.find(cur);
        if (cit == children_.end() || cit->second.empty()) break;

        Slot best_child = cit->second[0];
        std::uint64_t best_w = 0;
        bool found_any = false;
        for (Slot ch : cit->second) {
            auto fit = forks_.find(ch);
            if (fit == forks_.end()) continue;
            if (!found_any ||
                fit->second.subtree_stake > best_w ||
                (fit->second.subtree_stake == best_w && ch > best_child)) {
                best_child = ch;
                best_w     = fit->second.subtree_stake;
                found_any  = true;
            }
        }
        if (!found_any) break;
        cur = best_child;
    }
    return cur;
}

bool ForkChoice::is_optimistically_confirmed(Slot slot) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = forks_.find(slot);
    return (it != forks_.end()) && it->second.optimistically_confirmed;
}

std::uint64_t ForkChoice::subtree_stake(Slot slot) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = forks_.find(slot);
    return (it != forks_.end()) ? it->second.subtree_stake : 0ULL;
}

std::size_t ForkChoice::equivocator_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return equivocators_.size();
}

std::optional<ForkChoice::ForkMeta> ForkChoice::get_fork(Slot slot) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = forks_.find(slot);
    if (it == forks_.end()) return std::nullopt;
    return it->second;
}

} // namespace solana::validator
