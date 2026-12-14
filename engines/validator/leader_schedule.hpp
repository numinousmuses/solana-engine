#pragma once
// ============================================================================
// engines/validator/leader_schedule.hpp — Stake-Weighted Epoch Leader Schedule
// ============================================================================
// TEACHING NOTE (How Solana Assigns Slot Leaders Without Coordination):
// Every Solana epoch (`slots_per_epoch` slots, 432,000 on mainnet) divides into
// consecutive 4-slot leader windows (`NUM_CONSECUTIVE_LEADER_SLOTS = 4`).
// Because every validator has the exact same finalized stake table at the epoch
// boundary, every node runs the SAME deterministic stake-weighted sampling
// seeded by `SHA256("solana-leader-schedule" || epoch)` to compute `leader[slot]`.
//
// Properties:
//   - Probability of leading any 4-slot window is strictly proportional to stake.
//   - Zero network messages required to agree on who leads slot S.
//   - O(1) `leader_at(slot)` lookup during Turbine broadcast, replay, and repair!
// ============================================================================

#include "cryptography/sha256.hpp"
#include "primitives/types.hpp"

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <span>
#include <unordered_map>
#include <vector>

namespace solana::validator {

inline constexpr std::size_t NUM_CONSECUTIVE_LEADER_SLOTS = 4;

struct ValidatorStake {
    Pubkey        identity{};
    Pubkey        vote_account{};
    std::uint64_t stake_lamports{0};
};

class LeaderSchedule {
public:
    LeaderSchedule() = default;

    // Deterministically build the stake-weighted leader schedule for `epoch`.
    [[nodiscard]] static LeaderSchedule
    build(Epoch epoch,
          std::uint64_t slots_per_epoch,
          std::span<const ValidatorStake> stakes,
          std::size_t consecutive_slots = NUM_CONSECUTIVE_LEADER_SLOTS) {
        LeaderSchedule sched;
        sched.epoch_             = epoch;
        sched.slots_per_epoch_   = slots_per_epoch;
        sched.consecutive_slots_ = std::max<std::size_t>(1, consecutive_slots);

        // Sort validators canonically by identity pubkey so input order never affects schedule!
        std::vector<ValidatorStake> sorted(stakes.begin(), stakes.end());
        std::sort(sorted.begin(), sorted.end(), [](const ValidatorStake& a, const ValidatorStake& b) {
            return a.identity < b.identity;
        });

        std::vector<std::uint64_t> prefix_sum;
        prefix_sum.reserve(sorted.size());
        std::uint64_t total = 0;
        for (const auto& vs : sorted) {
            if (vs.stake_lamports == 0) continue;
            total += vs.stake_lamports;
            prefix_sum.push_back(total);
            sched.validators_.push_back(vs);
            sched.stake_by_id_[vs.identity] = vs.stake_lamports;
        }
        sched.total_stake_ = total;
        if (sched.validators_.empty() || slots_per_epoch == 0) return sched;

        const std::size_t num_windows =
            (slots_per_epoch + sched.consecutive_slots_ - 1) / sched.consecutive_slots_;
        sched.window_leaders_.reserve(num_windows);

        // Deterministic SHA-256 counter-mode PRNG seeded with epoch
        std::uint8_t seed_buf[32]{};
        std::memcpy(seed_buf, "solana-leader-schedule-v1", 25);
        store_le64(seed_buf + 24, epoch);
        Hash cur = crypto::Sha256::hash(seed_buf, sizeof(seed_buf));

        for (std::size_t w = 0; w < num_windows; ++w) {
            // Rehash every 4 windows (each 32B SHA-256 gives 4 independent 64-bit draws)
            std::size_t lane = w & 3U;
            if (lane == 0 && w > 0) {
                crypto::sha256_32(cur.data(), cur.data());
            }
            std::uint64_t draw = load_le64(cur.data() + lane * 8) % total;
            auto it = std::upper_bound(prefix_sum.begin(), prefix_sum.end(), draw);
            std::size_t idx = static_cast<std::size_t>(it - prefix_sum.begin());
            if (idx >= sched.validators_.size()) idx = sched.validators_.size() - 1;
            sched.window_leaders_.push_back(sched.validators_[idx].identity);
        }

        return sched;
    }

    [[nodiscard]] Pubkey leader_at(Slot slot) const noexcept {
        if (window_leaders_.empty()) return Pubkey{};
        std::size_t rel = static_cast<std::size_t>(slot % slots_per_epoch_);
        std::size_t win = rel / consecutive_slots_;
        if (win >= window_leaders_.size()) win = window_leaders_.size() - 1;
        return window_leaders_[win];
    }

    [[nodiscard]] std::uint64_t total_active_stake() const noexcept { return total_stake_; }

    [[nodiscard]] std::uint64_t stake_of(const Pubkey& id) const noexcept {
        auto it = stake_by_id_.find(id);
        return (it != stake_by_id_.end()) ? it->second : 0ULL;
    }

    [[nodiscard]] Epoch epoch() const noexcept { return epoch_; }
    [[nodiscard]] std::uint64_t slots_per_epoch() const noexcept { return slots_per_epoch_; }
    [[nodiscard]] const std::vector<ValidatorStake>& validators() const noexcept { return validators_; }

private:
    Epoch                                             epoch_{0};
    std::uint64_t                                     slots_per_epoch_{432'000};
    std::size_t                                       consecutive_slots_{NUM_CONSECUTIVE_LEADER_SLOTS};
    std::uint64_t                                     total_stake_{0};
    std::vector<ValidatorStake>                       validators_;
    std::vector<Pubkey>                               window_leaders_;
    std::unordered_map<Pubkey, std::uint64_t, PubkeyHash> stake_by_id_;
};

} // namespace solana::validator
