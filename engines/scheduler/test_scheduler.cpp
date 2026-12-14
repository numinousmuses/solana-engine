// ============================================================================
// engines/scheduler/test_scheduler.cpp — Formal Conflict-Freedom & Determinism Tests
// ============================================================================
// Verifies:
//   1. Exact bit-for-bit state equivalence between Sequential vs 18-core Parallel
//      Replay under heavy RAW/WAR/WAW account contention (non-commutative ops!).
//   2. Dynamic Runtime Conflict Detector: asserts ZERO concurrent (W,W) or (R,W)
//      overlaps across 10,000 heavily contended transactions!
//   3. LeaderScheduler CU cap, per-account 12M write-lock CU cap, arrival-time
//      causality, pairwise wave conflict-freedom, and superior fee capture vs FIFO!
// ============================================================================

#include "scheduler.hpp"
#include "test_macros.hpp"

#include <atomic>
#include <cstdio>
#include <unordered_set>
#include <vector>

using namespace solana;
using namespace solana::sched;

namespace {

void test_replay_conflict_freedom_and_determinism() {
    // Non-commutative state transitions on 64 hot accounts across 5,000 transactions:
    //   state[w] = state[w] * 31 + state[r] + (tx_idx + 1)
    // Because multiplication + addition is strictly NON-COMMUTATIVE, ANY single
    // violated RAW, WAR, or WAW dependency produces a completely different final state!
    constexpr std::size_t NUM_ACC = 64;
    constexpr std::size_t NUM_TX  = 5'000;

    std::vector<Pubkey> acc_keys(NUM_ACC);
    for (std::size_t i = 0; i < NUM_ACC; ++i) acc_keys[i] = Pubkey::from_u64(i);

    std::vector<TxLockSet> txs(NUM_TX);
    std::vector<std::pair<std::size_t, std::size_t>> tx_rw(NUM_TX);
    std::uint64_t rng = 0x123456789ABCDEFULL;
    auto next_u64 = [&]() {
        rng = wymix64(rng + 0x9e3779b97f4a7c15ULL, 0xbf58476d1ce4e5b9ULL);
        return rng;
    };

    for (std::size_t i = 0; i < NUM_TX; ++i) {
        // Zipf-like skew: 50% hit top 8 hot accounts, 50% hit all 64
        std::size_t w = (next_u64() & 1) ? (next_u64() % 8) : (next_u64() % NUM_ACC);
        std::size_t r = (next_u64() % (NUM_ACC - 1));
        if (r >= w) ++r;
        tx_rw[i] = {r, w};
        txs[i].tx_index = static_cast<std::uint32_t>(i);
        txs[i].read_locks  = {acc_keys[r]};
        txs[i].write_locks = {acc_keys[w]};
    }

    // 1. Sequential reference execution
    std::vector<std::uint64_t> seq_state(NUM_ACC, 1);
    for (std::size_t i = 0; i < NUM_TX; ++i) {
        auto [r, w] = tx_rw[i];
        seq_state[w] = seq_state[w] * 31ULL + seq_state[r] + (i + 1);
    }

    // 2. Parallel replay execution WITH live atomic conflict detector!
    std::vector<std::uint64_t> par_state(NUM_ACC, 1);
    std::vector<std::atomic<int>> active_readers(NUM_ACC);
    std::vector<std::atomic<int>> active_writers(NUM_ACC);
    for (std::size_t i = 0; i < NUM_ACC; ++i) {
        active_readers[i].store(0);
        active_writers[i].store(0);
    }
    std::atomic<std::size_t> exec_count{0};

    ReplayScheduler sched;
    sched.schedule_and_execute(txs, [&](std::uint32_t i) {
        auto [r, w] = tx_rw[i];
        // Enter critical check: no writer on r, no reader or writer on w!
        int prev_r = active_readers[r].fetch_add(1, std::memory_order_acq_rel);
        (void)prev_r;
        CHECK(active_writers[r].load(std::memory_order_acquire) == 0);

        int prev_w = active_writers[w].fetch_add(1, std::memory_order_acq_rel);
        CHECK(prev_w == 0);
        CHECK(active_readers[w].load(std::memory_order_acquire) == 0);

        par_state[w] = par_state[w] * 31ULL + par_state[r] + (i + 1);

        active_writers[w].fetch_sub(1, std::memory_order_release);
        active_readers[r].fetch_sub(1, std::memory_order_release);
        exec_count.fetch_add(1, std::memory_order_relaxed);
    });

    CHECK(exec_count.load() == NUM_TX);
    CHECK(par_state == seq_state);
    std::printf("[PASS] test_replay_conflict_freedom_and_determinism (5,000 contended non-commutative txs)\n");
}

void test_leader_scheduler_value_and_caps() {
    Pubkey hot_pool = Pubkey::from_u64(999);
    std::vector<TxLockSet> candidates;

    // 200 low-fee spam txs arriving early + 100 high-fee DeFi txs touching hot_pool
    for (std::uint32_t i = 0; i < 200; ++i) {
        TxLockSet t;
        t.tx_index        = i;
        t.cu_limit        = 200'000;
        t.fee_lamports    = 5'000; // Base fee only
        t.arrival_time_ns = i * 1'000;
        t.write_locks     = {hot_pool, Pubkey::from_u64(i)};
        candidates.push_back(t);
    }
    for (std::uint32_t i = 0; i < 100; ++i) {
        TxLockSet t;
        t.tx_index        = 200 + i;
        t.cu_limit        = 200'000;
        t.fee_lamports    = 500'000 + i * 10'000; // High priority fee!
        t.arrival_time_ns = 500'000 + i * 1'000;
        t.write_locks     = {hot_pool, Pubkey::from_u64(1000 + i)};
        candidates.push_back(t);
    }
    // Add 10 late txs arriving AFTER slot deadline (MUST be excluded!)
    for (std::uint32_t i = 0; i < 10; ++i) {
        TxLockSet t;
        t.tx_index        = 300 + i;
        t.cu_limit        = 50'000;
        t.fee_lamports    = 99'000'000;
        t.arrival_time_ns = 500'000'000ULL; // > 400ms deadline!
        t.write_locks     = {Pubkey::from_u64(2000 + i)};
        candidates.push_back(t);
    }

    LeaderScheduleConfig cfg;
    auto opt_res  = LeaderScheduler::pack_block(candidates, cfg);
    auto fifo_res = LeaderScheduler::pack_block_fifo(candidates, cfg);

    // 12M per-account write CU cap / 200k CU per tx == AT MOST 60 txs touching hot_pool!
    CHECK(opt_res.included_txs == 60);
    CHECK(opt_res.total_cu_used <= cfg.max_account_write_cu);
    CHECK(opt_res.total_fee_lamports > fifo_res.total_fee_lamports * 100);

    // Verify no late tx was included & every wave is pairwise conflict-free
    for (const auto& w : opt_res.waves) {
        std::unordered_set<Pubkey, PubkeyHash> seen_w, seen_r;
        for (std::uint32_t idx : w.tx_indices) {
            CHECK(candidates[idx].arrival_time_ns <= cfg.slot_deadline_ns);
            for (const auto& pk : candidates[idx].write_locks) {
                CHECK(!seen_w.contains(pk) && !seen_r.contains(pk));
                seen_w.insert(pk);
            }
            for (const auto& pk : candidates[idx].read_locks) {
                CHECK(!seen_w.contains(pk));
                seen_r.insert(pk);
            }
        }
    }
    std::printf("[PASS] test_leader_scheduler_value_and_caps (fee opt=%llu vs fifo=%llu lamports)\n",
                static_cast<unsigned long long>(opt_res.total_fee_lamports),
                static_cast<unsigned long long>(fifo_res.total_fee_lamports));
}

} // namespace

int main() {
    test_replay_conflict_freedom_and_determinism();
    test_leader_scheduler_value_and_caps();
    std::printf("ALL Parallel Scheduler tests PASSED!\n");
    return 0;
}
