// ============================================================================
// engines/replay/bench_replay.cpp — Block Replay Throughput & Latency Benchmarks
// ============================================================================
// Explicitly separates:
//   1. Execution-only replay (parallel execution + delta/bank hashing)
//   2. End-to-end replay (parallel PoH 800k-hash slot verify + execution + hashing)
// ============================================================================

#include "bench_harness.hpp"
#include "replay_engine.hpp"

#include <cstdio>
#include <vector>

using namespace solana;
using namespace solana::accounts;
using namespace solana::exec;
using namespace solana::replay;

int main() {
    std::vector<bench::BenchStats> results;
    std::printf("=== solana-engine: Block Replay Engine Benchmarks ===\n");

    AccountsDb db(256);
    ProgramCache cache;
    ForkId root = db.root_fork();

    constexpr std::size_t NUM_ACCS = 8192;
    std::vector<Pubkey> pks(NUM_ACCS);
    for (std::size_t i = 0; i < NUM_ACCS; ++i) {
        pks[i] = Pubkey::from_u64(i + 1);
        db.store(root, pks[i], Account{100'000'000'000ULL, programs::SYSTEM_PROGRAM, false, 0, {}});
    }

    // Build a realistic 2,048-tx Solana block with 64 PoH ticks (800,000 total hashes!)
    Hash genesis_bank = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("bank0"), 5);
    Hash genesis_poh  = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("poh0"),  4);
    Block blk;
    blk.slot             = 1;
    blk.parent_slot      = 0;
    blk.parent_bank_hash = genesis_bank;
    blk.parent_poh_hash  = genesis_poh;

    Hash cur_poh = genesis_poh;
    constexpr std::size_t TICKS = 64;
    constexpr std::size_t TXS_PER_TICK = 32; // 2,048 txs/slot!
    for (std::size_t e = 0; e < TICKS; ++e) {
        proto::Entry entry;
        for (std::size_t t = 0; t < TXS_PER_TICK; ++t) {
            std::size_t idx = e * TXS_PER_TICK + t;
            // 20% Zipf skew onto top 32 hot accounts, 80% independent
            std::size_t a = (idx * 2) % NUM_ACCS;
            std::size_t b = (idx % 5 == 0) ? (idx % 32) : ((idx * 2 + 1) % NUM_ACCS);
            if (a == b) b = (b + 1) % NUM_ACCS;
            entry.transactions.push_back(ExecutionEngine::make_system_transfer(pks[a], pks[b], 1000));
        }
        Hash pre = crypto::poh_hash_chain(cur_poh, 12'500 - 1);
        Hash mk  = proto::Entry::compute_tx_merkle_root(entry.transactions);
        cur_poh  = crypto::poh_mixin(pre, mk);
        entry.num_hashes = 12'500;
        entry.hash       = cur_poh;
        blk.entries.push_back(std::move(entry));
    }

    ReplayEngine rep(db, cache);

    // 1. Execution-only replay (no PoH verify)
    {
        auto st = bench::run_bench(
            "Block Replay exec-only (2048 tx, 18C)", 1, 9, 2048.0,
            [&] {
                auto r = rep.replay_block(root, blk, {false, false, true});
                bench::do_not_optimize(r.bank_hash);
            },
            0.0, "tx/s");
        bench::print_stats(st);
        std::printf("  -> Median slot latency: %.2f ms (%.1f slots/sec)\n",
                    st.median_ns / 1e6, 1e9 / st.median_ns);
        results.push_back(st);
    }

    // 2. End-to-End replay (full 800,000-hash PoH verify + parallel exec + bank hash!)
    {
        auto st = bench::run_bench(
            "Block Replay E2E (800k PoH+2048tx,18C)", 1, 9, 2048.0,
            [&] {
                auto r = rep.replay_block(root, blk, {true, false, true});
                bench::do_not_optimize(r.bank_hash);
            },
            0.0, "tx/s");
        bench::print_stats(st);
        std::printf("  -> Median E2E slot latency: %.2f ms (%.1f slots/sec — %.1fx real-time 400ms slot!)\n",
                    st.median_ns / 1e6, 1e9 / st.median_ns, 400.0 / (st.median_ns / 1e6));
        results.push_back(st);
    }

    bench::write_json("results/bench_replay.json", results);
    return 0;
}
