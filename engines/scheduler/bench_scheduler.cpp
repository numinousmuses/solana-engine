// ============================================================================
// engines/scheduler/bench_scheduler.cpp — Parallel Scheduler Benchmarks
// ============================================================================

#include "bench_harness.hpp"
#include "scheduler.hpp"

#include <cstdio>
#include <vector>

using namespace solana;
using namespace solana::sched;

int main() {
    std::vector<bench::BenchStats> results;
    std::printf("=== solana-engine: Parallel Transaction Scheduler Benchmarks ===\n");

    constexpr std::size_t BLOCK_TXS = 4'096;

    // Build 3 realistic workload distributions:
    //   A. Independent transfers (0% contention)
    //   B. Realistic mainnet Zipf skew (20% hit top-16 DeFi pools, 80% scattered)
    //   C. High contention (80% hit top-8 accounts)
    auto make_workload = [](int mode) {
        std::vector<TxLockSet> txs(BLOCK_TXS);
        std::uint64_t rng = 0xCAFEBABE1234ULL + static_cast<std::uint64_t>(mode) * 999;
        auto next = [&]() {
            rng = wymix64(rng + 0x9e3779b97f4a7c15ULL, 0xbf58476d1ce4e5b9ULL);
            return rng;
        };
        for (std::size_t i = 0; i < BLOCK_TXS; ++i) {
            txs[i].tx_index     = static_cast<std::uint32_t>(i);
            txs[i].cu_limit     = 50'000 + (next() % 150'000);
            txs[i].fee_lamports = 5'000 + (next() % 200'000);
            txs[i].arrival_time_ns = i * 50'000ULL;
            if (mode == 0) {
                txs[i].write_locks = {Pubkey::from_u64(2 * i), Pubkey::from_u64(2 * i + 1)};
                txs[i].read_locks  = {programs::SYSTEM_PROGRAM};
            } else if (mode == 1) {
                bool hot = (next() % 100) < 20;
                Pubkey dst = hot ? Pubkey::from_u64(next() % 16) : Pubkey::from_u64(1000 + (next() % 10000));
                txs[i].write_locks = {Pubkey::from_u64(100'000 + i), dst};
                txs[i].read_locks  = {programs::SPL_TOKEN_PROGRAM};
            } else {
                bool hot = (next() % 100) < 80;
                Pubkey dst = hot ? Pubkey::from_u64(next() % 8) : Pubkey::from_u64(1000 + (next() % 2000));
                txs[i].write_locks = {Pubkey::from_u64(100'000 + i), dst};
                txs[i].read_locks  = {programs::SPL_TOKEN_PROGRAM};
            }
        }
        return txs;
    };

    auto txs_indep = make_workload(0);
    auto txs_zipf  = make_workload(1);
    auto txs_hot   = make_workload(2);

    ReplayScheduler sched;
    DependencyGraph dag;

    // 1. DAG construction throughput (scheduling overhead per tx)
    {
        auto st = bench::run_bench(
            "ReplayScheduler build_dag (4096 Zipf)", 2, 11, static_cast<double>(BLOCK_TXS),
            [&] {
                sched.build_dag(txs_zipf, dag);
                bench::do_not_optimize(dag.num_edges);
            },
            0.0, "tx/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    // 2. End-to-end parallel dispatch (DAG build + multi-core empty exec overhead)
    for (auto [label, ptr] : std::vector<std::pair<std::string, const std::vector<TxLockSet>*>>{
             {"Replay sched+exec (4096 indep, 18C)", &txs_indep},
             {"Replay sched+exec (4096 Zipf, 18C)",  &txs_zipf},
             {"Replay sched+exec (4096 80%hot, 18C)",&txs_hot}}) {
        auto st = bench::run_bench(
            label, 2, 11, static_cast<double>(BLOCK_TXS),
            [&] {
                std::atomic<std::uint64_t> acc{0};
                sched.schedule_and_execute(*ptr, [&](std::uint32_t idx) {
                    // Simulate lightweight ~300ns tx work
                    std::uint64_t x = idx + 1;
                    for (int k = 0; k < 20; ++k) x = wymix64(x, 0x9e3779b97f4a7c15ULL);
                    bench::do_not_optimize(x);
                });
                bench::do_not_optimize(acc.load());
            },
            0.0, "tx/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    // 3. Leader Block-Packing Scheduler throughput + Fee Revenue vs FIFO
    {
        auto res_opt  = LeaderScheduler::pack_block(txs_zipf);
        auto res_fifo = LeaderScheduler::pack_block_fifo(txs_zipf);
        auto st = bench::run_bench(
            "LeaderScheduler pack_block (4096 Zipf)", 2, 11, static_cast<double>(BLOCK_TXS),
            [&] {
                auto r = LeaderScheduler::pack_block(txs_zipf);
                bench::do_not_optimize(r.total_fee_lamports);
            },
            0.0, "tx/s");
        bench::print_stats(st);
        results.push_back(st);
        std::printf("  -> Leader Fee Revenue: Fee-Density=%.2fx vs FIFO (%llu vs %llu lamports, included=%zu, waves=%zu)\n",
                    static_cast<double>(res_opt.total_fee_lamports) / std::max<double>(1.0, static_cast<double>(res_fifo.total_fee_lamports)),
                    static_cast<unsigned long long>(res_opt.total_fee_lamports),
                    static_cast<unsigned long long>(res_fifo.total_fee_lamports),
                    res_opt.included_txs, res_opt.waves.size());
    }

    bench::write_json("results/bench_scheduler.json", results);
    return 0;
}
