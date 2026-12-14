// ============================================================================
// engines/accounts/bench_accounts.cpp — Accounts DB Single & Multi-Core Benchmarks
// ============================================================================

#include "accounts_db.hpp"
#include "bench_harness.hpp"
#include "concurrency/rings.hpp"

#include <cstdio>
#include <unistd.h>
#include <vector>

using namespace solana;
using namespace solana::accounts;

int main() {
    std::vector<bench::BenchStats> results;
    std::printf("=== solana-engine: Accounts DB (NEON SwissTable + MVCC) Benchmarks ===\n");

    constexpr std::size_t NUM_ACCOUNTS = 200'000;
    AccountsDb db(1024);
    ForkId f0 = db.root_fork();

    std::vector<Pubkey> keys(NUM_ACCOUNTS);
    Account proto_acc{1'000'000, programs::SPL_TOKEN_PROGRAM, false, 0, std::vector<std::uint8_t>(165, 0x42)}; // 165B SPL token account!
    for (std::size_t i = 0; i < NUM_ACCOUNTS; ++i) {
        keys[i] = Pubkey::from_u64(i);
        db.store(f0, keys[i], proto_acc);
    }

    // Create an active child fork (realistic fork-aware read!)
    ForkId f1 = db.create_fork(f0, 1);
    for (std::size_t i = 0; i < 10'000; ++i) {
        db.store(f1, keys[i], proto_acc);
    }

    // 1. Single-thread zero-copy hot reads (uniform random across 200k accounts)
    {
        constexpr std::size_t OPS = 500'000;
        auto st = bench::run_bench(
            "AccountsDb read_with (1T, 200k keys)", 2, 11, static_cast<double>(OPS),
            [&] {
                std::uint64_t sum = 0;
                std::size_t idx = 0;
                for (std::size_t i = 0; i < OPS; ++i) {
                    idx = (idx + 65537) % NUM_ACCOUNTS;
                    db.read_with(f1, keys[idx], [&](const AccountView& v) { sum += v.lamports; });
                }
                bench::do_not_optimize(sum);
            },
            0.0, "reads/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    // 2. Multi-core concurrent reads (all cores, 2M reads/trial)
    {
        conc::WorkerPool pool;
        constexpr std::size_t OPS = 2'000'000;
        auto st = bench::run_bench(
            "AccountsDb read_with (all cores, 200k)", 2, 11, static_cast<double>(OPS),
            [&] {
                pool.dispatch([&](std::size_t tid, std::size_t nt) {
                    std::size_t per = OPS / nt;
                    std::size_t idx = tid * 13337;
                    std::uint64_t sum = 0;
                    for (std::size_t i = 0; i < per; ++i) {
                        idx = (idx + 65537) % NUM_ACCOUNTS;
                        db.read_with(f1, keys[idx], [&](const AccountView& v) { sum += v.lamports; });
                    }
                    bench::do_not_optimize(sum);
                });
            },
            0.0, "reads/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    // 3. Single-thread updates on active fork (in-memory MVCC)
    {
        constexpr std::size_t OPS = 100'000;
        auto st = bench::run_bench(
            "AccountsDb store in-mem (1T, 165B SPL)", 2, 9, static_cast<double>(OPS),
            [&] {
                for (std::size_t i = 0; i < OPS; ++i) {
                    proto_acc.lamports = i;
                    db.store(f1, keys[i % NUM_ACCOUNTS], proto_acc);
                }
            },
            0.0, "writes/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    // 4. Multi-core concurrent updates (all cores, 256 shards!)
    {
        conc::WorkerPool pool;
        constexpr std::size_t OPS = 200'000;
        auto st = bench::run_bench(
            "AccountsDb store in-mem (all cores)", 2, 9, static_cast<double>(OPS),
            [&] {
                pool.dispatch([&](std::size_t tid, std::size_t nt) {
                    std::size_t per = OPS / nt;
                    Account local = proto_acc;
                    for (std::size_t i = 0; i < per; ++i) {
                        std::size_t k = (tid * per + i) % NUM_ACCOUNTS;
                        local.lamports = i;
                        db.store(f1, keys[k], local);
                    }
                });
            },
            0.0, "writes/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    // 5. Incremental NEON AccountsLtHash update throughput
    {
        AccountsLtHash base, delta;
        delta.mix_in(keys[0], proto_acc);
        constexpr std::size_t OPS = 500'000;
        auto st = bench::run_bench(
            "AccountsLtHash NEON add_inplace (2KB)", 2, 11, static_cast<double>(OPS),
            [&] {
                for (std::size_t i = 0; i < OPS; ++i) {
                    base.add_inplace(delta);
                }
                bench::do_not_optimize(base.limbs[0]);
            },
            static_cast<double>(OPS) * 2048.0, "adds/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    // 6. Durable WAL-backed writes (explicitly separated from in-memory!)
    {
        const std::string wal_path = "/tmp/solana_engine_bench_accdb.wal";
        ::unlink(wal_path.c_str());
        AccountsDb dur_db(256);
        dur_db.enable_durable_log(wal_path, false);
        ForkId df = dur_db.root_fork();
        constexpr std::size_t OPS = 20'000;
        auto st = bench::run_bench(
            "AccountsDb store WAL durable (1T, 165B)", 1, 7, static_cast<double>(OPS),
            [&] {
                for (std::size_t i = 0; i < OPS; ++i) {
                    dur_db.store(df, keys[i % 10'000], proto_acc);
                }
            },
            0.0, "writes/s");
        bench::print_stats(st);
        results.push_back(st);
        ::unlink(wal_path.c_str());
    }

    std::printf("Memory footprint (200k × 165B SPL accounts): %.2f MiB\n",
                static_cast<double>(db.approx_memory_bytes()) / (1024.0 * 1024.0));

    bench::write_json("results/bench_accounts.json", results);
    return 0;
}
