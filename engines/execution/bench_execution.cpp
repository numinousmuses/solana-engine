// ============================================================================
// engines/execution/bench_execution.cpp — SVM Execution Throughput Benchmarks
// ============================================================================
// Evaluates realistic Solana transaction distributions (1T & 18-core parallel):
//   1. Native System Transfers (independent & Zipf contended)
//   2. SPL Token Transfers (165B accounts)
//   3. Deployed sBPF ARM64-JIT AMM Swaps (DeFi x*y=k)
//   4. Realistic Mixed Mainnet Block (40% Transfer, 35% SPL, 20% sBPF AMM, 5% Failed)
// ============================================================================

#include "bench_harness.hpp"
#include "execution_engine.hpp"

#include <cstdio>
#include <cstring>
#include <vector>

using namespace solana;
using namespace solana::accounts;
using namespace solana::exec;

int main() {
    std::vector<bench::BenchStats> results;
    std::printf("=== solana-engine: Transaction Execution Engine (SVM) Benchmarks ===\n");

    AccountsDb db(256);
    ProgramCache cache;
    ForkId root = db.root_fork();

    // Deploy sBPF AMM Swap program
    sbpf::ProgramBuilder amm;
    amm.ldxdw(2, 1, 24).ldxdw(3, 1, 32).ldxdw(4, 1, 48)
       .mul64_imm(4, 997).mov64_reg(5, 2).mul64_imm(5, 1000).add64_reg(5, 4)
       .mov64_reg(6, 4).mul64_reg(6, 3).div64_reg(6, 5)
       .ldxdw(4, 1, 48).add64_reg(2, 4).sub64_reg(3, 6)
       .stxdw(1, 2, 24).stxdw(1, 3, 32).mov64_imm(0, 0).exit();
    Pubkey amm_prog = Pubkey::from_u64(999'001);
    cache.deploy_program(amm_prog, amm.build(), sbpf::JitOptLevel::Optimized);

    constexpr std::size_t BATCH = 4'096;
    Pubkey mint = Pubkey::from_u64(888'001);

    std::vector<Pubkey> payers(BATCH), recips(BATCH), tok_a(BATCH), tok_b(BATCH), pools(BATCH);
    for (std::size_t i = 0; i < BATCH; ++i) {
        payers[i] = Pubkey::from_u64(10'000 + i);
        recips[i] = Pubkey::from_u64(20'000 + i);
        tok_a[i]  = Pubkey::from_u64(30'000 + i);
        tok_b[i]  = Pubkey::from_u64(40'000 + i);
        pools[i]  = Pubkey::from_u64(50'000 + i);

        db.store(root, payers[i], Account{100'000'000'000ULL, programs::SYSTEM_PROGRAM, false, 0, {}});
        db.store(root, recips[i], Account{  1'000'000'000ULL, programs::SYSTEM_PROGRAM, false, 0, {}});

        Account ta{2'039'280, programs::SPL_TOKEN_PROGRAM, false, 0, std::vector<std::uint8_t>(165, 0)};
        std::memcpy(ta.data.data() + 0,  mint.data(), 32);
        std::memcpy(ta.data.data() + 32, payers[i].data(), 32);
        store_le64(ta.data.data() + 64, 100'000'000ULL);
        db.store(root, tok_a[i], ta);

        Account tb = ta;
        std::memcpy(tb.data.data() + 32, recips[i].data(), 32);
        db.store(root, tok_b[i], tb);

        Account pool_acc{1'000'000, amm_prog, false, 0, std::vector<std::uint8_t>(16, 0)};
        store_le64(pool_acc.data.data() + 0, 10'000'000'000ULL);
        store_le64(pool_acc.data.data() + 8, 10'000'000'000ULL);
        db.store(root, pools[i], pool_acc);
    }

    std::vector<proto::Transaction> sys_txs, spl_txs, amm_txs, mixed_txs;
    sys_txs.reserve(BATCH); spl_txs.reserve(BATCH); amm_txs.reserve(BATCH); mixed_txs.reserve(BATCH);
    std::uint8_t dx_bytes[8];
    store_le64(dx_bytes, 1000ULL);

    for (std::size_t i = 0; i < BATCH; ++i) {
        sys_txs.push_back(ExecutionEngine::make_system_transfer(payers[i], recips[i], 100));
        spl_txs.push_back(ExecutionEngine::make_spl_token_transfer(payers[i], tok_a[i], tok_b[i], 10));
        Pubkey w[1] = {pools[i]};
        amm_txs.push_back(ExecutionEngine::make_sbpf_call(payers[i], amm_prog, w, dx_bytes));

        std::size_t m = i % 20;
        if (m < 8)       mixed_txs.push_back(sys_txs.back());
        else if (m < 15) mixed_txs.push_back(spl_txs.back());
        else if (m < 19) mixed_txs.push_back(amm_txs.back());
        else             mixed_txs.push_back(ExecutionEngine::make_system_transfer(payers[i], recips[i], 999'999'999'999'999ULL)); // 5% failed tx!
    }

    ExecutionEngine eng_jit(db, cache, {false, true, 4});
    ExecutionEngine eng_int(db, cache, {false, false, 4});
    sched::ReplayScheduler scheduler;

    // 1. Single-core System Transfer
    {
        auto st = bench::run_bench(
            "Exec System Transfer (1 core)", 1, 9, static_cast<double>(BATCH),
            [&] {
                std::size_t ok = 0;
                for (const auto& tx : sys_txs) ok += (eng_jit.execute_transaction(root, tx).error == TxError::Ok);
                bench::do_not_optimize(ok);
            },
            0.0, "tx/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    // 2. 18-core Parallel System Transfers
    {
        auto st = bench::run_bench(
            "Exec System Transfer (18 cores)", 2, 11, static_cast<double>(BATCH),
            [&] {
                auto r = eng_jit.execute_batch_parallel(root, sys_txs, scheduler);
                bench::do_not_optimize(r.size());
            },
            0.0, "tx/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    // 3. 18-core Parallel SPL Token Transfers
    {
        auto st = bench::run_bench(
            "Exec SPL Token Transfer (18 cores)", 2, 11, static_cast<double>(BATCH),
            [&] {
                auto r = eng_jit.execute_batch_parallel(root, spl_txs, scheduler);
                bench::do_not_optimize(r.size());
            },
            0.0, "tx/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    // 4. 18-core Parallel sBPF AMM Swaps (ARM64 JIT vs Interp)
    {
        auto st_jit = bench::run_bench(
            "Exec sBPF AMM Swap [ARM64 JIT, 18C]", 2, 11, static_cast<double>(BATCH),
            [&] {
                auto r = eng_jit.execute_batch_parallel(root, amm_txs, scheduler);
                bench::do_not_optimize(r.size());
            },
            0.0, "tx/s");
        bench::print_stats(st_jit);
        results.push_back(st_jit);
    }

    // 5. 18-core Realistic Mixed Mainnet Workload (40% Sys, 35% SPL, 20% AMM, 5% Fail)
    {
        auto st = bench::run_bench(
            "Exec Mixed Mainnet Block (18 cores)", 2, 11, static_cast<double>(BATCH),
            [&] {
                auto r = eng_jit.execute_batch_parallel(root, mixed_txs, scheduler);
                bench::do_not_optimize(r.size());
            },
            0.0, "tx/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    bench::write_json("results/bench_execution.json", results);
    return 0;
}
