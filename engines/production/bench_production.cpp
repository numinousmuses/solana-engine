// ============================================================================
// engines/production/bench_production.cpp — Leader Block Construction Benchmarks
// ============================================================================

#include "bench_harness.hpp"
#include "production_engine.hpp"

#include <cstdio>
#include <vector>

using namespace solana;
using namespace solana::accounts;
using namespace solana::exec;
using namespace solana::prod;

int main() {
    std::vector<bench::BenchStats> results;
    std::printf("=== solana-engine: Block Production Engine Benchmarks ===\n");

    AccountsDb db(256);
    ProgramCache cache;
    ForkId root = db.root_fork();

    constexpr std::size_t NUM_ACCS = 4096;
    std::vector<Pubkey> pks(NUM_ACCS);
    for (std::size_t i = 0; i < NUM_ACCS; ++i) {
        pks[i] = Pubkey::from_u64(i + 1);
        db.store(root, pks[i], Account{100'000'000'000ULL, programs::SYSTEM_PROGRAM, false, 0, {}});
    }

    std::vector<proto::Transaction> mempool;
    mempool.reserve(2048);
    std::uint64_t rng = 0x55AA12345678ULL;
    for (std::size_t i = 0; i < 2048; ++i) {
        rng = wymix64(rng + 0x9e3779b97f4a7c15ULL, 0xbf58476d1ce4e5b9ULL);
        std::size_t a = i % 2048;
        std::size_t b = (rng % 5 == 0) ? (2048 + (rng % 16)) : (2048 + (i % 2048));
        std::uint64_t prio = (rng % 500) * 5000;
        auto tx = ExecutionEngine::make_system_transfer(pks[a], pks[b], 500, prio, 100'000);
        tx.arrival_time_ns = i * 100'000ULL;
        mempool.push_back(std::move(tx));
    }

    Hash g_bank = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("b0"), 2);
    Hash g_poh  = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("p0"), 2);

    BlockProducer producer(db, cache);
    ProducerConfig cfg;
    cfg.ticks_per_slot  = 64;
    cfg.hashes_per_tick = 12'500; // Full 800,000-hash mainnet slot PoH!

    auto sample_opt  = producer.produce_block(1, 0, root, g_bank, g_poh, mempool, cfg);
    cfg.use_fee_density_packer = false;
    auto sample_fifo = producer.produce_block(1, 0, root, g_bank, g_poh, mempool, cfg);
    cfg.use_fee_density_packer = true;

    std::printf("Single-Slot Breakdown: pack=%.2fms exec=%.2fms poh(800k)=%.2fms total=%.2fms | fee-density=%.2fx vs FIFO (%llu vs %llu)\n",
                sample_opt.pack_ms, sample_opt.exec_ms, sample_opt.poh_ms, sample_opt.total_ms,
                static_cast<double>(sample_opt.total_fees) / std::max<double>(1.0, static_cast<double>(sample_fifo.total_fees)),
                static_cast<unsigned long long>(sample_opt.total_fees),
                static_cast<unsigned long long>(sample_fifo.total_fees));

    // Benchmark fast block construction (pack + exec + entry PoH mixins, excluding idle slot tick padding)
    cfg.ticks_per_slot = 1;
    cfg.hashes_per_tick = 64;
    auto st = bench::run_bench(
        "Block Producer (pack+exec+mixin, 2048)", 1, 9, static_cast<double>(sample_opt.included_txs),
        [&] {
            auto pb = producer.produce_block(2, 0, root, g_bank, g_poh, mempool, cfg);
            bench::do_not_optimize(pb.bank_hash);
        },
        0.0, "tx/s");
    bench::print_stats(st);
    results.push_back(st);

    bench::write_json("results/bench_production.json", results);
    return 0;
}
