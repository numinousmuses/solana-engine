// ============================================================================
// common/bench_common.cpp — Microbenchmarks for Crypto, PoH, Wire & Rings
// ============================================================================

#include "bench_harness.hpp"
#include "concurrency/rings.hpp"
#include "cryptography/ed25519.hpp"
#include "cryptography/sha256.hpp"
#include "protocol/transaction.hpp"

#include <cstdio>
#include <vector>

using namespace solana;

int main() {
    std::vector<bench::BenchStats> results;
    std::printf("=== solana-engine: common primitives & cryptography benchmarks ===\n");

    // 1. Sequential PoH (SHA256-32 loop, 100k hashes/trial)
    {
        Hash seed = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("poh-seed"), 8);
        auto st = bench::run_bench(
            "PoH sequential SHA256-32 (ARMv8 hw)", 2, 11, 100'000.0,
            [&] {
                Hash out = crypto::poh_hash_chain(seed, 100'000);
                bench::do_not_optimize(out);
            },
            100'000.0 * 32.0, "hashes/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    // 2. 4-Way Interleaved PoH Verification (1 core, 4 × 50k = 200k hashes/trial)
    {
        Hash h4[4];
        for (int i = 0; i < 4; ++i) h4[i] = Pubkey::from_u64(i);
        auto st = bench::run_bench(
            "PoH 4-way interleaved (1 core)", 2, 11, 200'000.0,
            [&] {
                Hash local[4] = {h4[0], h4[1], h4[2], h4[3]};
                crypto::poh_hash_chain_x4(local, 50'000);
                bench::do_not_optimize(local[0]);
            },
            200'000.0 * 32.0, "hashes/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    // 3. Multi-core Parallel PoH Verification (all cores, 16 ticks × 12,500 hashes = 200k)
    {
        conc::WorkerPool pool;
        constexpr std::size_t TICKS = 64; // Full Solana slot = 64 ticks × 12,500 = 800,000 hashes
        std::vector<Hash> starts(TICKS);
        for (std::size_t i = 0; i < TICKS; ++i) starts[i] = Pubkey::from_u64(i + 100);
        auto st = bench::run_bench(
            "PoH full-slot verify (64 ticks, all cores)", 2, 11, 800'000.0,
            [&] {
                pool.parallel_for(TICKS / 4, 1, [&](std::size_t g) {
                    Hash local[4] = {starts[4*g], starts[4*g+1], starts[4*g+2], starts[4*g+3]};
                    crypto::poh_hash_chain_x4(local, 12'500);
                    bench::do_not_optimize(local[0]);
                });
            },
            800'000.0 * 32.0, "hashes/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    // 4. Ed25519 single vs batch verification (64 signatures)
    {
        constexpr std::size_t N = 64;
        std::vector<crypto::Keypair> kps(N);
        std::vector<std::array<std::uint8_t, 128>> msgs(N);
        std::vector<Signature> sigs(N);
        std::vector<crypto::BatchVerifyItem> items(N);
        for (std::size_t i = 0; i < N; ++i) {
            std::array<std::uint8_t, 32> seed{};
            store_le64(seed.data(), i + 1);
            kps[i] = crypto::ed25519_keypair_from_seed(seed);
            for (std::size_t j = 0; j < 128; ++j) msgs[i][j] = static_cast<std::uint8_t>(i + j);
            sigs[i] = crypto::ed25519_sign(kps[i], msgs[i]);
            items[i] = {&kps[i].pubkey, msgs[i].data(), msgs[i].size(), &sigs[i]};
        }

        auto st_single = bench::run_bench(
            "Ed25519 single verify (1 core)", 1, 9, static_cast<double>(N),
            [&] {
                bool ok = true;
                for (std::size_t i = 0; i < N; ++i) {
                    ok &= crypto::ed25519_verify(kps[i].pubkey, msgs[i], sigs[i]);
                }
                bench::do_not_optimize(ok);
            },
            0.0, "sigs/s");
        bench::print_stats(st_single);
        results.push_back(st_single);

        auto st_batch = bench::run_bench(
            "Ed25519 batch-64 verify (1 core, Straus)", 1, 9, static_cast<double>(N),
            [&] {
                bool ok = crypto::ed25519_verify_batch(items);
                bench::do_not_optimize(ok);
            },
            0.0, "sigs/s");
        bench::print_stats(st_batch);
        results.push_back(st_batch);
    }

    // 5. Zero-copy TransactionView parse
    {
        std::array<std::uint8_t, 32> seed{7, 8, 9};
        auto kp = crypto::ed25519_keypair_from_seed(seed);
        proto::Transaction tx;
        tx.header = {1, 0, 1};
        tx.account_keys = {kp.pubkey, Pubkey::from_u64(99), programs::SYSTEM_PROGRAM};
        tx.instructions.push_back({2, {0, 1}, std::vector<std::uint8_t>(12, 1)});
        const crypto::Keypair* signers[1] = {&kp};
        tx.sign(signers);
        auto wire = tx.serialize();

        auto st = bench::run_bench(
            "TransactionView zero-copy parse", 2, 11, 100'000.0,
            [&] {
                std::size_t ok = 0;
                for (int i = 0; i < 100'000; ++i) {
                    auto v = proto::TransactionView::parse(wire);
                    ok += v.has_value();
                }
                bench::do_not_optimize(ok);
            },
            static_cast<double>(wire.size()) * 100'000.0, "tx/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    // 6. Lock-free SPSC ring single-threaded batch throughput
    {
        conc::SpscRing<std::uint64_t, 4096> ring;
        std::uint64_t batch[64]{};
        auto st = bench::run_bench(
            "SpscRing batch-64 push+pop", 2, 11, 640'000.0,
            [&] {
                for (int i = 0; i < 10'000; ++i) {
                    auto p = ring.try_push_batch(batch, 64);
                    auto q = ring.try_pop_batch(batch, 64);
                    bench::do_not_optimize(p + q);
                }
            },
            0.0, "ops/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    bench::write_json("results/bench_common.json", results);
    return 0;
}
