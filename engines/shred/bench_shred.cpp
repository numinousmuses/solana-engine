// ============================================================================
// engines/shred/bench_shred.cpp — NEON Reed-Solomon & Merkle Shred Benchmarks
// ============================================================================

#include "bench_harness.hpp"
#include "concurrency/rings.hpp"
#include "shred_engine.hpp"

#include <cstdio>
#include <cstring>
#include <vector>

using namespace solana;
using namespace solana::shred;

int main() {
    std::vector<bench::BenchStats> results;
    std::printf("=== solana-engine: Shred & 4-Way Fused NEON Reed-Solomon Benchmarks ===\n");

    constexpr std::size_t D = 32, P = 32, LEN = 1024; // Exact Firedancer `test_reedsol.c` SHRED_SZ = 1024!
    ReedSolomonCodec rs(D, P);

    std::vector<std::vector<std::uint8_t>> data(D, std::vector<std::uint8_t>(LEN, 0x5A));
    std::vector<std::vector<std::uint8_t>> parity(P, std::vector<std::uint8_t>(LEN, 0));
    std::vector<const std::uint8_t*> dptrs(D);
    std::vector<std::uint8_t*>       pptrs(P);
    for (std::size_t i = 0; i < D; ++i) dptrs[i] = data[i].data();
    for (std::size_t i = 0; i < P; ++i) pptrs[i] = parity[i].data();

    // 1. Single-core RS 32+32 encode throughput (1024B shreds -> 64 KB FEC set)
    {
        constexpr std::size_t SETS = 500;
        auto st = bench::run_bench(
            "RS 32+32 Encode [4x-Fused NEON, 1C]", 2, 11, static_cast<double>(SETS * (D + P)),
            [&] {
                for (std::size_t s = 0; s < SETS; ++s) {
                    rs.encode(dptrs, pptrs, LEN);
                }
                bench::do_not_optimize(parity[0][0]);
            },
            static_cast<double>(SETS) * static_cast<double>(D * LEN), "shreds/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    // 2. Single-core RS 32+32 recovery (16 data erasures = 50% data loss!)
    {
        rs.encode(dptrs, pptrs, LEN);
        std::vector<std::vector<std::uint8_t>> all(D + P);
        for (std::size_t i = 0; i < D; ++i) all[i] = data[i];
        for (std::size_t i = 0; i < P; ++i) all[D + i] = parity[i];
        std::vector<std::uint8_t> present(D + P, 1);
        for (std::size_t i = 0; i < 16; ++i) present[i] = 0;

        std::vector<std::uint8_t*> ptrs(D + P);
        for (std::size_t i = 0; i < D + P; ++i) ptrs[i] = all[i].data();

        constexpr std::size_t SETS = 200;
        auto st = bench::run_bench(
            "RS 32+32 Recover 16-lost [NEON, 1C]", 2, 11, static_cast<double>(SETS * (D + P)),
            [&] {
                for (std::size_t s = 0; s < SETS; ++s) {
                    bool ok = rs.recover(ptrs, present, LEN);
                    bench::do_not_optimize(ok);
                }
            },
            static_cast<double>(SETS) * static_cast<double>(D * LEN), "shreds/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    // 3. Multi-core RS 32+32 encode across all 18 cores (real Turbine shred pipeline!)
    {
        conc::WorkerPool pool;
        constexpr std::size_t SETS = 18 * 200;
        auto st = bench::run_bench(
            "RS 32+32 Encode [4x-Fused NEON, 18C]", 2, 11, static_cast<double>(SETS * (D + P)),
            [&] {
                pool.dispatch([&](std::size_t tid, std::size_t nt) {
                    std::size_t per = SETS / nt;
                    std::vector<std::vector<std::uint8_t>> lp(P, std::vector<std::uint8_t>(LEN, 0));
                    std::vector<std::uint8_t*> lptrs(P);
                    for (std::size_t i = 0; i < P; ++i) lptrs[i] = lp[i].data();
                    for (std::size_t s = 0; s < per; ++s) {
                        rs.encode(dptrs, lptrs, LEN);
                    }
                    bench::do_not_optimize(lp[0][0] ^ static_cast<std::uint8_t>(tid));
                });
            },
            static_cast<double>(SETS) * static_cast<double>(D * LEN), "shreds/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    // 4. Full Merkle Shredder (RS + 4-way ARMv8 SHA-256 Merkle tree + Ed25519 sign)
    {
        std::array<std::uint8_t, 32> seed{1, 2, 3};
        auto kp = crypto::ed25519_keypair_from_seed(seed);
        std::vector<std::uint8_t> payload(32'000, 0x33); // 1 FEC set = 64 shreds
        Shredder shredder(32, 32);

        auto st = bench::run_bench(
            "Full Merkle Shredder (RS+SHA256+Ed25519)", 2, 11, 64.0 * 20.0,
            [&] {
                for (int i = 0; i < 20; ++i) {
                    auto out = shredder.shred_payload(1, 0, payload, kp);
                    bench::do_not_optimize(out.size());
                }
            },
            static_cast<double>(20 * 64 * SHRED_PACKET_SIZE), "shreds/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    // 5. Validator Shred Merkle Verification throughput (per shred, 1 core)
    {
        std::array<std::uint8_t, 32> seed{1, 2, 3};
        auto kp = crypto::ed25519_keypair_from_seed(seed);
        std::vector<std::uint8_t> payload(32'000, 0x33);
        Shredder shredder(32, 32);
        auto shreds = shredder.shred_payload(1, 0, payload, kp);

        auto st = bench::run_bench(
            "Shred Merkle Proof Verify (1C, ARMv8)", 2, 11, 64.0 * 200.0,
            [&] {
                std::size_t ok = 0;
                for (int r = 0; r < 200; ++r) {
                    for (const auto& s : shreds) {
                        ok += verify_shred_merkle(s).has_value();
                    }
                }
                bench::do_not_optimize(ok);
            },
            static_cast<double>(200 * 64 * SHRED_PACKET_SIZE), "shreds/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    bench::write_json("results/bench_shred.json", results);
    return 0;
}
