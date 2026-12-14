// ============================================================================
// engines/validator/bench_validator.cpp — Integrated End-to-End Stack Benchmark
// ============================================================================

#include "bench_harness.hpp"
#include "validator.hpp"

#include <cstdio>
#include <vector>

using namespace solana;
using namespace solana::accounts;
using namespace solana::exec;
using namespace solana::net;
using namespace solana::validator;

int main() {
    std::vector<bench::BenchStats> results;
    std::printf("=== solana-engine: Integrated 8-Engine Validator Pipeline Benchmark ===\n");

    std::array<std::uint8_t, 32> s1{1, 2, 3}, s2{4, 5, 6};
    auto lkp = crypto::ed25519_keypair_from_seed(s1);
    auto fkp = crypto::ed25519_keypair_from_seed(s2);
    Hash gb = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("gb"), 2);
    Hash gp = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("gp"), 2);

    ValidatorNode leader(lkp, gb, gp);
    ValidatorNode follower(fkp, gb, gp);

    constexpr std::size_t N_TX = 256;
    std::vector<Pubkey> pks(N_TX * 2);
    for (std::size_t i = 0; i < pks.size(); ++i) {
        pks[i] = Pubkey::from_u64(i + 1);
        Account a{100'000'000'000ULL, programs::SYSTEM_PROGRAM, false, 0, {}};
        leader.db().store(leader.db().root_fork(), pks[i], a);
        follower.db().store(follower.db().root_fork(), pks[i], a);
    }

    std::vector<std::vector<std::uint8_t>> quic_pkts;
    quic_pkts.reserve(N_TX);
    for (std::size_t i = 0; i < N_TX; ++i) {
        auto tx = ExecutionEngine::make_system_transfer(pks[2 * i], pks[2 * i + 1], 1000);
        auto wire = tx.serialize();
        quic_pkts.push_back(QuicEngine::encode_short_stream_packet(
            1 + (i % 16), static_cast<std::uint32_t>(i), i * 4, 0, wire, true));
    }

    prod::ProducerConfig pcfg;
    pcfg.ticks_per_slot = 4;
    pcfg.hashes_per_tick = 1000;

    Slot slot_counter = 1;
    auto st = bench::run_bench(
        "E2E Slot (QUIC->Exec->Shred->30%Loss->Replay)", 1, 7, static_cast<double>(N_TX),
        [&] {
            Slot s = slot_counter++;
            (void)leader.ingest_quic_packets(quic_pkts, false);
            auto lout = leader.produce_and_shred_slot(s, pcfg);
            // Drop 30% of shreds before follower recovery + replay!
            std::vector<shred::ShredPacket> lossy;
            lossy.reserve(lout.shreds.size());
            for (std::size_t i = 0; i < lout.shreds.size(); ++i) {
                if ((i % 64) < 19) continue;
                lossy.push_back(lout.shreds[i]);
            }
            auto frep = follower.receive_shreds_and_replay(
                s, lossy, leader.pubkey(), lout.serialized_block_bytes, false);
            bench::do_not_optimize(frep->bank_hash);
        },
        0.0, "tx/s");
    bench::print_stats(st);
    std::printf("  -> Full Leader+LossyShred+Follower E2E slot time: %.2f ms\n", st.median_ns / 1e6);
    results.push_back(st);

    bench::write_json("results/bench_validator.json", results);
    return 0;
}
