// ============================================================================
// engines/networking/bench_networking.cpp — Packet Ring, QUIC & UDP Benchmarks
// ============================================================================

#include "bench_harness.hpp"
#include "networking_engine.hpp"

#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <vector>

using namespace solana;
using namespace solana::net;

int main() {
    std::vector<bench::BenchStats> results;
    std::printf("=== solana-engine: Networking & QUIC Engine Benchmarks ===\n");

    // 1. Zero-Copy Tile Ring + SIMD Packet Classifier (100k × 1228B Shred/QUIC packets)
    {
        PacketPool<2048> pool;
        conc::SpscRing<std::uint32_t, 2048> ring;
        std::vector<std::uint32_t> batch(64);
        for (std::size_t i = 0; i < 64; ++i) {
            batch[i] = pool.alloc().value();
            pool[batch[i]].len = 1228;
            pool[batch[i]].data[64] = (i & 1) ? 0x86U : 0x46U;
        }
        constexpr std::size_t PKTS = 64 * 2000;
        auto st = bench::run_bench(
            "Zero-Copy Ring + Classifier (1228B)", 2, 11, static_cast<double>(PKTS),
            [&] {
                std::uint32_t out[64];
                for (int r = 0; r < 2000; ++r) {
                    (void)ring.try_push_batch(batch.data(), 64);
                    std::size_t n = ring.try_pop_batch(out, 64);
                    classify_packets_batch(&pool[0], out, n);
                    bench::do_not_optimize(pool[out[0]].kind);
                }
            },
            static_cast<double>(PKTS) * 1228.0, "pkts/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    // 2. QUIC Short-Header Transaction Ingestion (256B Solana tx in 1 QUIC packet)
    {
        QuicEngine::Config cfg;
        cfg.max_pkts_per_conn_window = 100'000'000ULL;
        QuicEngine q(cfg);

        std::vector<std::vector<std::uint8_t>> pkts(1024);
        std::vector<std::uint8_t> payload(256, 0x42);
        for (std::size_t i = 0; i < 1024; ++i) {
            pkts[i] = QuicEngine::encode_short_stream_packet(
                1000 + (i % 64), static_cast<std::uint32_t>(i), i * 4, 0, payload, true);
        }

        constexpr std::size_t OPS = 1024 * 50;
        auto st = bench::run_bench(
            "QUIC Short-Header Stream Parse (256B)", 2, 11, static_cast<double>(OPS),
            [&] {
                std::size_t total_b = 0;
                for (int r = 0; r < 50; ++r) {
                    for (const auto& p : pkts) {
                        (void)q.process_packet(p, [&](auto, auto, std::span<const std::uint8_t> s) {
                            total_b += s.size();
                        });
                    }
                }
                bench::do_not_optimize(total_b);
            },
            static_cast<double>(OPS) * static_cast<double>(pkts[0].size()), "pkts/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    // 3. Real OS Loopback UDP Batch Send+Recv (1228B Solana Shred Datagrams!)
    {
        UdpBatchSocket tx_sock, rx_sock;
        tx_sock.bind_ipv4(0, true);
        rx_sock.bind_ipv4(0, true);

        PacketPool<256> pool;
        std::uint32_t tx_idx[32], rx_idx[32];
        for (int i = 0; i < 32; ++i) {
            tx_idx[i] = pool.alloc().value();
            rx_idx[i] = pool.alloc().value();
            pool[tx_idx[i]].len = 1228;
            pool[tx_idx[i]].data[64] = 0x86U;
        }
        constexpr std::size_t PKTS = 32 * 500;
        auto st = bench::run_bench(
            "OS Loopback UDP Send+Recv (1228B)", 1, 9, static_cast<double>(PKTS),
            [&] {
                std::size_t got = 0;
                for (int r = 0; r < 500; ++r) {
                    (void)tx_sock.send_batch_ipv4(INADDR_LOOPBACK, rx_sock.local_port(),
                                                  &pool[0], tx_idx, 32);
                    got += rx_sock.recv_batch(&pool[0], rx_idx, 32);
                }
                bench::do_not_optimize(got);
            },
            static_cast<double>(PKTS) * 1228.0, "pkts/s");
        bench::print_stats(st);
        results.push_back(st);
    }

    bench::write_json("results/bench_networking.json", results);
    return 0;
}
