// ============================================================================
// engines/networking/test_networking.cpp — Zero-Copy Rings, QUIC & UDP Tests
// ============================================================================

#include "networking_engine.hpp"
#include "test_macros.hpp"

#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <vector>

using namespace solana;
using namespace solana::net;

namespace {

void test_quic_varint_and_stream_reassembly() {
    // Roundtrip boundary values across 1, 2, 4, and 8-byte RFC 9000 varints
    const std::uint64_t vals[] = {0, 1, 63, 64, 16383, 16384, (1ULL << 30) - 1, (1ULL << 30), (1ULL << 60)};
    for (std::uint64_t v : vals) {
        std::uint8_t buf[8];
        std::size_t n = QuicVarInt::encode(v, buf);
        std::size_t off = 0;
        auto dec = QuicVarInt::decode({buf, n}, off);
        CHECK(dec.has_value() && *dec == v && off == n);
    }

    // Single-packet fast-path stream + Multi-packet split stream + Malformed + Rate limit
    QuicEngine::Config cfg;
    cfg.max_pkts_per_conn_window = 5;
    QuicEngine q(cfg);

    std::vector<std::uint8_t> tx_payload(300);
    for (std::size_t i = 0; i < tx_payload.size(); ++i) tx_payload[i] = static_cast<std::uint8_t>(i);

    // 1. Single-packet stream (fast zero-copy path!)
    auto pkt1 = QuicEngine::encode_short_stream_packet(0xABCD, 1, 4, 0, tx_payload, true);
    bool got1 = false;
    CHECK(q.process_packet(pkt1, [&](std::uint64_t dcid, std::uint64_t sid, std::span<const std::uint8_t> data) {
        CHECK(dcid == 0xABCD && sid == 4 && data.size() == tx_payload.size());
        CHECK(std::memcmp(data.data(), tx_payload.data(), tx_payload.size()) == 0);
        got1 = true;
    }));
    CHECK(got1);

    // 2. Two-packet fragmented stream (out-of-order!)
    auto frag2 = QuicEngine::encode_short_stream_packet(0xABCD, 3, 8, 150, {tx_payload.data() + 150, 150}, true);
    auto frag1 = QuicEngine::encode_short_stream_packet(0xABCD, 2, 8, 0,   {tx_payload.data(), 150}, false);
    bool got2 = false;
    CHECK(q.process_packet(frag2, [&](auto, auto, auto) { got2 = true; }));
    CHECK(!got2);
    CHECK(q.process_packet(frag1, [&](std::uint64_t, std::uint64_t sid, std::span<const std::uint8_t> data) {
        CHECK(sid == 8 && data.size() == 300);
        CHECK(std::memcmp(data.data(), tx_payload.data(), 300) == 0);
        got2 = true;
    }));
    CHECK(got2);

    // 3. Adversarial malformed/truncated packets MUST be rejected cleanly!
    const std::uint8_t junk[5] = {0x40, 1, 2, 3, 4};
    CHECK(!q.process_packet(junk, [](auto, auto, auto) {}));
    CHECK(q.stats().packets_dropped_malformed == 1);

    // 4. Per-connection DoS rate limit kicks in after 5 packets!
    for (int i = 0; i < 4; ++i) (void)q.process_packet(pkt1, [](auto, auto, auto) {});
    CHECK(q.stats().packets_dropped_ratelimit >= 1);

    std::printf("[PASS] test_quic_varint_and_stream_reassembly (+ malformed & rate-limit defense)\n");
}

void test_udp_loopback_batch_and_classifier() {
    UdpBatchSocket tx_sock, rx_sock;
    CHECK(tx_sock.bind_ipv4(0, true));
    CHECK(rx_sock.bind_ipv4(0, true));

    PacketPool<256> pool;
    std::vector<std::uint32_t> tx_idx(32), rx_idx(32);
    for (std::size_t i = 0; i < 32; ++i) {
        tx_idx[i] = pool.alloc().value();
        rx_idx[i] = pool.alloc().value();
        auto pkt = QuicEngine::encode_short_stream_packet(0x100 + i, static_cast<std::uint32_t>(i), 0, 0,
                                                          std::vector<std::uint8_t>(200, static_cast<std::uint8_t>(i)), true);
        std::memcpy(pool[tx_idx[i]].data.data(), pkt.data(), pkt.size());
        pool[tx_idx[i]].len = static_cast<std::uint16_t>(pkt.size());
    }

    std::size_t sent = tx_sock.send_batch_ipv4(INADDR_LOOPBACK, rx_sock.local_port(),
                                               &pool[0], tx_idx.data(), 32);
    CHECK(sent == 32);

    std::size_t recvd = rx_sock.recv_batch(&pool[0], rx_idx.data(), 32);
    CHECK(recvd == 32);

    classify_packets_batch(&pool[0], rx_idx.data(), recvd);
    for (std::size_t i = 0; i < recvd; ++i) {
        CHECK(pool[rx_idx[i]].kind == PacketKind::QuicShort);
        pool.free(tx_idx[i]);
        pool.free(rx_idx[i]);
    }
    std::printf("[PASS] test_udp_loopback_batch_and_classifier (32 real loopback UDP/QUIC pkts)\n");
}

} // namespace

int main() {
    test_quic_varint_and_stream_reassembly();
    test_udp_loopback_batch_and_classifier();
    std::printf("ALL Networking & QUIC Engine tests PASSED!\n");
    return 0;
}
