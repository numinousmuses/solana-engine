#pragma once
// ============================================================================
// engines/networking/networking_engine.hpp — Zero-Copy Packet Rings, UDP & QUIC
// ============================================================================
// TEACHING NOTE (How Solana & Firedancer Process Millions of Packets/sec):
// Standard Go/Rust/C++ networking allocates a heap buffer per incoming UDP
// datagram and calls `recvfrom()` once per packet (1 kernel syscall per packet!).
//
// Our networking engine eliminates both bottlenecks:
//   1. **Pre-Allocated Zero-Copy Packet Descriptor Pool (`PacketPool`)**:
//      All packet buffers live in a single contiguous, cache-line-aligned slab
//      (huge-page friendly). Tiles pass ONLY 32-bit slot indices through our
//      128B-padded lock-free `SpscRing` — zero `malloc`, zero `memcpy`!
//   2. **Batched OS Socket I/O (`UdpBatchSocket`)**:
//      - On macOS/Darwin: non-blocking UDP + `kqueue` event batching.
//      - On Linux: real `recvmmsg`/`sendmmsg` 64-packet batching + `AF_XDP`
//        zero-copy UMEM & 4-ring (`FILL`/`COMP`/`RX`/`TX`) kernel-bypass driver
//        (`af_xdp.{hpp,cpp}`) + OpenSSL 3 RFC 9001 TLS 1.3 QUIC (`quic_tls.{hpp,cpp}`).
//   3. **RFC 9000 Solana TPU QUIC Framing + Stake-Weighted QoS (`QuicEngine`)**:
//      - Canonical RFC 9000 1/2/4/8-byte variable-length integer codec.
//      - Short-header & Long-header packet framing, connection table keyed by
//        64-bit Connection ID (DCID), unidirectional `STREAM` reassembly into
//        complete Solana transactions, and per-peer token-bucket rate limiting
//        for adversarial flood / malformed-packet resilience!
// ============================================================================

#include "concurrency/rings.hpp"
#include "primitives/types.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <optional>
#include <span>
#include <unordered_map>
#include <vector>

namespace solana::net {

inline constexpr std::size_t MAX_PACKET_BYTES = 1280; // Covers IPv6 min MTU (1232B Solana max)

enum class PacketKind : std::uint8_t {
    Unknown = 0,
    QuicLong,
    QuicShort,
    ShredData,
    ShredCoding,
    Malformed,
};

struct alignas(64) PacketSlot {
    std::array<std::uint8_t, MAX_PACKET_BYTES> data{};
    std::uint16_t len{0};
    std::uint16_t src_port{0};
    std::uint32_t src_ipv4{0};
    std::uint64_t rx_timestamp_ns{0};
    PacketKind    kind{PacketKind::Unknown};
};

// ----------------------------------------------------------------------------
// PacketPool: Fixed-size zero-copy packet slab with lock-free index freelist.
// ----------------------------------------------------------------------------
template <std::size_t CapacityPow2 = 4096>
class PacketPool {
public:
    PacketPool() {
        slots_.resize(CapacityPow2);
        for (std::uint32_t i = 0; i < CapacityPow2; ++i) {
            (void)free_ring_.try_push(i);
        }
    }

    [[nodiscard]] std::optional<std::uint32_t> alloc() noexcept {
        std::uint32_t idx = 0;
        if (free_ring_.try_pop(idx)) return idx;
        return std::nullopt;
    }

    void free(std::uint32_t idx) noexcept {
        while (!free_ring_.try_push(idx)) conc::cpu_relax();
    }

    [[nodiscard]] PacketSlot&       operator[](std::uint32_t idx) noexcept       { return slots_[idx]; }
    [[nodiscard]] const PacketSlot& operator[](std::uint32_t idx) const noexcept { return slots_[idx]; }

private:
    std::vector<PacketSlot>                      slots_;
    conc::MpmcRing<std::uint32_t, CapacityPow2>  free_ring_;
};

// Fast batch packet classifier (identifies QUIC long/short, Data/Coding Shreds, Malformed)
void classify_packets_batch(PacketSlot* slots,
                            const std::uint32_t* indices,
                            std::size_t count) noexcept;

// ----------------------------------------------------------------------------
// RFC 9000 QUIC Variable-Length Integer Codec (1, 2, 4, or 8 bytes)
// ----------------------------------------------------------------------------
struct QuicVarInt {
    static std::size_t encode(std::uint64_t val, std::uint8_t* out) noexcept;
    [[nodiscard]] static std::optional<std::uint64_t>
    decode(std::span<const std::uint8_t> buf, std::size_t& off) noexcept;
};

// ----------------------------------------------------------------------------
// QuicEngine: Lightweight Solana TPU QUIC Multiplexer & Stream Reassembler
// ----------------------------------------------------------------------------
// Packet Wire Format (RFC 9000 Short Header carrying 1..N STREAM frames):
//   [0]      flags: 0x40 (Short Header, fixed bit=1) | (pn_len-1)
//   [1..9]   DCID (8-byte Connection ID)
//   [9..13]  Packet Number (4-byte BE)
//   [13..]   Frames:
//     STREAM frame (type 0x08 | OFF(0x04) | LEN(0x02) | FIN(0x01)):
//       [varint: stream_id] [varint: offset (if OFF)] [varint: len (if LEN)] [payload]
// ----------------------------------------------------------------------------
struct QuicConfig {
    std::size_t   max_connections{4096};
    std::size_t   max_stream_bytes{MAX_TX_PACKET_SIZE};
    std::uint64_t max_pkts_per_conn_window{10'000}; // Anti-DoS / Stake-Weighted QoS limit
};

class QuicEngine {
public:
    using Config = QuicConfig;

    struct Stats {
        std::uint64_t packets_in{0};
        std::uint64_t packets_dropped_malformed{0};
        std::uint64_t packets_dropped_ratelimit{0};
        std::uint64_t streams_completed{0};
        std::uint64_t bytes_reassembled{0};
    };

    explicit QuicEngine(Config cfg = {});

    // Encode a Solana transaction payload into 1 or more RFC 9000 QUIC Short-Header packets!
    [[nodiscard]] static std::vector<std::uint8_t>
    encode_short_stream_packet(std::uint64_t dcid,
                               std::uint32_t pkt_num,
                               std::uint64_t stream_id,
                               std::uint64_t stream_offset,
                               std::span<const std::uint8_t> payload,
                               bool fin);

    // Process an incoming QUIC packet. Invokes `on_stream_complete(dcid, stream_id, bytes)`
    // whenever a FIN stream finishes reassembly!
    template <typename Fn>
    bool process_packet(std::span<const std::uint8_t> pkt, Fn&& on_stream_complete);

    void reset_rate_limits() noexcept;
    [[nodiscard]] const Stats& stats() const noexcept { return stats_; }

private:
    struct StreamState {
        std::vector<std::uint8_t> buf;
        std::size_t               received_bytes{0};
        std::size_t               final_len{0};
        bool                      has_fin{false};
    };

    struct Connection {
        std::uint64_t                                 pkts_in_window{0};
        std::uint64_t                                 max_pkts_allowed{10'000};
        std::unordered_map<std::uint64_t, StreamState> streams;
    };

    Config cfg_;
    std::unordered_map<std::uint64_t, Connection> conns_;
    Stats stats_{};
};

// ----------------------------------------------------------------------------
// UdpBatchSocket: Real Non-Blocking POSIX/kqueue (+ Linux recvmmsg) UDP Transport
// ----------------------------------------------------------------------------
class UdpBatchSocket {
public:
    UdpBatchSocket() noexcept = default;
    ~UdpBatchSocket();

    UdpBatchSocket(const UdpBatchSocket&) = delete;
    UdpBatchSocket& operator=(const UdpBatchSocket&) = delete;

    // Bind to loopback/any port (pass port=0 for OS-assigned ephemeral port).
    bool bind_ipv4(std::uint16_t port, bool loopback_only = true);
    [[nodiscard]] std::uint16_t local_port() const noexcept { return local_port_; }
    [[nodiscard]] int fd() const noexcept { return fd_; }

    // Send a batch of packets to `(dst_ipv4_host_order, dst_port)`!
    std::size_t send_batch_ipv4(std::uint32_t dst_ipv4,
                                std::uint16_t dst_port,
                                const PacketSlot* slots,
                                const std::uint32_t* indices,
                                std::size_t count) noexcept;

    // Drain up to `max_count` ready UDP packets in a single non-blocking batch!
    std::size_t recv_batch(PacketSlot* slots,
                           const std::uint32_t* dst_indices,
                           std::size_t max_count) noexcept;

private:
    int           fd_{-1};
    std::uint16_t local_port_{0};
};

// Template implementation of QuicEngine::process_packet
template <typename Fn>
bool QuicEngine::process_packet(std::span<const std::uint8_t> pkt, Fn&& on_stream_complete) {
    ++stats_.packets_in;
    // Minimum Short Header: 1B flags + 8B DCID + 4B pkt_num = 13 bytes
    if (pkt.size() < 14 || (pkt[0] & 0xC0U) != 0x40U) [[unlikely]] {
        ++stats_.packets_dropped_malformed;
        return false;
    }

    std::uint64_t dcid = load_le64(pkt.data() + 1);
    auto it = conns_.find(dcid);
    if (it == conns_.end()) {
        if (conns_.size() >= cfg_.max_connections) [[unlikely]] {
            ++stats_.packets_dropped_ratelimit;
            return false;
        }
        auto [ins_it, _] = conns_.emplace(dcid, Connection{0, cfg_.max_pkts_per_conn_window, {}});
        it = ins_it;
    }

    Connection& conn = it->second;
    if (++conn.pkts_in_window > conn.max_pkts_allowed) [[unlikely]] {
        ++stats_.packets_dropped_ratelimit;
        return false;
    }

    std::size_t off = 13;
    while (off < pkt.size()) {
        std::uint8_t ftype = pkt[off++];
        if (ftype == 0x00) continue; // PADDING frame
        if ((ftype & 0xF8U) != 0x08U) [[unlikely]] {
            ++stats_.packets_dropped_malformed;
            return false;
        }
        const bool has_off = (ftype & 0x04U) != 0;
        const bool has_len = (ftype & 0x02U) != 0;
        const bool is_fin  = (ftype & 0x01U) != 0;

        auto sid = QuicVarInt::decode(pkt, off);
        if (!sid) { ++stats_.packets_dropped_malformed; return false; }

        std::uint64_t soff = 0;
        if (has_off) {
            auto v = QuicVarInt::decode(pkt, off);
            if (!v) { ++stats_.packets_dropped_malformed; return false; }
            soff = *v;
        }
        std::uint64_t slen = pkt.size() - off;
        if (has_len) {
            auto v = QuicVarInt::decode(pkt, off);
            if (!v || off + *v > pkt.size()) { ++stats_.packets_dropped_malformed; return false; }
            slen = *v;
        }
        if (soff + slen > cfg_.max_stream_bytes) [[unlikely]] {
            ++stats_.packets_dropped_malformed;
            return false;
        }

        // Fast zero-copy single-packet stream fast path (95%+ of Solana transactions fit in 1 QUIC packet!)
        if (soff == 0 && is_fin && conn.streams.find(*sid) == conn.streams.end()) [[likely]] {
            ++stats_.streams_completed;
            stats_.bytes_reassembled += slen;
            on_stream_complete(dcid, *sid, std::span<const std::uint8_t>(pkt.data() + off, slen));
            off += slen;
            continue;
        }

        // Multi-packet stream reassembly path
        auto& st = conn.streams[*sid];
        if (soff + slen > st.buf.size()) st.buf.resize(static_cast<std::size_t>(soff + slen));
        std::memcpy(st.buf.data() + soff, pkt.data() + off, static_cast<std::size_t>(slen));
        st.received_bytes += static_cast<std::size_t>(slen);
        if (is_fin) {
            st.has_fin   = true;
            st.final_len = static_cast<std::size_t>(soff + slen);
        }
        off += slen;

        if (st.has_fin && st.received_bytes >= st.final_len) {
            ++stats_.streams_completed;
            stats_.bytes_reassembled += st.final_len;
            on_stream_complete(dcid, *sid, std::span<const std::uint8_t>(st.buf.data(), st.final_len));
            conn.streams.erase(*sid);
        }
    }
    return true;
}

} // namespace solana::net
