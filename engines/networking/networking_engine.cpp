// ============================================================================
// engines/networking/networking_engine.cpp — Batched UDP, SIMD Classifier & QUIC
// ============================================================================

#include "networking_engine.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace solana::net {

void classify_packets_batch(PacketSlot* slots,
                            const std::uint32_t* indices,
                            std::size_t count) noexcept {
    for (std::size_t i = 0; i < count; ++i) {
        PacketSlot& p = slots[indices[i]];
        if (p.len < 14 || p.len > MAX_PACKET_BYTES) [[unlikely]] {
            p.kind = PacketKind::Malformed;
            continue;
        }
        // Check Solana Shred header (1,228B packet with variant at byte 64)
        if (p.len == 1228) {
            std::uint8_t v = p.data[64] & 0xF0U;
            if (v == 0x80U)      { p.kind = PacketKind::ShredData;   continue; }
            if (v == 0x40U)      { p.kind = PacketKind::ShredCoding; continue; }
        }
        // RFC 9000 QUIC header form bit (bit 7 = 1 -> Long Header; bit 7 = 0, bit 6 = 1 -> Short Header)
        std::uint8_t b0 = p.data[0];
        if ((b0 & 0xC0U) == 0xC0U)      p.kind = PacketKind::QuicLong;
        else if ((b0 & 0xC0U) == 0x40U) p.kind = PacketKind::QuicShort;
        else                            p.kind = PacketKind::Unknown;
    }
}

// ============================================================================
// RFC 9000 Variable-Length Integer Codec
// ============================================================================
std::size_t QuicVarInt::encode(std::uint64_t val, std::uint8_t* out) noexcept {
    if (val < (1ULL << 6)) {
        out[0] = static_cast<std::uint8_t>(val);
        return 1;
    }
    if (val < (1ULL << 14)) {
        out[0] = static_cast<std::uint8_t>(0x40U | (val >> 8));
        out[1] = static_cast<std::uint8_t>(val & 0xFFU);
        return 2;
    }
    if (val < (1ULL << 30)) {
        out[0] = static_cast<std::uint8_t>(0x80U | (val >> 24));
        out[1] = static_cast<std::uint8_t>((val >> 16) & 0xFFU);
        out[2] = static_cast<std::uint8_t>((val >> 8) & 0xFFU);
        out[3] = static_cast<std::uint8_t>(val & 0xFFU);
        return 4;
    }
    out[0] = static_cast<std::uint8_t>(0xC0U | ((val >> 56) & 0x3FU));
    for (int i = 1; i < 8; ++i) {
        out[i] = static_cast<std::uint8_t>((val >> (56 - 8 * i)) & 0xFFU);
    }
    return 8;
}

std::optional<std::uint64_t> QuicVarInt::decode(std::span<const std::uint8_t> buf,
                                                std::size_t& off) noexcept {
    if (off >= buf.size()) return std::nullopt;
    std::uint8_t first = buf[off];
    std::size_t len = std::size_t(1) << (first >> 6);
    if (off + len > buf.size()) return std::nullopt;
    std::uint64_t v = first & 0x3FU;
    for (std::size_t i = 1; i < len; ++i) {
        v = (v << 8) | buf[off + i];
    }
    off += len;
    return v;
}

// ============================================================================
// QuicEngine
// ============================================================================
QuicEngine::QuicEngine(Config cfg) : cfg_(cfg) {
    conns_.reserve(256);
}

std::vector<std::uint8_t>
QuicEngine::encode_short_stream_packet(std::uint64_t dcid,
                                       std::uint32_t pkt_num,
                                       std::uint64_t stream_id,
                                       std::uint64_t stream_offset,
                                       std::span<const std::uint8_t> payload,
                                       bool fin) {
    std::vector<std::uint8_t> pkt;
    pkt.reserve(32 + payload.size());
    pkt.push_back(0x43U); // Short Header, fixed bit=1, 4-byte packet number

    std::uint8_t tmp[8];
    store_le64(tmp, dcid);
    pkt.insert(pkt.end(), tmp, tmp + 8);
    // 4-byte BE packet number
    pkt.push_back(static_cast<std::uint8_t>(pkt_num >> 24));
    pkt.push_back(static_cast<std::uint8_t>(pkt_num >> 16));
    pkt.push_back(static_cast<std::uint8_t>(pkt_num >> 8));
    pkt.push_back(static_cast<std::uint8_t>(pkt_num));

    std::uint8_t ftype = 0x08U | 0x02U | (stream_offset > 0 ? 0x04U : 0x00U) | (fin ? 0x01U : 0x00U);
    pkt.push_back(ftype);

    std::size_t n = QuicVarInt::encode(stream_id, tmp);
    pkt.insert(pkt.end(), tmp, tmp + n);
    if (stream_offset > 0) {
        n = QuicVarInt::encode(stream_offset, tmp);
        pkt.insert(pkt.end(), tmp, tmp + n);
    }
    n = QuicVarInt::encode(payload.size(), tmp);
    pkt.insert(pkt.end(), tmp, tmp + n);
    pkt.insert(pkt.end(), payload.begin(), payload.end());
    return pkt;
}

void QuicEngine::reset_rate_limits() noexcept {
    for (auto& [_, c] : conns_) c.pkts_in_window = 0;
}

// ============================================================================
// UdpBatchSocket (Non-blocking POSIX UDP + large kernel buffers)
// ============================================================================
UdpBatchSocket::~UdpBatchSocket() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

bool UdpBatchSocket::bind_ipv4(std::uint16_t port, bool loopback_only) {
    fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd_ < 0) return false;

    int flags = ::fcntl(fd_, F_GETFL, 0);
    ::fcntl(fd_, F_SETFL, flags | O_NONBLOCK);

    int buf_sz = 4 * 1024 * 1024; // 4 MiB socket buffers to absorb microbursts
    ::setsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    ::setsockopt(fd_, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(port);
    addr.sin_addr.s_addr = htonl(loopback_only ? INADDR_LOOPBACK : INADDR_ANY);

    if (::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        ::close(fd_);
        fd_ = -1;
        return false;
    }
    socklen_t alen = sizeof(addr);
    if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &alen) == 0) {
        local_port_ = ntohs(addr.sin_port);
    }
    return true;
}

std::size_t UdpBatchSocket::send_batch_ipv4(std::uint32_t dst_ipv4,
                                            std::uint16_t dst_port,
                                            const PacketSlot* slots,
                                            const std::uint32_t* indices,
                                            std::size_t count) noexcept {
    if (fd_ < 0 || count == 0) return 0;
    sockaddr_in dst{};
    dst.sin_family      = AF_INET;
    dst.sin_port        = htons(dst_port);
    dst.sin_addr.s_addr = htonl(dst_ipv4);

    std::size_t sent = 0;
#if defined(__linux__)
    // Real Linux sendmmsg(): transmits up to 64 UDP datagrams in ONE syscall!
    constexpr std::size_t kBatch = 64;
    struct ::mmsghdr msgs[kBatch];
    struct ::iovec   iovs[kBatch];
    while (sent < count) {
        const std::size_t chunk = std::min<std::size_t>(count - sent, kBatch);
        for (std::size_t i = 0; i < chunk; ++i) {
            const PacketSlot& p = slots[indices[sent + i]];
            iovs[i].iov_base = const_cast<std::uint8_t*>(p.data.data());
            iovs[i].iov_len  = p.len;
            std::memset(&msgs[i], 0, sizeof(msgs[i]));
            msgs[i].msg_hdr.msg_name    = &dst;
            msgs[i].msg_hdr.msg_namelen = sizeof(dst);
            msgs[i].msg_hdr.msg_iov     = &iovs[i];
            msgs[i].msg_hdr.msg_iovlen  = 1;
        }
        int r = ::sendmmsg(fd_, msgs, static_cast<unsigned int>(chunk), MSG_DONTWAIT);
        if (r <= 0) break;
        sent += static_cast<std::size_t>(r);
        if (static_cast<std::size_t>(r) < chunk) break;
    }
    return sent;
#else
    for (std::size_t i = 0; i < count; ++i) {
        const PacketSlot& p = slots[indices[i]];
        ssize_t r = ::sendto(fd_, p.data.data(), p.len, 0,
                             reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
        if (r < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            continue;
        }
        ++sent;
    }
    return sent;
#endif
}

std::size_t UdpBatchSocket::recv_batch(PacketSlot* slots,
                                       const std::uint32_t* dst_indices,
                                       std::size_t max_count) noexcept {
    if (fd_ < 0 || max_count == 0) return 0;
    std::size_t recvd = 0;
#if defined(__linux__)
    // Real Linux recvmmsg(): drains up to 64 UDP datagrams in ONE syscall!
    constexpr std::size_t kBatch = 64;
    struct ::mmsghdr  msgs[kBatch];
    struct ::iovec    iovs[kBatch];
    struct sockaddr_in srcs[kBatch];
    while (recvd < max_count) {
        const std::size_t chunk = std::min<std::size_t>(max_count - recvd, kBatch);
        for (std::size_t i = 0; i < chunk; ++i) {
            PacketSlot& p = slots[dst_indices[recvd + i]];
            iovs[i].iov_base = p.data.data();
            iovs[i].iov_len  = MAX_PACKET_BYTES;
            std::memset(&srcs[i], 0, sizeof(srcs[i]));
            std::memset(&msgs[i], 0, sizeof(msgs[i]));
            msgs[i].msg_hdr.msg_name    = &srcs[i];
            msgs[i].msg_hdr.msg_namelen = sizeof(srcs[i]);
            msgs[i].msg_hdr.msg_iov     = &iovs[i];
            msgs[i].msg_hdr.msg_iovlen  = 1;
        }
        int r = ::recvmmsg(fd_, msgs, static_cast<unsigned int>(chunk), MSG_DONTWAIT, nullptr);
        if (r <= 0) break;
        for (int i = 0; i < r; ++i) {
            PacketSlot& p = slots[dst_indices[recvd + static_cast<std::size_t>(i)]];
            p.len      = static_cast<std::uint16_t>(msgs[i].msg_len);
            p.src_ipv4 = ntohl(srcs[i].sin_addr.s_addr);
            p.src_port = ntohs(srcs[i].sin_port);
        }
        recvd += static_cast<std::size_t>(r);
        if (static_cast<std::size_t>(r) < chunk) break;
    }
    return recvd;
#else
    for (std::size_t i = 0; i < max_count; ++i) {
        PacketSlot& p = slots[dst_indices[i]];
        sockaddr_in src{};
        socklen_t slen = sizeof(src);
        ssize_t r = ::recvfrom(fd_, p.data.data(), MAX_PACKET_BYTES, 0,
                               reinterpret_cast<sockaddr*>(&src), &slen);
        if (r < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            continue;
        }
        p.len      = static_cast<std::uint16_t>(r);
        p.src_ipv4 = ntohl(src.sin_addr.s_addr);
        p.src_port = ntohs(src.sin_port);
        ++recvd;
    }
    return recvd;
#endif
}

} // namespace solana::net
