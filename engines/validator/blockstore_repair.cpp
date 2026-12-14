// ============================================================================
// engines/validator/blockstore_repair.cpp — Blockstore, Turbine & Repair Impl
// ============================================================================

#include "blockstore_repair.hpp"

#include <arpa/inet.h>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace solana::validator {

// ============================================================================
// Blockstore (Indexed + Optional Persistent Append WAL)
// ============================================================================
Blockstore::~Blockstore() {
    if (wal_fd_ >= 0) {
        ::close(wal_fd_);
        wal_fd_ = -1;
    }
}

bool Blockstore::enable_persistence(const std::string& wal_path) {
    std::lock_guard<std::mutex> lk(mu_);
    if (wal_fd_ >= 0) ::close(wal_fd_);
    wal_fd_ = ::open(wal_path.c_str(), O_CREAT | O_WRONLY | O_APPEND, 0644);
    return wal_fd_ >= 0;
}

bool Blockstore::load_from_disk(const std::string& wal_path) {
    int fd = ::open(wal_path.c_str(), O_RDONLY);
    if (fd < 0) return false;

    std::lock_guard<std::mutex> lk(mu_);
    std::uint8_t hdr[8 + 8 + 32 + 4];
    while (::read(fd, hdr, sizeof(hdr)) == static_cast<ssize_t>(sizeof(hdr))) {
        SlotEntry e;
        e.slot                   = load_le64(hdr + 0);
        e.serialized_block_bytes = static_cast<std::size_t>(load_le64(hdr + 8));
        std::memcpy(e.bank_hash.data(), hdr + 16, 32);
        std::uint32_t cnt = load_le32(hdr + 48);
        e.shreds.resize(cnt);
        bool ok = true;
        for (std::uint32_t i = 0; i < cnt; ++i) {
            if (::read(fd, e.shreds[i].raw.data(), shred::SHRED_PACKET_SIZE) !=
                static_cast<ssize_t>(shred::SHRED_PACKET_SIZE)) {
                ok = false;
                break;
            }
        }
        if (!ok) break;
        slots_[e.slot] = std::move(e);
    }
    ::close(fd);
    return true;
}

void Blockstore::insert_slot_shreds(Slot slot,
                                    std::size_t serialized_block_bytes,
                                    const Hash& bank_hash,
                                    std::span<const shred::ShredPacket> shreds) {
    std::lock_guard<std::mutex> lk(mu_);
    SlotEntry e;
    e.slot                   = slot;
    e.serialized_block_bytes = serialized_block_bytes;
    e.bank_hash              = bank_hash;
    e.shreds.assign(shreds.begin(), shreds.end());

    if (wal_fd_ >= 0) {
        std::uint8_t hdr[8 + 8 + 32 + 4];
        store_le64(hdr + 0, slot);
        store_le64(hdr + 8, static_cast<std::uint64_t>(serialized_block_bytes));
        std::memcpy(hdr + 16, bank_hash.data(), 32);
        store_le32(hdr + 48, static_cast<std::uint32_t>(shreds.size()));
        (void)::write(wal_fd_, hdr, sizeof(hdr));
        for (const auto& s : shreds) {
            (void)::write(wal_fd_, s.raw.data(), shred::SHRED_PACKET_SIZE);
        }
    }
    slots_[slot] = std::move(e);
}

std::optional<Blockstore::SlotEntry> Blockstore::get_slot(Slot slot) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = slots_.find(slot);
    return (it != slots_.end()) ? std::optional<SlotEntry>(it->second) : std::nullopt;
}

std::optional<shred::ShredPacket> Blockstore::get_shred(Slot slot, std::size_t idx) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = slots_.find(slot);
    if (it == slots_.end() || idx >= it->second.shreds.size()) return std::nullopt;
    return it->second.shreds[idx];
}

std::size_t Blockstore::slot_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return slots_.size();
}

// ============================================================================
// RepairAndTurbineService
// ============================================================================
namespace {
int bind_udp_sock(std::uint16_t port, bool loopback_only, std::uint16_t& out_port) {
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int fl = ::fcntl(fd, F_GETFL, 0);
    ::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int buf_sz = 4 * 1024 * 1024;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));

    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(port);
    addr.sin_addr.s_addr = htonl(loopback_only ? INADDR_LOOPBACK : INADDR_ANY);
    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        ::close(fd);
        return -1;
    }
    socklen_t alen = sizeof(addr);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &alen) == 0) {
        out_port = ntohs(addr.sin_port);
    }
    return fd;
}
} // namespace

RepairAndTurbineService::RepairAndTurbineService(const crypto::Keypair& identity)
    : identity_(identity) {}

RepairAndTurbineService::~RepairAndTurbineService() {
    stop();
}

bool RepairAndTurbineService::start(std::uint16_t tvu_port, std::uint16_t repair_port, bool loopback_only) {
    tvu_fd_ = bind_udp_sock(tvu_port, loopback_only, tvu_port_);
    if (tvu_fd_ < 0) return false;
    repair_fd_ = bind_udp_sock(repair_port, loopback_only, repair_port_);
    if (repair_fd_ < 0) {
        ::close(tvu_fd_);
        tvu_fd_ = -1;
        return false;
    }
    return true;
}

void RepairAndTurbineService::stop() {
    if (tvu_fd_ >= 0)    { ::close(tvu_fd_);    tvu_fd_    = -1; }
    if (repair_fd_ >= 0) { ::close(repair_fd_); repair_fd_ = -1; }
}

void RepairAndTurbineService::send_udp(int fd, std::uint32_t ipv4, std::uint16_t port,
                                       std::span<const std::uint8_t> data) noexcept {
    if (fd < 0 || port == 0) return;
    sockaddr_in dst{};
    dst.sin_family      = AF_INET;
    dst.sin_port        = htons(port);
    dst.sin_addr.s_addr = htonl(ipv4);
    (void)::sendto(fd, data.data(), data.size(), 0,
                   reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
}

std::size_t RepairAndTurbineService::turbine_broadcast(Slot slot,
                                                       std::size_t serialized_block_bytes,
                                                       std::span<const shred::ShredPacket> shreds,
                                                       std::span<const ContactInfo> peers,
                                                       std::uint32_t drop_percent) {
    if (tvu_fd_ < 0) return 0;
    // Wire frame: [1B tag=TurbineShred][8B slot][8B block_bytes][1228B ShredPacket] = 1245 bytes
    constexpr std::size_t kFrameSz = 1 + 8 + 8 + shred::SHRED_PACKET_SIZE;
    std::uint8_t frame[kFrameSz];
    frame[0] = static_cast<std::uint8_t>(RepairMsgType::TurbineShred);
    store_le64(frame + 1, slot);
    store_le64(frame + 9, static_cast<std::uint64_t>(serialized_block_bytes));

    std::size_t sent = 0;
    for (std::size_t i = 0; i < shreds.size(); ++i) {
        // Optional deterministic simulated packet drop for lossy Turbine testing
        if (drop_percent > 0 && ((i * 37 + slot * 13) % 100) < drop_percent) {
            continue;
        }
        std::memcpy(frame + 17, shreds[i].raw.data(), shred::SHRED_PACKET_SIZE);
        for (const auto& p : peers) {
            if (p.identity == identity_.pubkey || p.tvu_port == 0) continue;
            send_udp(tvu_fd_, p.ipv4, p.tvu_port, frame);
            ++sent;
        }
    }
    return sent;
}

void RepairAndTurbineService::request_slot_repair(std::uint32_t peer_ipv4,
                                                  std::uint16_t peer_repair_port,
                                                  Slot slot) {
    // Wire: [1B tag][8B slot][4B idx=0][32B pubkey][64B sig] = 109 bytes
    std::uint8_t req[109];
    req[0] = static_cast<std::uint8_t>(RepairMsgType::RequestSlotAll);
    store_le64(req + 1, slot);
    store_le32(req + 9, 0);
    std::memcpy(req + 13, identity_.pubkey.data(), 32);
    Signature sig = crypto::ed25519_sign(identity_, {req, 45});
    std::memcpy(req + 45, sig.data(), 64);
    send_udp(repair_fd_, peer_ipv4, peer_repair_port, req);
}

void RepairAndTurbineService::request_shred_repair(std::uint32_t peer_ipv4,
                                                   std::uint16_t peer_repair_port,
                                                   Slot slot,
                                                   std::uint32_t shred_idx) {
    std::uint8_t req[109];
    req[0] = static_cast<std::uint8_t>(RepairMsgType::RequestShred);
    store_le64(req + 1, slot);
    store_le32(req + 9, shred_idx);
    std::memcpy(req + 13, identity_.pubkey.data(), 32);
    Signature sig = crypto::ed25519_sign(identity_, {req, 45});
    std::memcpy(req + 45, sig.data(), 64);
    send_udp(repair_fd_, peer_ipv4, peer_repair_port, req);
}

std::size_t RepairAndTurbineService::poll_once(const Blockstore& blockstore,
                                               const std::function<void(const ReceivedShred&)>& on_shred) {
    std::size_t count = 0;
    constexpr std::size_t kFrameSz = 1 + 8 + 8 + shred::SHRED_PACKET_SIZE;
    std::uint8_t buf[1500];

    // 1. Drain TVU socket (live Turbine shreds!)
    if (tvu_fd_ >= 0) {
        for (int i = 0; i < 256; ++i) {
            ssize_t n = ::recvfrom(tvu_fd_, buf, sizeof(buf), 0, nullptr, nullptr);
            if (n <= 0) break;
            if (static_cast<std::size_t>(n) == kFrameSz &&
                buf[0] == static_cast<std::uint8_t>(RepairMsgType::TurbineShred)) {
                ReceivedShred rs;
                rs.slot = load_le64(buf + 1);
                rs.serialized_block_bytes = static_cast<std::size_t>(load_le64(buf + 9));
                std::memcpy(rs.packet.raw.data(), buf + 17, shred::SHRED_PACKET_SIZE);
                rs.from_repair = false;
                if (on_shred) on_shred(rs);
                ++count;
            }
        }
    }

    // 2. Drain Repair socket (both incoming requests from peers AND responses to our requests!)
    if (repair_fd_ >= 0) {
        for (int i = 0; i < 256; ++i) {
            sockaddr_in src{};
            socklen_t slen = sizeof(src);
            ssize_t n = ::recvfrom(repair_fd_, buf, sizeof(buf), 0,
                                   reinterpret_cast<sockaddr*>(&src), &slen);
            if (n <= 0) break;
            ++count;

            const auto type = static_cast<RepairMsgType>(buf[0]);
            if (type == RepairMsgType::RepairShred && static_cast<std::size_t>(n) == kFrameSz) {
                ReceivedShred rs;
                rs.slot = load_le64(buf + 1);
                rs.serialized_block_bytes = static_cast<std::size_t>(load_le64(buf + 9));
                std::memcpy(rs.packet.raw.data(), buf + 17, shred::SHRED_PACKET_SIZE);
                rs.from_repair = true;
                if (on_shred) on_shred(rs);
            } else if ((type == RepairMsgType::RequestSlotAll || type == RepairMsgType::RequestShred) &&
                       n >= 109) {
                // Verify requester's Ed25519 signature before serving repair bandwidth!
                Pubkey req_pk;
                Signature req_sig;
                std::memcpy(req_pk.data(), buf + 13, 32);
                std::memcpy(req_sig.data(), buf + 45, 64);
                if (!crypto::ed25519_verify(req_pk, {buf, 45}, req_sig)) continue;

                Slot slot = load_le64(buf + 1);
                std::uint32_t idx = load_le32(buf + 9);
                auto maybe_slot = blockstore.get_slot(slot);
                if (!maybe_slot) continue;

                std::uint8_t resp[kFrameSz];
                resp[0] = static_cast<std::uint8_t>(RepairMsgType::RepairShred);
                store_le64(resp + 1, slot);
                store_le64(resp + 9, static_cast<std::uint64_t>(maybe_slot->serialized_block_bytes));

                std::uint32_t peer_ip   = ntohl(src.sin_addr.s_addr);
                std::uint16_t peer_port = ntohs(src.sin_port);

                if (type == RepairMsgType::RequestShred) {
                    if (idx < maybe_slot->shreds.size()) {
                        std::memcpy(resp + 17, maybe_slot->shreds[idx].raw.data(), shred::SHRED_PACKET_SIZE);
                        send_udp(repair_fd_, peer_ip, peer_port, resp);
                    }
                } else {
                    // RequestSlotAll: serve all data shreds (and coding shreds) for the slot!
                    for (const auto& sh : maybe_slot->shreds) {
                        std::memcpy(resp + 17, sh.raw.data(), shred::SHRED_PACKET_SIZE);
                        send_udp(repair_fd_, peer_ip, peer_port, resp);
                    }
                }
            }
        }
    }
    return count;
}

} // namespace solana::validator
