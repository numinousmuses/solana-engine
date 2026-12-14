// ============================================================================
// engines/validator/gossip.cpp — UDP CRDS Gossip Protocol Implementation
// ============================================================================

#include "gossip.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace solana::validator {

namespace {
std::uint64_t now_ms() noexcept {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
}
} // namespace

// ============================================================================
// ContactInfo Wire Serialization & Ed25519 Authentication
// ============================================================================
void ContactInfo::serialize(std::uint8_t out[kWireSize]) const noexcept {
    std::memcpy(out + 0, identity.data(), 32);
    store_le32(out + 32, ipv4);
    store_le16(out + 36, gossip_port);
    store_le16(out + 38, tpu_port);
    store_le16(out + 40, tvu_port);
    store_le16(out + 42, repair_port);
    store_le16(out + 44, snapshot_port);
    store_le16(out + 46, rpc_port);
    store_le16(out + 48, shred_version);
    store_le64(out + 50, wallclock_ms);
    std::memcpy(out + 58, signature.data(), 64);
}

void ContactInfo::sign(const crypto::Keypair& kp) noexcept {
    identity = kp.pubkey;
    std::uint8_t buf[kWireSize];
    serialize(buf);
    // Sign bytes [0..58] (everything except signature itself!)
    signature = crypto::ed25519_sign(kp, {buf, 58});
}

bool ContactInfo::verify() const noexcept {
    std::uint8_t buf[kWireSize];
    serialize(buf);
    return crypto::ed25519_verify(identity, {buf, 58}, signature);
}

std::optional<ContactInfo> ContactInfo::deserialize(std::span<const std::uint8_t> in) noexcept {
    if (in.size() < kWireSize) return std::nullopt;
    ContactInfo ci;
    std::memcpy(ci.identity.data(), in.data() + 0, 32);
    ci.ipv4          = load_le32(in.data() + 32);
    ci.gossip_port   = load_le16(in.data() + 36);
    ci.tpu_port      = load_le16(in.data() + 38);
    ci.tvu_port      = load_le16(in.data() + 40);
    ci.repair_port   = load_le16(in.data() + 42);
    ci.snapshot_port = load_le16(in.data() + 44);
    ci.rpc_port      = load_le16(in.data() + 46);
    ci.shred_version = load_le16(in.data() + 48);
    ci.wallclock_ms  = load_le64(in.data() + 50);
    std::memcpy(ci.signature.data(), in.data() + 58, 64);
    return ci;
}

// ============================================================================
// GossipService
// ============================================================================
GossipService::GossipService(const crypto::Keypair& identity, ContactInfo self_info)
    : identity_(identity), self_info_(self_info) {
    self_info_.identity = identity_.pubkey;
}

GossipService::~GossipService() {
    stop();
}

bool GossipService::start(std::uint16_t port, bool loopback_only) {
    std::lock_guard<std::mutex> lk(mu_);
    fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd_ < 0) return false;
    int fl = ::fcntl(fd_, F_GETFL, 0);
    ::fcntl(fd_, F_SETFL, fl | O_NONBLOCK);

    int buf_sz = 2 * 1024 * 1024;
    ::setsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    ::setsockopt(fd_, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));

    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(port);
    addr.sin_addr.s_addr = htonl(loopback_only ? INADDR_LOOPBACK : INADDR_ANY);
    if (::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        ::close(fd_);
        fd_ = -1;
        return false;
    }
    socklen_t alen = sizeof(addr);
    if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &alen) == 0) {
        self_info_.gossip_port = ntohs(addr.sin_port);
    }
    self_info_.wallclock_ms = now_ms();
    self_info_.sign(identity_);
    crds_contacts_[self_info_.identity] = self_info_;
    return true;
}

void GossipService::stop() {
    std::lock_guard<std::mutex> lk(mu_);
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

void GossipService::set_endpoints(std::uint16_t tpu_port, std::uint16_t tvu_port,
                                  std::uint16_t repair_port, std::uint16_t snapshot_port,
                                  std::uint16_t rpc_port) {
    std::lock_guard<std::mutex> lk(mu_);
    self_info_.tpu_port      = tpu_port;
    self_info_.tvu_port      = tvu_port;
    self_info_.repair_port   = repair_port;
    self_info_.snapshot_port = snapshot_port;
    self_info_.rpc_port      = rpc_port;
    self_info_.wallclock_ms  = std::max(self_info_.wallclock_ms + 1, now_ms());
    self_info_.sign(identity_);
    crds_contacts_[self_info_.identity] = self_info_;
}

ContactInfo GossipService::self_info() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return self_info_;
}

void GossipService::send_raw(std::uint32_t ipv4, std::uint16_t port,
                             std::span<const std::uint8_t> buf) noexcept {
    if (fd_ < 0 || port == 0) return;
    sockaddr_in dst{};
    dst.sin_family      = AF_INET;
    dst.sin_port        = htons(port);
    dst.sin_addr.s_addr = htonl(ipv4);
    (void)::sendto(fd_, buf.data(), buf.size(), 0,
                   reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
}

bool GossipService::upsert_contact_locked(const ContactInfo& ci) {
    if (ci.shred_version != self_info_.shred_version) return false;
    auto it = crds_contacts_.find(ci.identity);
    if (it != crds_contacts_.end() && it->second.wallclock_ms >= ci.wallclock_ms) {
        return false; // Duplicate or stale record
    }
    crds_contacts_[ci.identity] = ci;
    return true;
}

void GossipService::add_entrypoint(std::uint32_t ipv4, std::uint16_t gossip_port) {
    std::uint8_t pull_msg[1 + ContactInfo::kWireSize];
    {
        std::lock_guard<std::mutex> lk(mu_);
        entrypoints_.emplace_back(ipv4, gossip_port);
        self_info_.wallclock_ms = std::max(self_info_.wallclock_ms + 1, now_ms());
        self_info_.sign(identity_);
        crds_contacts_[self_info_.identity] = self_info_;
        pull_msg[0] = static_cast<std::uint8_t>(GossipMsgType::PullRequest);
        self_info_.serialize(pull_msg + 1);
    }
    send_raw(ipv4, gossip_port, pull_msg);
}

void GossipService::broadcast_self() {
    std::uint8_t msg[1 + ContactInfo::kWireSize];
    std::vector<std::pair<std::uint32_t, std::uint16_t>> targets;
    {
        std::lock_guard<std::mutex> lk(mu_);
        self_info_.wallclock_ms = std::max(self_info_.wallclock_ms + 1, now_ms());
        self_info_.sign(identity_);
        crds_contacts_[self_info_.identity] = self_info_;

        msg[0] = static_cast<std::uint8_t>(GossipMsgType::PushContactInfo);
        self_info_.serialize(msg + 1);

        for (const auto& [pk, ci] : crds_contacts_) {
            if (pk != self_info_.identity) targets.emplace_back(ci.ipv4, ci.gossip_port);
        }
        for (const auto& ep : entrypoints_) targets.push_back(ep);
    }
    for (auto [ip, port] : targets) {
        send_raw(ip, port, msg);
    }
}

void GossipService::broadcast_vote(const VoteRecord& vote) {
    std::uint8_t msg[1 + VoteRecord::kWireSize];
    msg[0] = static_cast<std::uint8_t>(GossipMsgType::PushVote);
    vote.serialize(msg + 1);

    std::vector<std::pair<std::uint32_t, std::uint16_t>> targets;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& [pk, ci] : crds_contacts_) {
            if (pk != self_info_.identity) targets.emplace_back(ci.ipv4, ci.gossip_port);
        }
        for (const auto& ep : entrypoints_) targets.push_back(ep);
    }
    for (auto [ip, port] : targets) {
        send_raw(ip, port, msg);
    }
}

std::size_t GossipService::poll_once(const std::function<void(const VoteRecord&)>& on_vote) {
    if (fd_ < 0) return 0;
    std::size_t processed = 0;
    std::uint8_t buf[1500];

    for (int iter = 0; iter < 128; ++iter) {
        sockaddr_in src{};
        socklen_t slen = sizeof(src);
        ssize_t n = ::recvfrom(fd_, buf, sizeof(buf), 0,
                               reinterpret_cast<sockaddr*>(&src), &slen);
        if (n <= 0) break;
        ++processed;

        const auto type = static_cast<GossipMsgType>(buf[0]);
        if (type == GossipMsgType::PushContactInfo &&
            static_cast<std::size_t>(n) >= 1 + ContactInfo::kWireSize) {
            auto ci = ContactInfo::deserialize({buf + 1, ContactInfo::kWireSize});
            if (ci && ci->verify()) {
                bool is_new = false;
                std::vector<std::pair<std::uint32_t, std::uint16_t>> relay_targets;
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    is_new = upsert_contact_locked(*ci);
                    if (is_new) {
                        for (const auto& [pk, peer] : crds_contacts_) {
                            if (pk != self_info_.identity && pk != ci->identity) {
                                relay_targets.emplace_back(peer.ipv4, peer.gossip_port);
                            }
                        }
                    }
                }
                // Gossip fanout: relay newly discovered/updated peer to other peers!
                if (is_new) {
                    for (auto [ip, port] : relay_targets) {
                        send_raw(ip, port, {buf, 1 + ContactInfo::kWireSize});
                    }
                }
            }
        } else if (type == GossipMsgType::PullRequest &&
                   static_cast<std::size_t>(n) >= 1 + ContactInfo::kWireSize) {
            auto req_ci = ContactInfo::deserialize({buf + 1, ContactInfo::kWireSize});
            if (req_ci && req_ci->verify()) {
                std::vector<ContactInfo> snapshot_contacts;
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    (void)upsert_contact_locked(*req_ci);
                    for (const auto& [_, ci] : crds_contacts_) snapshot_contacts.push_back(ci);
                }
                // Reply with every known ContactInfo in our CRDS table!
                std::uint8_t reply[1 + ContactInfo::kWireSize];
                reply[0] = static_cast<std::uint8_t>(GossipMsgType::PushContactInfo);
                for (const auto& ci : snapshot_contacts) {
                    ci.serialize(reply + 1);
                    send_raw(req_ci->ipv4, req_ci->gossip_port, reply);
                }
                // Also inform existing peers about the newly joined node!
                req_ci->serialize(reply + 1);
                for (const auto& ci : snapshot_contacts) {
                    if (ci.identity != self_info_.identity && ci.identity != req_ci->identity) {
                        send_raw(ci.ipv4, ci.gossip_port, reply);
                    }
                }
            }
        } else if (type == GossipMsgType::PushVote &&
                   static_cast<std::size_t>(n) >= 1 + VoteRecord::kWireSize) {
            auto v = VoteRecord::deserialize({buf + 1, VoteRecord::kWireSize});
            if (v && v->verify() && on_vote) {
                on_vote(*v);
            }
        }
    }
    return processed;
}

std::vector<ContactInfo> GossipService::peers() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<ContactInfo> out;
    out.reserve(crds_contacts_.size());
    for (const auto& [_, ci] : crds_contacts_) out.push_back(ci);
    return out;
}

std::optional<ContactInfo> GossipService::lookup_peer(const Pubkey& id) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = crds_contacts_.find(id);
    return (it != crds_contacts_.end()) ? std::optional<ContactInfo>(it->second) : std::nullopt;
}

std::size_t GossipService::peer_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return crds_contacts_.size();
}

} // namespace solana::validator
