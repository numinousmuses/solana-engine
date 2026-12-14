// ============================================================================
// engines/validator/geyser_stream.cpp — Sub-Microsecond Shred-to-State Geyser
// ============================================================================

#include "geyser_stream.hpp"

#include <arpa/inet.h>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <sstream>
#include <sys/socket.h>
#include <unistd.h>

namespace solana::validator {

namespace {
std::uint64_t mono_ns() noexcept {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
}
} // namespace

GeyserStreamEngine::~GeyserStreamEngine() {
    stop();
}

bool GeyserStreamEngine::start_tcp_stream(std::uint16_t port, bool loopback_only) {
    stop();
    listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd_ < 0) return false;
    int yes = 1;
    ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    int flags = ::fcntl(listen_fd_, F_GETFL, 0);
    ::fcntl(listen_fd_, F_SETFL, flags | O_NONBLOCK);

    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(port);
    addr.sin_addr.s_addr = htonl(loopback_only ? INADDR_LOOPBACK : INADDR_ANY);
    if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0 ||
        ::listen(listen_fd_, 16) < 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
        return false;
    }
    socklen_t alen = sizeof(addr);
    if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&addr), &alen) == 0) {
        port_ = ntohs(addr.sin_port);
    }

    running_.store(true, std::memory_order_release);
    worker_ = std::thread([this]() { dispatch_loop(); });
    return true;
}

void GeyserStreamEngine::stop() {
    if (running_.exchange(false, std::memory_order_acq_rel)) {
        if (listen_fd_ >= 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
        }
        if (worker_.joinable()) worker_.join();
    }
}

bool GeyserStreamEngine::publish_account_delta(Slot slot,
                                               const Pubkey& pubkey,
                                               const Pubkey& owner,
                                               Lamports lamports,
                                               std::span<const std::uint8_t> data) noexcept {
    GeyserEvent ev{};
    ev.slot         = slot;
    ev.timestamp_ns = mono_ns();
    ev.pubkey       = pubkey;
    ev.owner        = owner;
    ev.lamports     = lamports;
    ev.data_len     = static_cast<std::uint32_t>(data.size());

    // Inline zero-copy SPL Token & AMM reserve decoding!
    if (owner == programs::SPL_TOKEN_PROGRAM && data.size() >= 72) {
        ev.kind         = GeyserEventKind::SplTokenUpdate;
        ev.decoded_val0 = load_le64(data.data() + 64); // SPL token amount
    } else if (data.size() == 24) {
        ev.kind         = GeyserEventKind::AmmPoolUpdate;
        ev.decoded_val0 = load_le64(data.data() + 0);  // reserve_a
        ev.decoded_val1 = load_le64(data.data() + 8);  // reserve_b
    } else {
        ev.kind = GeyserEventKind::AccountUpdate;
    }

    if (ring_.try_push(ev)) {
        published_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }
    return false;
}

bool GeyserStreamEngine::publish_slot_status(Slot slot, std::uint64_t status_code, const Hash& bank_hash) noexcept {
    GeyserEvent ev{};
    ev.kind         = GeyserEventKind::SlotStatus;
    ev.slot         = slot;
    ev.timestamp_ns = mono_ns();
    ev.pubkey       = bank_hash;
    ev.decoded_val1 = status_code;
    if (ring_.try_push(ev)) {
        published_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }
    return false;
}

std::string GeyserStreamEngine::format_ndjson(const GeyserEvent& ev) {
    std::ostringstream os;
    os << "{\"kind\":" << static_cast<int>(ev.kind)
       << ",\"slot\":" << ev.slot
       << ",\"ts_ns\":" << ev.timestamp_ns
       << ",\"pubkey\":\"" << pubkey_to_base58(ev.pubkey) << "\""
       << ",\"lamports\":" << ev.lamports;
    if (ev.kind == GeyserEventKind::SplTokenUpdate) {
        os << ",\"spl_amount\":" << ev.decoded_val0;
    } else if (ev.kind == GeyserEventKind::AmmPoolUpdate) {
        os << ",\"reserve_a\":" << ev.decoded_val0 << ",\"reserve_b\":" << ev.decoded_val1;
    } else if (ev.kind == GeyserEventKind::SlotStatus) {
        os << ",\"status\":" << ev.decoded_val1;
    }
    os << "}\n";
    return os.str();
}

void GeyserStreamEngine::dispatch_loop() {
    std::vector<int> clients;
    while (running_.load(std::memory_order_acquire)) {
        // Accept any waiting subscriber connections non-blockingly
        for (;;) {
            int cfd = ::accept(listen_fd_, nullptr, nullptr);
            if (cfd < 0) break;
            int flags = ::fcntl(cfd, F_GETFL, 0);
            ::fcntl(cfd, F_SETFL, flags | O_NONBLOCK);
            clients.push_back(cfd);
        }

        // Drain lock-free SPSC ring and push NDJSON to all connected subscribers!
        GeyserEvent ev{};
        bool any = false;
        while (ring_.try_pop(ev)) {
            any = true;
            std::string line = format_ndjson(ev);
            for (auto it = clients.begin(); it != clients.end(); ) {
                ssize_t w = ::send(*it, line.data(), line.size(), 0);
                if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                    ::close(*it);
                    it = clients.erase(it);
                } else {
                    ++it;
                }
            }
            streamed_.fetch_add(1, std::memory_order_relaxed);
        }
        if (!any) {
            std::this_thread::sleep_for(std::chrono::microseconds(200));
        }
    }
    for (int cfd : clients) ::close(cfd);
}

} // namespace solana::validator
