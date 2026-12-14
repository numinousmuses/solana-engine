// ============================================================================
// engines/validator/snapshot.cpp — Binary Snapshot Archive & TCP Distribution
// ============================================================================

#include "snapshot.hpp"
#include "cryptography/sha256.hpp"

#include <arpa/inet.h>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace solana::validator {

namespace {
constexpr char kSnapMagic[8] = {'S', 'O', 'L', 'S', 'N', 'A', 'P', '1'};

bool write_all(int fd, const std::uint8_t* p, std::size_t len) noexcept {
    while (len > 0) {
        ssize_t n = ::send(fd, p, len, 0);
        if (n <= 0) return false;
        p += n;
        len -= static_cast<std::size_t>(n);
    }
    return true;
}

bool read_all(int fd, std::uint8_t* p, std::size_t len) noexcept {
    while (len > 0) {
        ssize_t n = ::recv(fd, p, len, 0);
        if (n <= 0) return false;
        p += n;
        len -= static_cast<std::size_t>(n);
    }
    return true;
}
} // namespace

std::vector<std::uint8_t>
create_snapshot_archive(const accounts::AccountsDb& db,
                        ForkId fork,
                        Slot slot,
                        const Hash& bank_hash,
                        const Hash& poh_hash) {
    // Header: [8B magic][8B slot][32B bank_hash][32B poh_hash][8B num_accounts] = 88 bytes
    std::vector<std::uint8_t> out(88, 0);
    std::memcpy(out.data() + 0,  kSnapMagic, 8);
    store_le64(out.data() + 8,   slot);
    std::memcpy(out.data() + 16, bank_hash.data(), 32);
    std::memcpy(out.data() + 48, poh_hash.data(),  32);

    std::uint64_t count = 0;
    db.for_each_account(fork, [&](const Pubkey& pk, const accounts::AccountView& v) {
        // Record: [32B pk][8B lam][32B owner][1B exec][8B rent_epoch][4B dlen][data]
        const std::size_t base = out.size();
        const std::size_t rec_hdr = 32 + 8 + 32 + 1 + 8 + 4;
        out.resize(base + rec_hdr + v.data.size());
        std::memcpy(out.data() + base + 0,  pk.data(), 32);
        store_le64(out.data() + base + 32,  v.lamports);
        std::memcpy(out.data() + base + 40, v.owner.data(), 32);
        out[base + 72] = v.executable ? 1 : 0;
        store_le64(out.data() + base + 73,  v.rent_epoch);
        store_le32(out.data() + base + 81,  static_cast<std::uint32_t>(v.data.size()));
        if (!v.data.empty()) {
            std::memcpy(out.data() + base + rec_hdr, v.data.data(), v.data.size());
        }
        ++count;
    });

    store_le64(out.data() + 80, count);

    // Append 32-byte SHA-256 integrity trailer covering entire archive
    Hash digest = crypto::Sha256::hash(out.data(), out.size());
    out.insert(out.end(), digest.data(), digest.data() + 32);
    return out;
}

std::optional<SnapshotMeta>
restore_snapshot_archive(std::span<const std::uint8_t> archive,
                         accounts::AccountsDb& db,
                         ForkId target_fork) {
    if (archive.size() < 88 + 32) return std::nullopt;
    if (std::memcmp(archive.data(), kSnapMagic, 8) != 0) return std::nullopt;

    const std::size_t body_len = archive.size() - 32;
    Hash computed = crypto::Sha256::hash(archive.data(), body_len);
    if (std::memcmp(computed.data(), archive.data() + body_len, 32) != 0) {
        return std::nullopt; // Corrupted snapshot rejected!
    }

    SnapshotMeta meta;
    meta.slot = load_le64(archive.data() + 8);
    std::memcpy(meta.bank_hash.data(), archive.data() + 16, 32);
    std::memcpy(meta.poh_hash.data(),  archive.data() + 48, 32);
    meta.num_accounts   = load_le64(archive.data() + 80);
    meta.archive_sha256 = computed;

    std::size_t off = 88;
    constexpr std::size_t kRecHdr = 85;
    for (std::uint64_t i = 0; i < meta.num_accounts; ++i) {
        if (off + kRecHdr > body_len) return std::nullopt;
        Pubkey pk;
        accounts::Account acc;
        std::memcpy(pk.data(), archive.data() + off + 0, 32);
        acc.lamports   = load_le64(archive.data() + off + 32);
        std::memcpy(acc.owner.data(), archive.data() + off + 40, 32);
        acc.executable = (archive[off + 72] != 0);
        acc.rent_epoch = load_le64(archive.data() + off + 73);
        std::uint32_t dlen = load_le32(archive.data() + off + 81);
        off += kRecHdr;
        if (off + dlen > body_len) return std::nullopt;
        acc.data.assign(archive.data() + off, archive.data() + off + dlen);
        off += dlen;
        db.store(target_fork, pk, acc);
    }

    if (off != body_len) return std::nullopt;
    return meta;
}

bool save_snapshot_file(const std::string& path, std::span<const std::uint8_t> archive) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f.write(reinterpret_cast<const char*>(archive.data()), static_cast<std::streamsize>(archive.size()));
    return f.good();
}

std::optional<std::vector<std::uint8_t>> load_snapshot_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) return std::nullopt;
    auto sz = f.tellg();
    if (sz <= 0) return std::nullopt;
    f.seekg(0);
    std::vector<std::uint8_t> buf(static_cast<std::size_t>(sz));
    if (!f.read(reinterpret_cast<char*>(buf.data()), sz)) return std::nullopt;
    return buf;
}

// ============================================================================
// SnapshotServer & TCP Client
// ============================================================================
SnapshotServer::~SnapshotServer() {
    stop();
}

bool SnapshotServer::start(std::uint16_t port,
                           std::function<std::vector<std::uint8_t>()> provider,
                           bool loopback_only) {
    provider_ = std::move(provider);
    listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd_ < 0) return false;

    int yes = 1;
    ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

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

    // Set 100ms accept timeout so stop() shuts down cleanly
    timeval tv{0, 100'000};
    ::setsockopt(listen_fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    running_.store(true, std::memory_order_release);
    thread_ = std::thread([this]() { accept_loop(); });
    return true;
}

void SnapshotServer::stop() {
    if (running_.exchange(false, std::memory_order_acq_rel)) {
        if (listen_fd_ >= 0) {
            ::shutdown(listen_fd_, SHUT_RDWR);
            ::close(listen_fd_);
            listen_fd_ = -1;
        }
        if (thread_.joinable()) thread_.join();
    }
}

void SnapshotServer::accept_loop() {
    while (running_.load(std::memory_order_acquire)) {
        int client = ::accept(listen_fd_, nullptr, nullptr);
        if (client < 0) continue;
        if (provider_) {
            auto archive = provider_();
            std::uint8_t len_hdr[8];
            store_le64(len_hdr, static_cast<std::uint64_t>(archive.size()));
            if (write_all(client, len_hdr, 8) && !archive.empty()) {
                (void)write_all(client, archive.data(), archive.size());
            }
        }
        ::close(client);
    }
}

std::optional<std::vector<std::uint8_t>> fetch_snapshot_tcp(std::uint32_t ipv4, std::uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return std::nullopt;

    timeval tv{5, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sockaddr_in dst{};
    dst.sin_family      = AF_INET;
    dst.sin_port        = htons(port);
    dst.sin_addr.s_addr = htonl(ipv4);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) < 0) {
        ::close(fd);
        return std::nullopt;
    }

    std::uint8_t len_hdr[8];
    if (!read_all(fd, len_hdr, 8)) { ::close(fd); return std::nullopt; }
    std::uint64_t sz = load_le64(len_hdr);
    if (sz < 120 || sz > (512ULL << 20)) { ::close(fd); return std::nullopt; }

    std::vector<std::uint8_t> buf(static_cast<std::size_t>(sz));
    bool ok = read_all(fd, buf.data(), buf.size());
    ::close(fd);
    if (!ok) return std::nullopt;
    return buf;
}

} // namespace solana::validator
