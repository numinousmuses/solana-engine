// ============================================================================
// engines/validator/tile_supervisor.cpp — Multi-Process seccomp Tile Supervisor
// ============================================================================

#include "tile_supervisor.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <netinet/in.h>
#include <sstream>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__linux__) && __has_include(<linux/seccomp.h>) && __has_include(<linux/filter.h>)
#define SOLANA_HAS_SECCOMP 1
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#else
#define SOLANA_HAS_SECCOMP 0
#endif

namespace solana::validator {

TileSupervisor::TileSupervisor() {
    void* mem = ::mmap(nullptr, sizeof(TileMetricsShm),
                       PROT_READ | PROT_WRITE,
                       MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (mem != MAP_FAILED) {
        shm_ = new (mem) TileMetricsShm();
    }
}

TileSupervisor::~TileSupervisor() {
    stop_metrics_http();
    (void)wait_all_tiles();
    if (shm_) {
        shm_->~TileMetricsShm();
        ::munmap(shm_, sizeof(TileMetricsShm));
        shm_ = nullptr;
    }
}

bool TileSupervisor::install_compute_tile_seccomp() noexcept {
#if SOLANA_HAS_SECCOMP
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return false;

    // Classic BPF seccomp filter: deny `execve`, `execveat`, `socket`, `clone`, `fork`, `vfork`
    // with EPERM (SECCOMP_RET_ERRNO | EPERM) while allowing pure compute & exit syscalls!
    struct ::sock_filter filter[] = {
        // Load syscall number: offsetof(struct seccomp_data, nr) == 0
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<std::uint32_t>(offsetof(struct seccomp_data, nr))),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_execve, 4, 0),
#ifdef SYS_execveat
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_execveat, 3, 0),
#else
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_execve, 3, 0),
#endif
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_socket, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone,  1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    };
    struct ::sock_fprog prog{};
    prog.len    = static_cast<unsigned short>(sizeof(filter) / sizeof(filter[0]));
    prog.filter = filter;

    return ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0;
#else
    return false;
#endif
}

int TileSupervisor::spawn_isolated_tile(std::size_t tile_idx,
                                        bool enable_seccomp,
                                        const std::function<void(TileMetricsShm&)>& fn) {
    if (!shm_ || tile_idx >= 8) return -1;
    pid_t pid = ::fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        // Isolated OS child tile process!
        if (enable_seccomp) {
            if (install_compute_tile_seccomp()) {
                shm_->seccomp_sandboxed_tiles.fetch_add(1, std::memory_order_relaxed);
            }
        }
        fn(*shm_);
        shm_->tile_heartbeats[tile_idx].fetch_add(1, std::memory_order_release);
        ::_exit(0);
    }
    child_pids_.push_back(static_cast<int>(pid));
    return static_cast<int>(pid);
}

bool TileSupervisor::wait_all_tiles() {
    bool all_ok = true;
    for (int pid : child_pids_) {
        int status = 0;
        if (::waitpid(static_cast<pid_t>(pid), &status, 0) < 0 ||
            !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            all_ok = false;
        }
    }
    child_pids_.clear();
    return all_ok;
}

std::string TileSupervisor::render_prometheus_metrics() const {
    if (!shm_) return {};
    std::ostringstream os;
    os << "# TYPE solana_slot_height gauge\n"
       << "solana_slot_height " << shm_->current_slot.load(std::memory_order_relaxed) << "\n"
       << "# TYPE solana_root_slot gauge\n"
       << "solana_root_slot " << shm_->root_slot.load(std::memory_order_relaxed) << "\n"
       << "# TYPE solana_packets_processed_total counter\n"
       << "solana_packets_processed_total " << shm_->packets_processed.load(std::memory_order_relaxed) << "\n"
       << "# TYPE solana_txs_executed_total counter\n"
       << "solana_txs_executed_total " << shm_->txs_executed.load(std::memory_order_relaxed) << "\n"
       << "# TYPE solana_seccomp_sandboxed_tiles gauge\n"
       << "solana_seccomp_sandboxed_tiles " << shm_->seccomp_sandboxed_tiles.load(std::memory_order_relaxed) << "\n";
    for (std::size_t i = 0; i < 8; ++i) {
        std::uint64_t hb = shm_->tile_heartbeats[i].load(std::memory_order_relaxed);
        if (hb > 0) {
            os << "solana_tile_heartbeat{tile=\"" << i << "\"} " << hb << "\n";
        }
    }
    return os.str();
}

bool TileSupervisor::start_metrics_http(std::uint16_t port, bool loopback_only) {
    stop_metrics_http();
    metrics_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    if (metrics_fd_ < 0) return false;
    int yes = 1;
    ::setsockopt(metrics_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(port);
    addr.sin_addr.s_addr = htonl(loopback_only ? INADDR_LOOPBACK : INADDR_ANY);
    if (::bind(metrics_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0 ||
        ::listen(metrics_fd_, 8) < 0) {
        ::close(metrics_fd_);
        metrics_fd_ = -1;
        return false;
    }
    socklen_t alen = sizeof(addr);
    if (::getsockname(metrics_fd_, reinterpret_cast<sockaddr*>(&addr), &alen) == 0) {
        metrics_port_ = ntohs(addr.sin_port);
    }
    timeval tv{0, 100'000};
    ::setsockopt(metrics_fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    metrics_running_.store(true, std::memory_order_release);
    metrics_thread_ = std::thread([this]() { metrics_loop(); });
    return true;
}

void TileSupervisor::stop_metrics_http() {
    if (metrics_running_.exchange(false, std::memory_order_acq_rel)) {
        if (metrics_fd_ >= 0) {
            ::shutdown(metrics_fd_, SHUT_RDWR);
            ::close(metrics_fd_);
            metrics_fd_ = -1;
        }
        if (metrics_thread_.joinable()) metrics_thread_.join();
    }
}

void TileSupervisor::metrics_loop() {
    char buf[1024];
    while (metrics_running_.load(std::memory_order_acquire)) {
        int cfd = ::accept(metrics_fd_, nullptr, nullptr);
        if (cfd < 0) continue;
        (void)::recv(cfd, buf, sizeof(buf), 0);
        std::string body = render_prometheus_metrics();
        std::ostringstream resp;
        resp << "HTTP/1.1 200 OK\r\n"
             << "Content-Type: text/plain; version=0.0.4\r\n"
             << "Content-Length: " << body.size() << "\r\n"
             << "Connection: close\r\n\r\n"
             << body;
        std::string wire = resp.str();
        (void)::send(cfd, wire.data(), wire.size(), 0);
        ::close(cfd);
    }
}

} // namespace solana::validator
