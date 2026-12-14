#pragma once
// ============================================================================
// engines/validator/tile_supervisor.hpp — Multi-Process seccomp Tile Supervisor
// ============================================================================
// TEACHING NOTE (Firedancer-Class Fault Isolation & Zero-Overhead Telemetry):
// In production validators exposed to adversarial mainnet packets, untrusted
// network/shred/VM tiles MUST NOT share an address space or unrestricted Linux
// syscall surface with the validator's identity signing key!
//
// `TileSupervisor` implements:
//   1. **Cross-Process Shared-Memory Workspace (`mmap(MAP_SHARED | MAP_ANONYMOUS)`)**:
//      Zero-copy atomic heartbeat counters, metrics, and IPC descriptors shared
//      between isolated `fork()`ed OS worker processes!
//   2. **Linux `seccomp-bpf` Syscall Sandbox (`#ifdef __linux__`)**:
//      Installs a real kernel BPF syscall filter (`PR_SET_SECCOMP`,
//      `SECCOMP_MODE_FILTER`) denying `execve`, `openat`, `socket`, `fork`, etc.
//      inside sandboxed compute tiles — returning `EPERM` if compromised!
//   3. **Live HTTP Prometheus `/metrics` Exporter**:
//      Serves real Prometheus exposition format metrics (`solana_slot_height`,
//      `solana_root_slot`, `solana_txs_processed`, `solana_tile_heartbeats`).
// ============================================================================

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <thread>
#include <vector>

namespace solana::validator {

struct alignas(64) TileMetricsShm {
    std::atomic<std::uint64_t> tile_heartbeats[8]{};
    std::atomic<std::uint64_t> packets_processed{0};
    std::atomic<std::uint64_t> txs_executed{0};
    std::atomic<std::uint64_t> current_slot{0};
    std::atomic<std::uint64_t> root_slot{0};
    std::atomic<std::uint64_t> seccomp_sandboxed_tiles{0};
    std::atomic<std::uint64_t> shutdown_flag{0};
};

class TileSupervisor {
public:
    TileSupervisor();
    ~TileSupervisor();

    TileSupervisor(const TileSupervisor&) = delete;
    TileSupervisor& operator=(const TileSupervisor&) = delete;

    // Install a real Linux seccomp-bpf filter blocking dangerous syscalls (`execve`, `socket`)
    // in the calling process (returns true if kernel seccomp filter is active!).
    [[nodiscard]] static bool install_compute_tile_seccomp() noexcept;

    // Fork an isolated OS worker process running `fn(shm)` with optional seccomp sandbox!
    // Returns child PID (>0) on success, -1 on failure.
    int spawn_isolated_tile(std::size_t tile_idx,
                            bool enable_seccomp,
                            const std::function<void(TileMetricsShm&)>& fn);

    // Wait for all spawned tile processes to exit cleanly.
    bool wait_all_tiles();

    // Start lightweight HTTP `/metrics` Prometheus exporter.
    bool start_metrics_http(std::uint16_t port = 0, bool loopback_only = true);
    void stop_metrics_http();

    [[nodiscard]] std::string render_prometheus_metrics() const;
    [[nodiscard]] TileMetricsShm* shm() noexcept { return shm_; }
    [[nodiscard]] std::uint16_t metrics_port() const noexcept { return metrics_port_; }

private:
    void metrics_loop();

    TileMetricsShm*   shm_{nullptr};
    std::vector<int>  child_pids_;
    int               metrics_fd_{-1};
    std::uint16_t     metrics_port_{0};
    std::atomic<bool> metrics_running_{false};
    std::thread       metrics_thread_;
};

} // namespace solana::validator
