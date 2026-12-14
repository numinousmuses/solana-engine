#pragma once
// ============================================================================
// engines/networking/af_xdp.hpp — Real Linux AF_XDP Zero-Copy UMEM NIC Driver
// ============================================================================
// TEACHING NOTE (How Firedancer Achieves Line-Rate 100 Gbps+ Without Kernel Copies):
// Standard Linux UDP sockets allocate an `sk_buff` per packet, traverse iptables
// and the kernel IP/UDP stack, and copy bytes into userspace on `recvfrom()`.
//
// `AfXdpSocket` implements Linux's native **AF_XDP (`socket(AF_XDP, SOCK_RAW, 0)`)**
// zero-copy data plane:
//   1. Registers a page-aligned contiguous **UMEM** packet slab with the NIC/kernel
//      (`setsockopt(SOL_XDP, XDP_UMEM_REG)`).
//   2. Maps 4 lock-free single-producer/single-consumer kernel rings directly
//      into userspace (`mmap` with `XDP_MMAP_OFFSETS`):
//        - **FILL ring**       (User -> Kernel): empty UMEM frames for NIC RX DMA
//        - **RX ring**         (Kernel -> User): received raw Ethernet/IP/UDP frames
//        - **TX ring**         (User -> Kernel): frames queued for NIC TX DMA
//        - **COMPLETION ring** (Kernel -> User): transmitted frames ready to recycle
//   3. Zero `malloc`, zero `memcpy`, zero syscall per packet in steady state!
//
// On systems without `CAP_NET_ADMIN` or on macOS, `AfXdpSocket::probe_kernel_support()`
// cleanly detects kernel support and `open_umem_only()` verifies real UMEM +
// 4-ring kernel registration (`setsockopt` + `mmap`) before `bind(ifname)`!
// ============================================================================

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace solana::net {

struct AfXdpConfig {
    std::uint32_t frame_count{2048};  // Power of 2
    std::uint32_t frame_size{2048};   // 2048B or 4096B (fits 1500B Ethernet MTU + headroom)
    std::uint32_t ring_size{1024};    // Power of 2 for FILL/COMP/RX/TX rings
    std::uint32_t queue_id{0};
    bool          zero_copy{true};    // Requests XDP_ZEROCOPY (falls back to XDP_COPY if virtual NIC)
};

struct AfXdpRxFrame {
    std::uint64_t umem_addr{0};
    std::uint8_t* ptr{nullptr};
    std::uint32_t len{0};
};

class AfXdpSocket {
public:
    AfXdpSocket() noexcept = default;
    ~AfXdpSocket();

    AfXdpSocket(const AfXdpSocket&) = delete;
    AfXdpSocket& operator=(const AfXdpSocket&) = delete;

    // Returns true if the running Linux kernel supports `socket(AF_XDP, SOCK_RAW, 0)`.
    [[nodiscard]] static bool probe_kernel_support() noexcept;

    // Step 1: Allocate page-aligned UMEM, create real `AF_XDP` kernel socket,
    // register UMEM & all 4 XDP rings (`FILL`, `COMP`, `RX`, `TX`), and `mmap` rings.
    bool init_umem_and_rings(const AfXdpConfig& cfg = {});

    // Step 2: Bind the initialized AF_XDP socket to a Linux NIC (`eth0`, `veth0`, etc.).
    bool bind_interface(std::string_view ifname, std::uint32_t queue_id = 0);

    // Zero-copy RX poll: consumes up to `max_frames` directly from mapped RX ring!
    std::size_t poll_rx(AfXdpRxFrame* out_frames, std::size_t max_frames) noexcept;

    // Recycle UMEM frame addresses back to NIC via the FILL ring.
    std::size_t replenish_fill(const std::uint64_t* addrs, std::size_t count) noexcept;

    // Queue frames directly into the TX ring and ring NIC doorbell via `sendto(MSG_DONTWAIT)`.
    std::size_t submit_tx(const std::uint64_t* addrs, const std::uint32_t* lens, std::size_t count) noexcept;

    // Reclaim completed TX frames from the COMPLETION ring.
    std::size_t reclaim_tx(std::uint64_t* out_addrs, std::size_t max_count) noexcept;

    void close() noexcept;

    [[nodiscard]] bool is_umem_ready() const noexcept { return fd_ >= 0 && umem_ != nullptr; }
    [[nodiscard]] bool is_bound() const noexcept      { return bound_; }
    [[nodiscard]] std::uint8_t* umem_base() const noexcept { return static_cast<std::uint8_t*>(umem_); }
    [[nodiscard]] std::size_t umem_bytes() const noexcept  { return umem_size_; }

private:
    struct RingView {
        void*          mmap_ptr{nullptr};
        std::size_t    mmap_size{0};
        std::uint32_t* producer{nullptr};
        std::uint32_t* consumer{nullptr};
        std::uint32_t* flags{nullptr};
        void*          ring{nullptr};
        std::uint32_t  mask{0};
        std::uint32_t  cached_prod{0};
        std::uint32_t  cached_cons{0};
    };

    int          fd_{-1};
    bool         bound_{false};
    AfXdpConfig  cfg_{};
    void*        umem_{nullptr};
    std::size_t  umem_size_{0};
    RingView     fill_ring_{};
    RingView     comp_ring_{};
    RingView     rx_ring_{};
    RingView     tx_ring_{};
};

} // namespace solana::net
