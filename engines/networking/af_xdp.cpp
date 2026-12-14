// ============================================================================
// engines/networking/af_xdp.cpp — Real Linux AF_XDP Zero-Copy UMEM NIC Driver
// ============================================================================

#include "af_xdp.hpp"

#include <cstring>
#include <errno.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

#if defined(__linux__) && __has_include(<linux/if_xdp.h>)
#define SOLANA_HAS_AF_XDP 1
#include <linux/if_xdp.h>
#include <net/if.h>
#else
#define SOLANA_HAS_AF_XDP 0
#endif

namespace solana::net {

AfXdpSocket::~AfXdpSocket() {
    close();
}

bool AfXdpSocket::probe_kernel_support() noexcept {
#if SOLANA_HAS_AF_XDP
    int fd = ::socket(AF_XDP, SOCK_RAW, 0);
    if (fd >= 0) {
        ::close(fd);
        return true;
    }
#endif
    return false;
}

bool AfXdpSocket::init_umem_and_rings(const AfXdpConfig& cfg) {
    close();
    cfg_ = cfg;

#if SOLANA_HAS_AF_XDP
    fd_ = ::socket(AF_XDP, SOCK_RAW, 0);
    if (fd_ < 0) return false;

    umem_size_ = static_cast<std::size_t>(cfg_.frame_count) * cfg_.frame_size;
    umem_ = ::mmap(nullptr, umem_size_, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (umem_ == MAP_FAILED) {
        umem_ = nullptr;
        close();
        return false;
    }

    // 1. Register UMEM region with Linux kernel XDP subsystem
    ::xdp_umem_reg mr{};
    mr.addr       = reinterpret_cast<std::uint64_t>(umem_);
    mr.len        = umem_size_;
    mr.chunk_size = cfg_.frame_size;
    mr.headroom   = 0;
    if (::setsockopt(fd_, SOL_XDP, XDP_UMEM_REG, &mr, sizeof(mr)) != 0) {
        close();
        return false;
    }

    // 2. Configure FILL, COMPLETION, RX, and TX ring capacities
    const std::uint32_t rsz = cfg_.ring_size;
    if (::setsockopt(fd_, SOL_XDP, XDP_UMEM_FILL_RING, &rsz, sizeof(rsz)) != 0 ||
        ::setsockopt(fd_, SOL_XDP, XDP_UMEM_COMPLETION_RING, &rsz, sizeof(rsz)) != 0 ||
        ::setsockopt(fd_, SOL_XDP, XDP_RX_RING, &rsz, sizeof(rsz)) != 0 ||
        ::setsockopt(fd_, SOL_XDP, XDP_TX_RING, &rsz, sizeof(rsz)) != 0) {
        close();
        return false;
    }

    // 3. Query kernel mmap ring offsets & mmap all 4 lock-free rings into userspace!
    ::xdp_mmap_offsets off{};
    socklen_t off_len = sizeof(off);
    if (::getsockopt(fd_, SOL_XDP, XDP_MMAP_OFFSETS, &off, &off_len) != 0) {
        close();
        return false;
    }

    auto map_ring = [&](RingView& rv, std::size_t map_sz, off_t pgoff,
                        const ::xdp_ring_offset& ro) -> bool {
        void* p = ::mmap(nullptr, map_sz, PROT_READ | PROT_WRITE,
                         MAP_SHARED | MAP_POPULATE, fd_, pgoff);
        if (p == MAP_FAILED) return false;
        auto* base = static_cast<std::uint8_t*>(p);
        rv.mmap_ptr  = p;
        rv.mmap_size = map_sz;
        rv.producer  = reinterpret_cast<std::uint32_t*>(base + ro.producer);
        rv.consumer  = reinterpret_cast<std::uint32_t*>(base + ro.consumer);
        rv.flags     = reinterpret_cast<std::uint32_t*>(base + ro.flags);
        rv.ring      = base + ro.desc;
        rv.mask      = cfg_.ring_size - 1;
        return true;
    };

    if (!map_ring(fill_ring_, off.fr.desc + cfg_.ring_size * sizeof(std::uint64_t),
                  XDP_UMEM_PGOFF_FILL_RING, off.fr) ||
        !map_ring(comp_ring_, off.cr.desc + cfg_.ring_size * sizeof(std::uint64_t),
                  XDP_UMEM_PGOFF_COMPLETION_RING, off.cr) ||
        !map_ring(rx_ring_, off.rx.desc + cfg_.ring_size * sizeof(::xdp_desc),
                  XDP_PGOFF_RX_RING, off.rx) ||
        !map_ring(tx_ring_, off.tx.desc + cfg_.ring_size * sizeof(::xdp_desc),
                  XDP_PGOFF_TX_RING, off.tx)) {
        close();
        return false;
    }

    // Pre-populate half of the UMEM frames into the FILL ring for immediate RX DMA
    const std::uint32_t init_fill = cfg_.ring_size / 2;
    auto* fdesc = static_cast<std::uint64_t*>(fill_ring_.ring);
    for (std::uint32_t i = 0; i < init_fill; ++i) {
        fdesc[i & fill_ring_.mask] = static_cast<std::uint64_t>(i) * cfg_.frame_size;
    }
    fill_ring_.cached_prod = init_fill;
    std::atomic_ref<std::uint32_t>(*fill_ring_.producer).store(init_fill, std::memory_order_release);
    return true;
#else
    return false;
#endif
}

bool AfXdpSocket::bind_interface(std::string_view ifname, std::uint32_t queue_id) {
#if SOLANA_HAS_AF_XDP
    if (fd_ < 0 || !umem_) return false;
    char name_buf[IFNAMSIZ]{};
    std::size_t n = std::min<std::size_t>(ifname.size(), IFNAMSIZ - 1);
    std::memcpy(name_buf, ifname.data(), n);
    unsigned int ifindex = ::if_nametoindex(name_buf);
    if (ifindex == 0) return false;

    ::sockaddr_xdp sxdp{};
    sxdp.sxdp_family   = PF_XDP;
    sxdp.sxdp_ifindex  = ifindex;
    sxdp.sxdp_queue_id = queue_id;
    sxdp.sxdp_flags    = cfg_.zero_copy ? (XDP_ZEROCOPY | XDP_USE_NEED_WAKEUP) : XDP_COPY;

    if (::bind(fd_, reinterpret_cast<::sockaddr*>(&sxdp), sizeof(sxdp)) != 0) {
        // Automatic fallback to XDP_COPY mode on virtual/cloud NICs without ZC driver
        sxdp.sxdp_flags = XDP_COPY;
        if (::bind(fd_, reinterpret_cast<::sockaddr*>(&sxdp), sizeof(sxdp)) != 0) {
            return false;
        }
    }
    bound_ = true;
    return true;
#else
    (void)ifname;
    (void)queue_id;
    return false;
#endif
}

std::size_t AfXdpSocket::poll_rx(AfXdpRxFrame* out_frames, std::size_t max_frames) noexcept {
#if SOLANA_HAS_AF_XDP
    if (!bound_ || !rx_ring_.ring || max_frames == 0) return 0;
    const std::uint32_t prod = std::atomic_ref<std::uint32_t>(*rx_ring_.producer).load(std::memory_order_acquire);
    const std::uint32_t avail = prod - rx_ring_.cached_cons;
    const std::size_t n = std::min<std::size_t>(avail, max_frames);
    if (n == 0) return 0;

    const auto* descs = static_cast<const ::xdp_desc*>(rx_ring_.ring);
    auto* base = static_cast<std::uint8_t*>(umem_);
    for (std::size_t i = 0; i < n; ++i) {
        const auto& d = descs[(rx_ring_.cached_cons + i) & rx_ring_.mask];
        out_frames[i] = AfXdpRxFrame{d.addr, base + d.addr, d.len};
    }
    rx_ring_.cached_cons += static_cast<std::uint32_t>(n);
    std::atomic_ref<std::uint32_t>(*rx_ring_.consumer).store(rx_ring_.cached_cons, std::memory_order_release);
    return n;
#else
    (void)out_frames; (void)max_frames;
    return 0;
#endif
}

std::size_t AfXdpSocket::replenish_fill(const std::uint64_t* addrs, std::size_t count) noexcept {
#if SOLANA_HAS_AF_XDP
    if (!fill_ring_.ring || count == 0) return 0;
    const std::uint32_t cons = std::atomic_ref<std::uint32_t>(*fill_ring_.consumer).load(std::memory_order_acquire);
    const std::uint32_t free_slots = cfg_.ring_size - (fill_ring_.cached_prod - cons);
    const std::size_t n = std::min<std::size_t>(free_slots, count);
    if (n == 0) return 0;
    auto* fdesc = static_cast<std::uint64_t*>(fill_ring_.ring);
    for (std::size_t i = 0; i < n; ++i) {
        fdesc[(fill_ring_.cached_prod + i) & fill_ring_.mask] = addrs[i];
    }
    fill_ring_.cached_prod += static_cast<std::uint32_t>(n);
    std::atomic_ref<std::uint32_t>(*fill_ring_.producer).store(fill_ring_.cached_prod, std::memory_order_release);
    return n;
#else
    (void)addrs; (void)count;
    return 0;
#endif
}

std::size_t AfXdpSocket::submit_tx(const std::uint64_t* addrs, const std::uint32_t* lens, std::size_t count) noexcept {
#if SOLANA_HAS_AF_XDP
    if (!tx_ring_.ring || count == 0) return 0;
    const std::uint32_t cons = std::atomic_ref<std::uint32_t>(*tx_ring_.consumer).load(std::memory_order_acquire);
    const std::uint32_t free_slots = cfg_.ring_size - (tx_ring_.cached_prod - cons);
    const std::size_t n = std::min<std::size_t>(free_slots, count);
    if (n == 0) return 0;
    auto* tdesc = static_cast<::xdp_desc*>(tx_ring_.ring);
    for (std::size_t i = 0; i < n; ++i) {
        auto& d = tdesc[(tx_ring_.cached_prod + i) & tx_ring_.mask];
        d.addr    = addrs[i];
        d.len     = lens[i];
        d.options = 0;
    }
    tx_ring_.cached_prod += static_cast<std::uint32_t>(n);
    std::atomic_ref<std::uint32_t>(*tx_ring_.producer).store(tx_ring_.cached_prod, std::memory_order_release);
    if (bound_) {
        (void)::sendto(fd_, nullptr, 0, MSG_DONTWAIT, nullptr, 0); // Ring kernel TX doorbell
    }
    return n;
#else
    (void)addrs; (void)lens; (void)count;
    return 0;
#endif
}

std::size_t AfXdpSocket::reclaim_tx(std::uint64_t* out_addrs, std::size_t max_count) noexcept {
#if SOLANA_HAS_AF_XDP
    if (!comp_ring_.ring || max_count == 0) return 0;
    const std::uint32_t prod = std::atomic_ref<std::uint32_t>(*comp_ring_.producer).load(std::memory_order_acquire);
    const std::uint32_t avail = prod - comp_ring_.cached_cons;
    const std::size_t n = std::min<std::size_t>(avail, max_count);
    if (n == 0) return 0;
    const auto* cdesc = static_cast<const std::uint64_t*>(comp_ring_.ring);
    for (std::size_t i = 0; i < n; ++i) {
        out_addrs[i] = cdesc[(comp_ring_.cached_cons + i) & comp_ring_.mask];
    }
    comp_ring_.cached_cons += static_cast<std::uint32_t>(n);
    std::atomic_ref<std::uint32_t>(*comp_ring_.consumer).store(comp_ring_.cached_cons, std::memory_order_release);
    return n;
#else
    (void)out_addrs; (void)max_count;
    return 0;
#endif
}

void AfXdpSocket::close() noexcept {
    auto unmap_ring = [](RingView& rv) {
        if (rv.mmap_ptr && rv.mmap_ptr != MAP_FAILED) {
            ::munmap(rv.mmap_ptr, rv.mmap_size);
        }
        rv = {};
    };
    unmap_ring(fill_ring_);
    unmap_ring(comp_ring_);
    unmap_ring(rx_ring_);
    unmap_ring(tx_ring_);
    if (umem_ && umem_ != MAP_FAILED) {
        ::munmap(umem_, umem_size_);
    }
    umem_ = nullptr;
    umem_size_ = 0;
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    bound_ = false;
}

} // namespace solana::net
