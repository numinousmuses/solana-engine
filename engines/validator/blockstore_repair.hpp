#pragma once
// ============================================================================
// engines/validator/blockstore_repair.hpp — Persistent Blockstore, Turbine & Repair
// ============================================================================
// TEACHING NOTE (How Solana Validators Recover From Extreme Packet Loss & Catch Up):
//   1. **Blockstore**: Persistently stores every shred & completed block payload
//      indexed by `(Slot, shred_pos)`. Serves both local Replay AND remote
//      peer Repair requests, and reloads blocks cleanly after node restart.
//   2. **Turbine Broadcast**: Instead of the leader unicasting every shred to
//      every validator (O(N) leader bandwidth!), Turbine shuffles peers by
//      stake weight into a shallow broadcast tree (fanout = 200 on mainnet)
//      and fans out Merkle-signed FEC shreds over UDP!
//   3. **Shred Repair Protocol**: When a follower misses >50% of an FEC set (or
//      joins late after missing entire slots!), it sends Ed25519-signed UDP
//      `RepairRequest` packets to peers; peers look up the exact shreds in
//      their `Blockstore` and respond with `RepairResponse` packets carrying
//      both the shred and exact slot byte length!
// ============================================================================

#include "cryptography/ed25519.hpp"
#include "gossip.hpp"
#include "primitives/types.hpp"
#include "shred/shred_engine.hpp"

#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace solana::validator {

// ----------------------------------------------------------------------------
// Blockstore: Indexed Shred + Slot Metadata Store with Optional Disk WAL
// ----------------------------------------------------------------------------
class Blockstore {
public:
    struct SlotEntry {
        Slot                            slot{0};
        std::size_t                     serialized_block_bytes{0};
        Hash                            bank_hash{};
        std::vector<shred::ShredPacket> shreds;
    };

    Blockstore() = default;
    ~Blockstore();

    bool enable_persistence(const std::string& wal_path);
    bool load_from_disk(const std::string& wal_path);

    void insert_slot_shreds(Slot slot,
                            std::size_t serialized_block_bytes,
                            const Hash& bank_hash,
                            std::span<const shred::ShredPacket> shreds);

    [[nodiscard]] std::optional<SlotEntry> get_slot(Slot slot) const;
    [[nodiscard]] std::optional<shred::ShredPacket> get_shred(Slot slot, std::size_t idx) const;
    [[nodiscard]] std::size_t slot_count() const;

private:
    mutable std::mutex                      mu_;
    std::unordered_map<Slot, SlotEntry>     slots_;
    int                                     wal_fd_{-1};
};

// ----------------------------------------------------------------------------
// Turbine & Shred Repair Wire Protocol Over Real UDP Sockets
// ----------------------------------------------------------------------------
enum class RepairMsgType : std::uint8_t {
    RequestSlotAll = 0x51, // Request all shreds for `slot` (orphan / late-join catchup)
    RequestShred   = 0x52, // Request specific `(slot, shred_idx)`
    RepairShred    = 0x53, // Response carrying `(slot, block_bytes, ShredPacket)`
    TurbineShred   = 0x54, // Live Turbine broadcast carrying `(slot, block_bytes, ShredPacket)`
};

class RepairAndTurbineService {
public:
    explicit RepairAndTurbineService(const crypto::Keypair& identity);
    ~RepairAndTurbineService();

    RepairAndTurbineService(const RepairAndTurbineService&) = delete;
    RepairAndTurbineService& operator=(const RepairAndTurbineService&) = delete;

    // Bind real non-blocking TVU (Turbine) + Repair UDP sockets.
    bool start(std::uint16_t tvu_port = 0, std::uint16_t repair_port = 0, bool loopback_only = true);
    void stop();

    [[nodiscard]] std::uint16_t tvu_port() const noexcept    { return tvu_port_; }
    [[nodiscard]] std::uint16_t repair_port() const noexcept { return repair_port_; }

    // Turbine fanout: broadcast all shreds of a produced slot to peers' TVU ports!
    // Optional `drop_percent` (0..100) allows deterministic lossy-network testing!
    std::size_t turbine_broadcast(Slot slot,
                                  std::size_t serialized_block_bytes,
                                  std::span<const shred::ShredPacket> shreds,
                                  std::span<const ContactInfo> peers,
                                  std::uint32_t drop_percent = 0);

    // Send an Ed25519-signed Repair request to a peer asking for all shreds of `slot`.
    void request_slot_repair(std::uint32_t peer_ipv4, std::uint16_t peer_repair_port, Slot slot);

    // Send an Ed25519-signed Repair request for a single missing shred index.
    void request_shred_repair(std::uint32_t peer_ipv4, std::uint16_t peer_repair_port,
                              Slot slot, std::uint32_t shred_idx);

    struct ReceivedShred {
        Slot               slot{0};
        std::size_t        serialized_block_bytes{0};
        shred::ShredPacket packet;
        bool               from_repair{false};
    };

    // Poll TVU + Repair sockets:
    //   - Serves incoming Repair requests from `blockstore` immediately!
    //   - Delivers incoming Turbine & RepairResponse shreds to `on_shred`.
    std::size_t poll_once(const Blockstore& blockstore,
                          const std::function<void(const ReceivedShred&)>& on_shred);

private:
    static void send_udp(int fd, std::uint32_t ipv4, std::uint16_t port,
                         std::span<const std::uint8_t> data) noexcept;

    crypto::Keypair identity_;
    int             tvu_fd_{-1};
    int             repair_fd_{-1};
    std::uint16_t   tvu_port_{0};
    std::uint16_t   repair_port_{0};
};

} // namespace solana::validator
