#pragma once
// ============================================================================
// engines/shred/shred_engine.hpp — Solana Merkle Shreds, FEC Pipeline & Reassembly
// ============================================================================
// TEACHING NOTE:
// A Solana Merkle Shred (v2) fits inside one IPv6-safe UDP datagram (1,228 B):
//   [0..64]   leader Ed25519 signature over the 20-byte FEC Merkle Root!
//   [64]      variant byte (0x80|proof_sz for Data, 0x40|proof_sz for Coding)
//   [65..73]  slot (u64 LE)
//   [73..77]  index (u32 LE)
//   [77..79]  version (u16 LE)
//   [79..83]  fec_set_index (u32 LE)
//   --- Type-specific header (8B for Data / 6B for Coding) ---
//   --- Payload (fixed 1,000B payload slice for uniform FEC encoding) ---
//   --- Merkle Proof: `proof_size` × 20-byte truncated SHA-256 sibling hashes! ---
//
// Why is the Merkle tree so awesome?
// Instead of the leader signing ALL 64 shreds separately (64 Ed25519 signs!)
// and every validator verifying 64 signatures, the leader builds ONE binary
// Merkle tree over all 64 shreds (using our 4-way hardware ARMv8 SHA-256!) and
// signs ONLY THE SINGLE MERKLE ROOT! Each shred carries its 6×20B = 120B proof!
// ============================================================================

#include "cryptography/ed25519.hpp"
#include "cryptography/sha256.hpp"
#include "primitives/types.hpp"
#include "reed_solomon.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <unordered_map>
#include <vector>

namespace solana::shred {

inline constexpr std::size_t SHRED_PACKET_SIZE    = 1228;
inline constexpr std::size_t SHRED_HEADER_SIZE    = 88;   // 64B sig + 24B common/type header
inline constexpr std::size_t SHRED_PAYLOAD_SIZE   = 1000; // Fixed FEC-coded slice
inline constexpr std::size_t MERKLE_NODE_SIZE     = 20;   // Solana 160-bit truncated SHA-256
inline constexpr std::size_t MAX_MERKLE_PROOF_LEN = 6;    // Supports up to 2^6 = 64 shreds/FEC set

enum class ShredType : std::uint8_t {
    Data   = 0x80,
    Coding = 0x40,
};

struct alignas(64) ShredPacket {
    std::array<std::uint8_t, SHRED_PACKET_SIZE> raw{};
    std::size_t len{SHRED_PACKET_SIZE};

    [[nodiscard]] ShredType     type() const noexcept;
    [[nodiscard]] Slot          slot() const noexcept;
    [[nodiscard]] std::uint32_t index() const noexcept;
    [[nodiscard]] std::uint32_t fec_set_index() const noexcept;
    [[nodiscard]] std::uint16_t num_data() const noexcept;
    [[nodiscard]] std::uint16_t num_coding() const noexcept;
    [[nodiscard]] std::uint16_t pos_in_fec() const noexcept;
    [[nodiscard]] std::uint16_t payload_data_len() const noexcept;
    [[nodiscard]] std::uint8_t  proof_len() const noexcept;
    [[nodiscard]] Signature     signature() const noexcept;
};

using MerkleRoot20 = std::array<std::uint8_t, MERKLE_NODE_SIZE>;

// Compute a shred's 20-byte Merkle leaf hash: SHA256(0x00 || raw[64..proof_offset])[0..20]
[[nodiscard]] MerkleRoot20 compute_shred_leaf(const ShredPacket& pkt) noexcept;

// Verify a shred's Merkle proof and recover its 20-byte Merkle root.
[[nodiscard]] std::optional<MerkleRoot20> verify_shred_merkle(const ShredPacket& pkt) noexcept;

// Verify both Merkle proof AND Ed25519 leader signature over the recovered Merkle root!
[[nodiscard]] bool verify_shred_full(const ShredPacket& pkt, const Pubkey& leader_pk) noexcept;

// ----------------------------------------------------------------------------
// Shredder (Leader-side): Slices raw block bytes -> 32+32 Merkle-signed FEC sets!
// ----------------------------------------------------------------------------
class Shredder {
public:
    explicit Shredder(std::size_t data_per_fec = 32, std::size_t coding_per_fec = 32);

    // Slice `payload_bytes` into Merkle-authenticated Data + Coding shreds!
    [[nodiscard]] std::vector<ShredPacket>
    shred_payload(Slot slot,
                  std::uint32_t start_fec_index,
                  std::span<const std::uint8_t> payload_bytes,
                  const crypto::Keypair& leader_kp) const;

private:
    std::size_t      data_per_fec_;
    std::size_t      coding_per_fec_;
    ReedSolomonCodec rs_;
};

// ----------------------------------------------------------------------------
// ShredAssembler (Validator-side): Ingests out-of-order/lossy/duplicate shreds,
// validates Merkle+Ed25519, runs NEON RS erasure recovery, and emits clean bytes!
// ----------------------------------------------------------------------------
class ShredAssembler {
public:
    struct Stats {
        std::uint64_t accepted{0};
        std::uint64_t duplicates{0};
        std::uint64_t malformed_or_bad_sig{0};
        std::uint64_t fec_sets_recovered{0};
        std::uint64_t shreds_recovered{0};
    };

    // Ingest a shred packet. Returns `true` if its FEC set just became complete
    // (either all data shreds arrived OR enough coding shreds arrived to RS-recover!).
    bool ingest(const ShredPacket& pkt, const Pubkey& leader_pk, bool verify_sig = true);

    // Extract reconstructed payload bytes for a completed (slot, fec_set_index).
    [[nodiscard]] std::optional<std::vector<std::uint8_t>>
    take_fec_payload(Slot slot, std::uint32_t fec_set_index);

    [[nodiscard]] const Stats& stats() const noexcept { return stats_; }

private:
    struct FecKey {
        Slot          slot;
        std::uint32_t fec_idx;
        bool operator==(const FecKey& o) const noexcept {
            return slot == o.slot && fec_idx == o.fec_idx;
        }
    };
    struct FecKeyHash {
        std::size_t operator()(const FecKey& k) const noexcept {
            return static_cast<std::size_t>(wymix64(k.slot, k.fec_idx));
        }
    };

    struct FecBucket {
        std::size_t                       data_cnt{0};
        std::size_t                       coding_cnt{0};
        std::size_t                       received_count{0};
        bool                              completed{false};
        MerkleRoot20                      root{};
        bool                              root_verified{false};
        std::vector<std::uint8_t>         present;
        std::vector<ShredPacket>          shreds;
        std::vector<std::uint8_t>         reconstructed;
    };

    std::unordered_map<FecKey, FecBucket, FecKeyHash> buckets_;
    Stats stats_{};
};

} // namespace solana::shred
