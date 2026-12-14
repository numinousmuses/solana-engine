#pragma once
// ============================================================================
// common/cryptography/sha256.hpp — Hardware-Accelerated SHA-256 & PoH Engine
// ============================================================================
// TEACHING NOTE:
// SHA-256 is on the critical path of FOUR Solana subsystems:
//   1. Proof of History (PoH): 12,500 sequential SHA256(32B) hashes per tick
//      × 64 ticks/slot = 800,000 hashes per 400ms slot!
//   2. Shred Merkle Trees: 64 leaves + 63 internal SHA256 nodes per FEC set.
//   3. Bank & Accounts Delta Hashing: hashing modified accounts every slot.
//   4. Program Derived Addresses (PDAs) & sBPF `sol_sha256` syscall.
//
// Performance architecture:
//   - On ARM64 with FEAT_SHA256 (Apple M1–M5, AWS Graviton, Neoverse): we use
//     the dedicated hardware instructions `vsha256hq_u32`, `vsha256h2q_u32`,
//     `vsha256su0q_u32`, `vsha256su1q_u32` (16x faster than scalar C!).
//   - Specialized `sha256_32` (PoH single-block fast path): pre-packs the
//     constant SHA-256 padding (`0x80` + bit length `256` at word 15) directly
//     in NEON registers with ZERO buffer copies or branch checks!
//   - Specialized `sha256_4x_64` (4-way interleaved hardware SHA-256): hides
//     the 2–3 cycle pipeline latency of SHA256H by interleaving 4 independent
//     Merkle/PoH blocks simultaneously in registers!
// ============================================================================

#include "primitives/types.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

namespace solana::crypto {

// Streaming SHA-256 context (handles arbitrary-length byte messages).
class Sha256 {
public:
    Sha256() noexcept { reset(); }

    void reset() noexcept;
    void update(const std::uint8_t* data, std::size_t len) noexcept;
    void update(std::span<const std::uint8_t> data) noexcept {
        update(data.data(), data.size());
    }
    [[nodiscard]] Hash finalize() noexcept;

    // One-shot convenience helper.
    [[nodiscard]] static Hash hash(const std::uint8_t* data, std::size_t len) noexcept {
        Sha256 ctx;
        ctx.update(data, len);
        return ctx.finalize();
    }
    [[nodiscard]] static Hash hash(std::span<const std::uint8_t> data) noexcept {
        return hash(data.data(), data.size());
    }

private:
    void compress_block(const std::uint8_t block[64]) noexcept;

    std::uint32_t state_[8]{};
    std::uint64_t total_bytes_{0};
    std::uint8_t  buf_[64]{};
    std::size_t   buf_len_{0};
};

// ----------------------------------------------------------------------------
// Specialized Fast Paths (Hot Path Kernels)
// ----------------------------------------------------------------------------

// PoH core step: out = SHA256(in[0..32]). Single 64-byte block, zero branches.
void sha256_32(const std::uint8_t in[32], std::uint8_t out[32]) noexcept;

// PoH mixin / Merkle internal node: out = SHA256(a[0..32] || b[0..32]).
void sha256_64(const std::uint8_t a[32], const std::uint8_t b[32], std::uint8_t out[32]) noexcept;

// Merkle leaf/node with 1-byte domain prefix (Solana Shred Merkle spec:
//   leaf = SHA256(0x00 || leaf_data)
//   node = SHA256(0x01 || left[0..20] || right[0..20])  (truncated 20-byte nodes)
//   or full 32-byte Merkle node = SHA256(0x01 || left[0..32] || right[0..32]))
void sha256_merkle_node_20(const std::uint8_t left[20],
                           const std::uint8_t right[20],
                           std::uint8_t out[20]) noexcept;

// 4-way interleaved SHA256 over four independent 32-byte inputs (saturates
// Apple Silicon / ARMv8.2 SHA256 pipelines during parallel PoH verification!).
void sha256_32_x4(const std::uint8_t in0[32], const std::uint8_t in1[32],
                  const std::uint8_t in2[32], const std::uint8_t in3[32],
                  std::uint8_t out0[32], std::uint8_t out1[32],
                  std::uint8_t out2[32], std::uint8_t out3[32]) noexcept;

// 4-way interleaved 20-byte Solana Shred Merkle internal node hashing!
// Computes out_k[0..20] = SHA256(0x01 || left_k[0..20] || right_k[0..20])[0..20]
// for k = 0..3 simultaneously. (Input is 41 bytes -> fits in ONE 64-byte block!)
void sha256_merkle_node_20_x4(const std::uint8_t* left[4],
                              const std::uint8_t* right[4],
                              std::uint8_t* out[4]) noexcept;

// Sequential Proof-of-History hash chain: iterates `out = SHA256(out)` `iters` times.
// Keeps state permanently in ARMv8 NEON registers across the entire loop!
[[nodiscard]] Hash poh_hash_chain(const Hash& start, std::uint64_t iters) noexcept;

// 4-way parallel PoH hash chain: advances 4 independent PoH segments simultaneously
// (used by Block Replay to verify 4 ticks per CPU core in lockstep!).
void poh_hash_chain_x4(Hash hashes[4], std::uint64_t iters) noexcept;

// PoH mixin: returns SHA256(prev || mixin).
[[nodiscard]] inline Hash poh_mixin(const Hash& prev, const Hash& mixin) noexcept {
    Hash out;
    sha256_64(prev.data(), mixin.data(), out.data());
    return out;
}

} // namespace solana::crypto
