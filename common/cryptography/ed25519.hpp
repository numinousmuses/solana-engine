#pragma once
// ============================================================================
// common/cryptography/ed25519.hpp — RFC 8032 Ed25519 + Batch Verification
// ============================================================================
// TEACHING NOTE:
// Every Solana transaction carries 1..N Ed25519 signatures, and every shred
// Merkle root carries a leader Ed25519 signature. At 100,000+ TPS, naive
// single-signature verification (~25–40 us per sig) would burn 3+ full cores
// just checking signatures!
//
// Here we implement RFC 8032 Ed25519 completely from scratch in C++23:
//   1. Radix-2^51 field arithmetic modulo p = 2^255 - 19 using 5×64-bit limbs
//      and hardware 128-bit multiplies (`mul` + `umulh` on ARM64).
//   2. Extended twisted Edwards coordinates (X:Y:Z:T) where x=X/Z, y=Y/Z,
//      xy=T/Z, enabling unified complete addition with zero branches.
//   3. Strict canonical scalar check (S < L) to prevent signature malleability.
//   4. **Batch Verification** (`verify_batch`): picks random 128-bit weights z_i
//      and checks a SINGLE multi-scalar equation:
//          (sum z_i * S_i) * B == sum z_i * R_i + sum (z_i * k_i) * A_i
//      Because the expensive basepoint multiplication is collapsed into ONE
//      scalar multiply and the R_i / A_i terms share doublings via Straus's
//      method, batch verification runs 2.5x–3.5x faster than individual checks!
// ============================================================================

#include "primitives/types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace solana::crypto {

// SHA-512 (required by RFC 8032 Ed25519).
void sha512(const std::uint8_t* data, std::size_t len, std::uint8_t out[64]) noexcept;

struct Keypair {
    std::array<std::uint8_t, 32> seed{};   // 32-byte RFC 8032 secret seed
    Pubkey                       pubkey{}; // 32-byte compressed Edwards point A
};

// Derive public key deterministically from a 32-byte secret seed (RFC 8032 §5.1.5).
[[nodiscard]] Keypair ed25519_keypair_from_seed(std::span<const std::uint8_t, 32> seed) noexcept;

// Sign arbitrary message `msg` deterministically (RFC 8032 §5.1.6).
[[nodiscard]] Signature ed25519_sign(const Keypair& kp,
                                     std::span<const std::uint8_t> msg) noexcept;

// Verify a single Ed25519 signature (strict S < L canonical check).
[[nodiscard]] bool ed25519_verify(const Pubkey& pubkey,
                                  std::span<const std::uint8_t> msg,
                                  const Signature& sig) noexcept;

struct BatchVerifyItem {
    const Pubkey*    pubkey;
    const std::uint8_t* msg;
    std::size_t      msg_len;
    const Signature* sig;
};

// Verify a batch of N Ed25519 signatures simultaneously using randomized
// multi-scalar linear combination. Returns true iff ALL signatures are valid.
// (On failure, caller can fall back to per-signature verification to identify
// the specific invalid transaction without dropping valid ones.)
[[nodiscard]] bool ed25519_verify_batch(std::span<const BatchVerifyItem> items,
                                        std::uint64_t rng_seed = 0x517cc1b727220a95ULL) noexcept;

} // namespace solana::crypto
