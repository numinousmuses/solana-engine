#pragma once
// ============================================================================
// common/primitives/types.hpp — Core Solana Data Types & Wire Primitives
// ============================================================================
// TEACHING NOTE:
// Everything in a Solana validator manipulates 32-byte Pubkeys, 32-byte Hashes,
// and 64-byte Ed25519 Signatures millions of times per second.
//
// Key design principles applied here:
//   1. Trivially copyable, standard-layout structs with zero hidden padding so
//      they map directly onto network packets, mmap'd account files, and DMA
//      buffers with zero serialization copies.
//   2. Cache-line constant CACHE_LINE_SIZE = 128 bytes. On x86_64 a cache line
//      is 64B, but on Apple Silicon (M1–M5) L1/L2 coherency granules are 128B.
//      Aligning concurrent atomics to 128B prevents false sharing on BOTH.
//   3. Hardware-assisted equality & hashing: comparing two 32-byte Pubkeys as
//      four uint64_t loads (or two NEON 128-bit loads) avoids byte-by-byte
//      memcmp function-call overhead in hash tables and conflict graphs.
// ============================================================================

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#if defined(__ARM_NEON)
#include <arm_neon.h>
#endif

namespace solana {

// 128 bytes covers both Apple Silicon (128B) and x86_64 (2x64B) coherency lines.
inline constexpr std::size_t CACHE_LINE_SIZE = 128;

using Slot         = std::uint64_t;
using Epoch        = std::uint64_t;
using Lamports     = std::uint64_t;
using ComputeUnits = std::uint64_t;
using ForkId       = std::uint32_t;

inline constexpr std::uint64_t LAMPORTS_PER_SOL       = 1'000'000'000ULL;
inline constexpr std::uint64_t MAX_BLOCK_CU           = 48'000'000ULL;
inline constexpr std::uint64_t MAX_ACCOUNT_WRITE_CU   = 12'000'000ULL;
inline constexpr std::uint64_t DEFAULT_TX_CU_LIMIT    = 200'000ULL;
inline constexpr std::uint64_t MAX_TX_CU_LIMIT        = 1'400'000ULL;
inline constexpr std::uint64_t LAMPORTS_PER_SIGNATURE = 5'000ULL;
inline constexpr std::size_t   MAX_TX_PACKET_SIZE     = 1232; // IPv6 min MTU - headers

// ----------------------------------------------------------------------------
// Fast 64-bit hash mixing for 32-byte cryptographic keys/hashes.
//
// TEACHING NOTE:
// Solana Pubkeys are Ed25519 public keys (or PDAs derived via SHA-256), meaning
// their bytes are ALREADY cryptographically uniform! When we index Pubkeys in
// an Accounts DB or transaction conflict table, we do NOT need a slow SipHash
// over all 32 bytes unless facing an untrusted hash-flooding adversary—and even
// against adversaries, mixing a per-process random seed with a 128-bit WyHash
// multiply (1 cycle on Apple M5 / 3 cycles on x86_64) gives full 64-bit
// avalanche in ~4 CPU cycles instead of ~40.
// ----------------------------------------------------------------------------
[[nodiscard]] inline std::uint64_t wymix64(std::uint64_t a, std::uint64_t b) noexcept {
    __uint128_t r = static_cast<__uint128_t>(a) * static_cast<__uint128_t>(b);
    return static_cast<std::uint64_t>(r) ^ static_cast<std::uint64_t>(r >> 64);
}

// ----------------------------------------------------------------------------
// Bytes32: Shared base for 32-byte cryptographic identifiers (Pubkey, Hash).
// Note: Intentionally 1-byte aligned (no `alignas(8)`) so zero-copy wire
// parsers (`TransactionView`) can legally bind pointers into arbitrary packet
// offsets without C++ misaligned-pointer UB. Internal loads use `std::memcpy`
// and `vld1q_u8`, which compile to unaligned single-instruction loads on ARM64
// and x86_64 with zero overhead.
// ----------------------------------------------------------------------------
struct Bytes32 {
    std::array<std::uint8_t, 32> bytes{};

    constexpr Bytes32() noexcept = default;
    constexpr explicit Bytes32(std::array<std::uint8_t, 32> b) noexcept : bytes(b) {}

    [[nodiscard]] static Bytes32 from_span(std::span<const std::uint8_t, 32> s) noexcept {
        Bytes32 out;
        std::memcpy(out.bytes.data(), s.data(), 32);
        return out;
    }

    [[nodiscard]] const std::uint8_t* data() const noexcept { return bytes.data(); }
    [[nodiscard]] std::uint8_t*       data() noexcept       { return bytes.data(); }
    [[nodiscard]] constexpr std::size_t size() const noexcept { return 32; }

    [[nodiscard]] bool is_zero() const noexcept {
        std::uint64_t w0, w1, w2, w3;
        std::memcpy(&w0, bytes.data() + 0, 8);
        std::memcpy(&w1, bytes.data() + 8, 8);
        std::memcpy(&w2, bytes.data() + 16, 8);
        std::memcpy(&w3, bytes.data() + 24, 8);
        return (w0 | w1 | w2 | w3) == 0;
    }

    // Fast branchless 32-byte equality using NEON (2 vector XORs + OR) or 4x u64.
    [[nodiscard]] friend bool operator==(const Bytes32& a, const Bytes32& b) noexcept {
#if defined(__ARM_NEON)
        uint8x16_t x0 = veorq_u8(vld1q_u8(a.bytes.data()),      vld1q_u8(b.bytes.data()));
        uint8x16_t x1 = veorq_u8(vld1q_u8(a.bytes.data() + 16), vld1q_u8(b.bytes.data() + 16));
        uint8x16_t o  = vorrq_u8(x0, x1);
        return vmaxvq_u32(vreinterpretq_u32_u8(o)) == 0;
#else
        return std::memcmp(a.bytes.data(), b.bytes.data(), 32) == 0;
#endif
    }

    [[nodiscard]] friend bool operator!=(const Bytes32& a, const Bytes32& b) noexcept {
        return !(a == b);
    }

    [[nodiscard]] friend bool operator<(const Bytes32& a, const Bytes32& b) noexcept {
        return std::memcmp(a.bytes.data(), b.bytes.data(), 32) < 0;
    }

    // Fast 64-bit hash combining all 4 64-bit lanes with secret-mix constants.
    [[nodiscard]] std::uint64_t fast_hash(std::uint64_t seed = 0x9e3779b97f4a7c15ULL) const noexcept {
        std::uint64_t w0, w1, w2, w3;
        std::memcpy(&w0, bytes.data() + 0, 8);
        std::memcpy(&w1, bytes.data() + 8, 8);
        std::memcpy(&w2, bytes.data() + 16, 8);
        std::memcpy(&w3, bytes.data() + 24, 8);
        std::uint64_t h0 = wymix64(w0 ^ seed, w1 ^ 0xa0761d6478bd642fULL);
        std::uint64_t h1 = wymix64(w2 ^ 0xe7037ed1a0b428dbULL, w3 ^ 0x8ebc6af09c88c6e3ULL);
        return wymix64(h0, h1);
    }

    [[nodiscard]] std::string to_hex() const {
        static constexpr char kHex[] = "0123456789abcdef";
        std::string s(64, '0');
        for (std::size_t i = 0; i < 32; ++i) {
            s[2 * i]     = kHex[bytes[i] >> 4];
            s[2 * i + 1] = kHex[bytes[i] & 0x0F];
        }
        return s;
    }
};

struct Pubkey : Bytes32 {
    using Bytes32::Bytes32;
    constexpr Pubkey(const Bytes32& b) noexcept : Bytes32(b) {}

    // Construct a deterministic test pubkey from an integer ID (handy for tests/benches).
    [[nodiscard]] static Pubkey from_u64(std::uint64_t id) noexcept {
        Pubkey pk;
        // Spread entropy across all 32 bytes so hashes behave like real Ed25519 keys.
        std::uint64_t h0 = wymix64(id + 1, 0x9e3779b97f4a7c15ULL);
        std::uint64_t h1 = wymix64(h0,     0xbf58476d1ce4e5b9ULL);
        std::uint64_t h2 = wymix64(h1,     0x94d049bb133111ebULL);
        std::uint64_t h3 = wymix64(h2,     0xa0761d6478bd642fULL);
        std::memcpy(pk.bytes.data() + 0,  &h0, 8);
        std::memcpy(pk.bytes.data() + 8,  &h1, 8);
        std::memcpy(pk.bytes.data() + 16, &h2, 8);
        std::memcpy(pk.bytes.data() + 24, &h3, 8);
        return pk;
    }
};

struct Hash : Bytes32 {
    using Bytes32::Bytes32;
    constexpr Hash(const Bytes32& b) noexcept : Bytes32(b) {}
};

struct Signature {
    std::array<std::uint8_t, 64> bytes{};

    [[nodiscard]] const std::uint8_t* data() const noexcept { return bytes.data(); }
    [[nodiscard]] std::uint8_t*       data() noexcept       { return bytes.data(); }
    [[nodiscard]] constexpr std::size_t size() const noexcept { return 64; }

    [[nodiscard]] friend bool operator==(const Signature& a, const Signature& b) noexcept {
        return std::memcmp(a.bytes.data(), b.bytes.data(), 64) == 0;
    }
    [[nodiscard]] friend bool operator!=(const Signature& a, const Signature& b) noexcept {
        return !(a == b);
    }
};

struct PubkeyHash {
    [[nodiscard]] std::size_t operator()(const Pubkey& k) const noexcept {
        return static_cast<std::size_t>(k.fast_hash());
    }
};

static_assert(sizeof(Pubkey) == 32);
static_assert(sizeof(Hash) == 32);
static_assert(sizeof(Signature) == 64);
static_assert(std::is_trivially_copyable_v<Pubkey>);
static_assert(std::is_trivially_copyable_v<Hash>);
static_assert(std::is_trivially_copyable_v<Signature>);

// ----------------------------------------------------------------------------
// Well-Known Solana Native & Core Program IDs
// ----------------------------------------------------------------------------
namespace programs {
// System Program: 11111111111111111111111111111111 (all 32 zero bytes)
inline constexpr Pubkey SYSTEM_PROGRAM{};

// Compute Budget Program: ComputeBudget111111111111111111111111111111
inline constexpr Pubkey COMPUTE_BUDGET_PROGRAM = Pubkey{std::array<std::uint8_t, 32>{
    0x03, 0x06, 0x46, 0x6f, 0xe5, 0x21, 0x17, 0x32,
    0xff, 0xec, 0xad, 0xba, 0x72, 0xc3, 0x9b, 0xe7,
    0xbc, 0x8c, 0xe5, 0xbb, 0xc5, 0xf7, 0x12, 0x6b,
    0x2c, 0x43, 0x9b, 0x3a, 0x40, 0x00, 0x00, 0x00
}};

// BPF Loader Upgradeable: BPFLoaderUpgradeab1e11111111111111111111111
inline constexpr Pubkey BPF_LOADER_UPGRADEABLE = Pubkey{std::array<std::uint8_t, 32>{
    0x02, 0xa8, 0xf6, 0x91, 0x4e, 0x88, 0xa1, 0xb0,
    0xe2, 0x10, 0x15, 0x3e, 0xf7, 0x63, 0xae, 0x2b,
    0x00, 0xc2, 0xb9, 0x3d, 0x16, 0xc1, 0x24, 0xd2,
    0xc0, 0x53, 0x7a, 0x10, 0x04, 0x80, 0x00, 0x00
}};

// SPL Token Program: TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA
inline constexpr Pubkey SPL_TOKEN_PROGRAM = Pubkey{std::array<std::uint8_t, 32>{
    0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93,
    0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac,
    0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91,
    0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9
}};

// Vote Program: Vote111111111111111111111111111111111111111
inline constexpr Pubkey VOTE_PROGRAM = Pubkey{std::array<std::uint8_t, 32>{
    0x07, 0x61, 0x48, 0x1d, 0x35, 0x74, 0x74, 0xbb,
    0x7c, 0x4d, 0x76, 0x24, 0xeb, 0xd3, 0xbd, 0xb3,
    0xd8, 0x35, 0x5e, 0x73, 0xd1, 0x10, 0x43, 0xfc,
    0x0d, 0xa3, 0x53, 0x80, 0x00, 0x00, 0x00, 0x00
}};
} // namespace programs

// ----------------------------------------------------------------------------
// Solana compact-u16 wire format (strict canonical decoding!)
//
// TEACHING NOTE:
// Solana uses a variable-length 1..3 byte LEB128-like encoding for array
// lengths inside transactions (signatures, accounts, instructions).
// Protocol security rule: non-canonical encodings (e.g., encoding 0 as 2 bytes
// `0x80 0x00` or setting unused top bits in byte 2 > 0x03) MUST be rejected,
// otherwise two distinct wire payloads could hash to different transaction IDs
// while deserializing to the same message (a classic consensus malleability bug).
// ----------------------------------------------------------------------------
struct CompactU16 {
    static std::size_t encode(std::uint16_t val, std::uint8_t* out) noexcept {
        if (val < 0x80) {
            out[0] = static_cast<std::uint8_t>(val);
            return 1;
        }
        if (val < 0x4000) {
            out[0] = static_cast<std::uint8_t>((val & 0x7F) | 0x80);
            out[1] = static_cast<std::uint8_t>(val >> 7);
            return 2;
        }
        out[0] = static_cast<std::uint8_t>((val & 0x7F) | 0x80);
        out[1] = static_cast<std::uint8_t>(((val >> 7) & 0x7F) | 0x80);
        out[2] = static_cast<std::uint8_t>(val >> 14);
        return 3;
    }

    // Decodes from `buf`, advancing `offset`. Returns std::nullopt on truncation
    // or non-canonical encoding.
    [[nodiscard]] static std::optional<std::uint16_t>
    decode(std::span<const std::uint8_t> buf, std::size_t& offset) noexcept {
        if (offset >= buf.size()) return std::nullopt;
        std::uint8_t b0 = buf[offset++];
        if ((b0 & 0x80) == 0) {
            return static_cast<std::uint16_t>(b0);
        }
        if (offset >= buf.size()) return std::nullopt;
        std::uint8_t b1 = buf[offset++];
        if ((b1 & 0x80) == 0) {
            if (b1 == 0) return std::nullopt; // Non-canonical (could fit in 1 byte)
            return static_cast<std::uint16_t>((b0 & 0x7F) | (static_cast<std::uint16_t>(b1) << 7));
        }
        if (offset >= buf.size()) return std::nullopt;
        std::uint8_t b2 = buf[offset++];
        if (b2 == 0 || b2 > 0x03) return std::nullopt; // Non-canonical or overflows uint16_t
        return static_cast<std::uint16_t>((b0 & 0x7F) |
                                          (static_cast<std::uint16_t>(b1 & 0x7F) << 7) |
                                          (static_cast<std::uint16_t>(b2) << 14));
    }
};

// Little-endian unaligned helpers (compiles to single LDR/STR on ARM64 & x86_64)
[[nodiscard]] inline std::uint16_t load_le16(const std::uint8_t* p) noexcept {
    std::uint16_t v; std::memcpy(&v, p, 2); return v;
}
[[nodiscard]] inline std::uint32_t load_le32(const std::uint8_t* p) noexcept {
    std::uint32_t v; std::memcpy(&v, p, 4); return v;
}
[[nodiscard]] inline std::uint64_t load_le64(const std::uint8_t* p) noexcept {
    std::uint64_t v; std::memcpy(&v, p, 8); return v;
}
inline void store_le16(std::uint8_t* p, std::uint16_t v) noexcept { std::memcpy(p, &v, 2); }
inline void store_le32(std::uint8_t* p, std::uint32_t v) noexcept { std::memcpy(p, &v, 4); }
inline void store_le64(std::uint8_t* p, std::uint64_t v) noexcept { std::memcpy(p, &v, 8); }

} // namespace solana
