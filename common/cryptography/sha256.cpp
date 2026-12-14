// ============================================================================
// common/cryptography/sha256.cpp — ARMv8 FEAT_SHA256 + Portable SHA-256
// ============================================================================

#include "cryptography/sha256.hpp"

#include <cstring>

#if defined(__ARM_FEATURE_CRYPTO) || defined(__ARM_FEATURE_SHA2)
#include <arm_neon.h>
#define SOLANA_HAS_ARM_SHA256 1
#else
#define SOLANA_HAS_ARM_SHA256 0
#endif

namespace solana::crypto {

namespace {

alignas(64) constexpr std::uint32_t K256[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

constexpr std::uint32_t IV256[8] = {
    0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
    0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
};

#if !SOLANA_HAS_ARM_SHA256
[[nodiscard]] inline std::uint32_t rotr32(std::uint32_t x, unsigned n) noexcept {
    return (x >> n) | (x << (32U - n));
}

[[nodiscard]] inline std::uint32_t load_be32(const std::uint8_t* p) noexcept {
    return (static_cast<std::uint32_t>(p[0]) << 24) |
           (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8)  |
           static_cast<std::uint32_t>(p[3]);
}
#endif

inline void store_be32(std::uint8_t* p, std::uint32_t v) noexcept {
    p[0] = static_cast<std::uint8_t>(v >> 24);
    p[1] = static_cast<std::uint8_t>(v >> 16);
    p[2] = static_cast<std::uint8_t>(v >> 8);
    p[3] = static_cast<std::uint8_t>(v);
}

#if SOLANA_HAS_ARM_SHA256

// ----------------------------------------------------------------------------
// ARMv8 Hardware SHA-256 Single-Block Compression
//
// TEACHING NOTE:
// ARMv8 provides 4 hardware instructions that execute 4 SHA-256 rounds per pair:
//   - `vsha256hq_u32(abcd, efgh, wk)`:  updates state (a,b,c,d) for 4 rounds
//   - `vsha256h2q_u32(efgh, abcd, wk)`: updates state (e,f,g,h) for 4 rounds
//   - `vsha256su0q_u32(w0, w1)`:        part 1 of message schedule expansion
//   - `vsha256su1q_u32(t, w2, w3)`:     part 2 of message schedule expansion
//
// A full 64-round compression takes just 32 SHA256H/H2 + 24 SU0/SU1 + 16 ADD
// instructions (~35-45 cycles on Apple M5 Pro!), compared to ~700 cycles scalar!
// ----------------------------------------------------------------------------
inline void sha256_compress_arm_regs(uint32x4_t& s0, uint32x4_t& s1,
                                     uint32x4_t m0, uint32x4_t m1,
                                     uint32x4_t m2, uint32x4_t m3) noexcept {
    const uint32x4_t orig0 = s0;
    const uint32x4_t orig1 = s1;
    uint32x4_t tmp, wk;

#define SHA256_4ROUNDS(K_OFF, MSG) do {                 \
    wk  = vaddq_u32((MSG), vld1q_u32(&K256[(K_OFF)]));  \
    tmp = s0;                                           \
    s0  = vsha256hq_u32(s0, s1, wk);                    \
    s1  = vsha256h2q_u32(s1, tmp, wk);                  \
} while (0)

#define SHA256_SCHED(M0, M1, M2, M3) do {               \
    (M0) = vsha256su0q_u32((M0), (M1));                 \
    (M0) = vsha256su1q_u32((M0), (M2), (M3));           \
} while (0)

    // Rounds 0..15 + schedule 16..31
    SHA256_4ROUNDS(0,  m0); SHA256_SCHED(m0, m1, m2, m3);
    SHA256_4ROUNDS(4,  m1); SHA256_SCHED(m1, m2, m3, m0);
    SHA256_4ROUNDS(8,  m2); SHA256_SCHED(m2, m3, m0, m1);
    SHA256_4ROUNDS(12, m3); SHA256_SCHED(m3, m0, m1, m2);

    // Rounds 16..31 + schedule 32..47
    SHA256_4ROUNDS(16, m0); SHA256_SCHED(m0, m1, m2, m3);
    SHA256_4ROUNDS(20, m1); SHA256_SCHED(m1, m2, m3, m0);
    SHA256_4ROUNDS(24, m2); SHA256_SCHED(m2, m3, m0, m1);
    SHA256_4ROUNDS(28, m3); SHA256_SCHED(m3, m0, m1, m2);

    // Rounds 32..47 + schedule 48..63
    SHA256_4ROUNDS(32, m0); SHA256_SCHED(m0, m1, m2, m3);
    SHA256_4ROUNDS(36, m1); SHA256_SCHED(m1, m2, m3, m0);
    SHA256_4ROUNDS(40, m2); SHA256_SCHED(m2, m3, m0, m1);
    SHA256_4ROUNDS(44, m3); SHA256_SCHED(m3, m0, m1, m2);

    // Rounds 48..63 (final 16 rounds need no further schedule expansion)
    SHA256_4ROUNDS(48, m0);
    SHA256_4ROUNDS(52, m1);
    SHA256_4ROUNDS(56, m2);
    SHA256_4ROUNDS(60, m3);

#undef SHA256_4ROUNDS
#undef SHA256_SCHED

    s0 = vaddq_u32(s0, orig0);
    s1 = vaddq_u32(s1, orig1);
}

inline uint32x4_t load_be32x4(const std::uint8_t* p) noexcept {
    return vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p)));
}

inline void store_be32x4(std::uint8_t* p, uint32x4_t v) noexcept {
    vst1q_u8(p, vrev32q_u8(vreinterpretq_u8_u32(v)));
}

// ----------------------------------------------------------------------------
// 4-Way Interleaved Hardware SHA-256 Compression (Single Block × 4 Streams)
//
// TEACHING NOTE:
// Why interleave 4 hashes in the same instruction stream?
// `vsha256hq_u32` has a ~2-3 cycle latency on Apple Silicon, and `s0` depends
// directly on the previous `s0`. A single stream therefore bubbles the crypto
// unit waiting for its own dependency! Interleaving 4 independent streams lets
// the out-of-order core issue 4 independent SHA256H instructions back-to-back,
// approaching ~3x the throughput of sequential calls on the same single core!
// ----------------------------------------------------------------------------
inline void sha256_compress_arm_x4(
    uint32x4_t s0[4], uint32x4_t s1[4],
    uint32x4_t m0[4], uint32x4_t m1[4],
    uint32x4_t m2[4], uint32x4_t m3[4]) noexcept
{
    uint32x4_t o0[4] = {s0[0], s0[1], s0[2], s0[3]};
    uint32x4_t o1[4] = {s1[0], s1[1], s1[2], s1[3]};

#define STEP4(K_OFF, MA, MB, MC, MD, DO_SCHED) do {                     \
    const uint32x4_t kv = vld1q_u32(&K256[(K_OFF)]);                    \
    for (int i = 0; i < 4; ++i) {                                       \
        uint32x4_t wk = vaddq_u32((MA)[i], kv);                         \
        uint32x4_t t  = s0[i];                                          \
        s0[i] = vsha256hq_u32(s0[i], s1[i], wk);                        \
        s1[i] = vsha256h2q_u32(s1[i], t, wk);                           \
        if constexpr (DO_SCHED) {                                       \
            (MA)[i] = vsha256su0q_u32((MA)[i], (MB)[i]);                \
            (MA)[i] = vsha256su1q_u32((MA)[i], (MC)[i], (MD)[i]);       \
        }                                                               \
    }                                                                   \
} while (0)

    STEP4(0,  m0, m1, m2, m3, true);
    STEP4(4,  m1, m2, m3, m0, true);
    STEP4(8,  m2, m3, m0, m1, true);
    STEP4(12, m3, m0, m1, m2, true);

    STEP4(16, m0, m1, m2, m3, true);
    STEP4(20, m1, m2, m3, m0, true);
    STEP4(24, m2, m3, m0, m1, true);
    STEP4(28, m3, m0, m1, m2, true);

    STEP4(32, m0, m1, m2, m3, true);
    STEP4(36, m1, m2, m3, m0, true);
    STEP4(40, m2, m3, m0, m1, true);
    STEP4(44, m3, m0, m1, m2, true);

    STEP4(48, m0, m1, m2, m3, false);
    STEP4(52, m1, m2, m3, m0, false);
    STEP4(56, m2, m3, m0, m1, false);
    STEP4(60, m3, m0, m1, m2, false);

#undef STEP4

    for (int i = 0; i < 4; ++i) {
        s0[i] = vaddq_u32(s0[i], o0[i]);
        s1[i] = vaddq_u32(s1[i], o1[i]);
    }
}

#else

void sha256_compress_scalar(std::uint32_t state[8], const std::uint8_t block[64]) noexcept {
    std::uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = load_be32(block + 4 * i);
    }
    for (int i = 16; i < 64; ++i) {
        std::uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        std::uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19)  ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    std::uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    std::uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 64; ++i) {
        std::uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        std::uint32_t ch = (e & f) ^ ((~e) & g);
        std::uint32_t t1 = h + S1 + ch + K256[i] + w[i];
        std::uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        std::uint32_t t2 = S0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

#endif

} // namespace

void Sha256::reset() noexcept {
    std::memcpy(state_, IV256, sizeof(state_));
    total_bytes_ = 0;
    buf_len_ = 0;
}

void Sha256::compress_block(const std::uint8_t block[64]) noexcept {
#if SOLANA_HAS_ARM_SHA256
    uint32x4_t s0 = vld1q_u32(state_ + 0);
    uint32x4_t s1 = vld1q_u32(state_ + 4);
    uint32x4_t m0 = load_be32x4(block + 0);
    uint32x4_t m1 = load_be32x4(block + 16);
    uint32x4_t m2 = load_be32x4(block + 32);
    uint32x4_t m3 = load_be32x4(block + 48);
    sha256_compress_arm_regs(s0, s1, m0, m1, m2, m3);
    vst1q_u32(state_ + 0, s0);
    vst1q_u32(state_ + 4, s1);
#else
    sha256_compress_scalar(state_, block);
#endif
}

void Sha256::update(const std::uint8_t* data, std::size_t len) noexcept {
    total_bytes_ += len;
    if (buf_len_ > 0) {
        std::size_t take = (64 - buf_len_ < len) ? (64 - buf_len_) : len;
        std::memcpy(buf_ + buf_len_, data, take);
        buf_len_ += take;
        data += take;
        len -= take;
        if (buf_len_ == 64) {
            compress_block(buf_);
            buf_len_ = 0;
        }
    }
    while (len >= 64) {
        compress_block(data);
        data += 64;
        len -= 64;
    }
    if (len > 0) {
        std::memcpy(buf_, data, len);
        buf_len_ = len;
    }
}

Hash Sha256::finalize() noexcept {
    const std::uint64_t total_bits = total_bytes_ * 8ULL;
    buf_[buf_len_++] = 0x80;
    if (buf_len_ > 56) {
        std::memset(buf_ + buf_len_, 0, 64 - buf_len_);
        compress_block(buf_);
        buf_len_ = 0;
    }
    std::memset(buf_ + buf_len_, 0, 56 - buf_len_);
    store_be32(buf_ + 56, static_cast<std::uint32_t>(total_bits >> 32));
    store_be32(buf_ + 60, static_cast<std::uint32_t>(total_bits));
    compress_block(buf_);

    Hash out;
    for (int i = 0; i < 8; ++i) {
        store_be32(out.data() + 4 * i, state_[i]);
    }
    return out;
}

// ----------------------------------------------------------------------------
// Fast Paths
// ----------------------------------------------------------------------------

void sha256_32(const std::uint8_t in[32], std::uint8_t out[32]) noexcept {
#if SOLANA_HAS_ARM_SHA256
    uint32x4_t s0 = vld1q_u32(IV256 + 0);
    uint32x4_t s1 = vld1q_u32(IV256 + 4);
    uint32x4_t m0 = load_be32x4(in + 0);
    uint32x4_t m1 = load_be32x4(in + 16);
    // Padding for 32-byte (256-bit) message: word 8 = 0x80000000, word 15 = 256.
    const uint32x4_t m2 = {0x80000000U, 0U, 0U, 0U};
    const uint32x4_t m3 = {0U, 0U, 0U, 256U};
    sha256_compress_arm_regs(s0, s1, m0, m1, m2, m3);
    store_be32x4(out + 0, s0);
    store_be32x4(out + 16, s1);
#else
    Hash h = Sha256::hash(in, 32);
    std::memcpy(out, h.data(), 32);
#endif
}

void sha256_64(const std::uint8_t a[32], const std::uint8_t b[32], std::uint8_t out[32]) noexcept {
#if SOLANA_HAS_ARM_SHA256
    uint32x4_t s0 = vld1q_u32(IV256 + 0);
    uint32x4_t s1 = vld1q_u32(IV256 + 4);
    // Block 1: 64 bytes of payload (a || b)
    sha256_compress_arm_regs(s0, s1,
                             load_be32x4(a + 0), load_be32x4(a + 16),
                             load_be32x4(b + 0), load_be32x4(b + 16));
    // Block 2: 0x80 padding + bit length = 512
    const uint32x4_t p0 = {0x80000000U, 0U, 0U, 0U};
    const uint32x4_t p1 = {0U, 0U, 0U, 0U};
    const uint32x4_t p2 = {0U, 0U, 0U, 0U};
    const uint32x4_t p3 = {0U, 0U, 0U, 512U};
    sha256_compress_arm_regs(s0, s1, p0, p1, p2, p3);
    store_be32x4(out + 0, s0);
    store_be32x4(out + 16, s1);
#else
    Sha256 ctx;
    ctx.update(a, 32);
    ctx.update(b, 32);
    Hash h = ctx.finalize();
    std::memcpy(out, h.data(), 32);
#endif
}

void sha256_merkle_node_20(const std::uint8_t left[20],
                           const std::uint8_t right[20],
                           std::uint8_t out[20]) noexcept {
    // 1 + 20 + 20 = 41 bytes -> fits in a single 64-byte SHA-256 block!
    alignas(16) std::uint8_t blk[64]{};
    blk[0] = 0x01; // Solana shred Merkle internal node domain separator
    std::memcpy(blk + 1,  left,  20);
    std::memcpy(blk + 21, right, 20);
    blk[41] = 0x80;
    // Bit length = 41 * 8 = 328 = 0x0148
    blk[62] = 0x01;
    blk[63] = 0x48;

#if SOLANA_HAS_ARM_SHA256
    uint32x4_t s0 = vld1q_u32(IV256 + 0);
    uint32x4_t s1 = vld1q_u32(IV256 + 4);
    sha256_compress_arm_regs(s0, s1,
                             load_be32x4(blk + 0), load_be32x4(blk + 16),
                             load_be32x4(blk + 32), load_be32x4(blk + 48));
    alignas(16) std::uint8_t digest[32];
    store_be32x4(digest + 0, s0);
    store_be32x4(digest + 16, s1);
    std::memcpy(out, digest, 20);
#else
    std::uint32_t st[8];
    std::memcpy(st, IV256, sizeof(st));
    sha256_compress_scalar(st, blk);
    for (int i = 0; i < 5; ++i) store_be32(out + 4 * i, st[i]);
#endif
}

void sha256_32_x4(const std::uint8_t in0[32], const std::uint8_t in1[32],
                  const std::uint8_t in2[32], const std::uint8_t in3[32],
                  std::uint8_t out0[32], std::uint8_t out1[32],
                  std::uint8_t out2[32], std::uint8_t out3[32]) noexcept {
#if SOLANA_HAS_ARM_SHA256
    const uint32x4_t iv0 = vld1q_u32(IV256 + 0);
    const uint32x4_t iv1 = vld1q_u32(IV256 + 4);
    uint32x4_t s0[4] = {iv0, iv0, iv0, iv0};
    uint32x4_t s1[4] = {iv1, iv1, iv1, iv1};
    uint32x4_t m0[4] = {load_be32x4(in0), load_be32x4(in1), load_be32x4(in2), load_be32x4(in3)};
    uint32x4_t m1[4] = {load_be32x4(in0 + 16), load_be32x4(in1 + 16),
                        load_be32x4(in2 + 16), load_be32x4(in3 + 16)};
    const uint32x4_t p2 = {0x80000000U, 0U, 0U, 0U};
    const uint32x4_t p3 = {0U, 0U, 0U, 256U};
    uint32x4_t m2[4] = {p2, p2, p2, p2};
    uint32x4_t m3[4] = {p3, p3, p3, p3};

    sha256_compress_arm_x4(s0, s1, m0, m1, m2, m3);

    store_be32x4(out0 + 0, s0[0]); store_be32x4(out0 + 16, s1[0]);
    store_be32x4(out1 + 0, s0[1]); store_be32x4(out1 + 16, s1[1]);
    store_be32x4(out2 + 0, s0[2]); store_be32x4(out2 + 16, s1[2]);
    store_be32x4(out3 + 0, s0[3]); store_be32x4(out3 + 16, s1[3]);
#else
    sha256_32(in0, out0);
    sha256_32(in1, out1);
    sha256_32(in2, out2);
    sha256_32(in3, out3);
#endif
}

void sha256_merkle_node_20_x4(const std::uint8_t* left[4],
                              const std::uint8_t* right[4],
                              std::uint8_t* out[4]) noexcept {
#if SOLANA_HAS_ARM_SHA256
    alignas(16) std::uint8_t blk[4][64]{};
    for (int i = 0; i < 4; ++i) {
        blk[i][0] = 0x01;
        std::memcpy(blk[i] + 1,  left[i],  20);
        std::memcpy(blk[i] + 21, right[i], 20);
        blk[i][41] = 0x80;
        blk[i][62] = 0x01;
        blk[i][63] = 0x48;
    }
    const uint32x4_t iv0 = vld1q_u32(IV256 + 0);
    const uint32x4_t iv1 = vld1q_u32(IV256 + 4);
    uint32x4_t s0[4] = {iv0, iv0, iv0, iv0};
    uint32x4_t s1[4] = {iv1, iv1, iv1, iv1};
    uint32x4_t m0[4] = {load_be32x4(blk[0] + 0),  load_be32x4(blk[1] + 0),
                        load_be32x4(blk[2] + 0),  load_be32x4(blk[3] + 0)};
    uint32x4_t m1[4] = {load_be32x4(blk[0] + 16), load_be32x4(blk[1] + 16),
                        load_be32x4(blk[2] + 16), load_be32x4(blk[3] + 16)};
    uint32x4_t m2[4] = {load_be32x4(blk[0] + 32), load_be32x4(blk[1] + 32),
                        load_be32x4(blk[2] + 32), load_be32x4(blk[3] + 32)};
    uint32x4_t m3[4] = {load_be32x4(blk[0] + 48), load_be32x4(blk[1] + 48),
                        load_be32x4(blk[2] + 48), load_be32x4(blk[3] + 48)};
    sha256_compress_arm_x4(s0, s1, m0, m1, m2, m3);
    for (int i = 0; i < 4; ++i) {
        alignas(16) std::uint8_t digest[32];
        store_be32x4(digest + 0, s0[i]);
        store_be32x4(digest + 16, s1[i]);
        std::memcpy(out[i], digest, 20);
    }
#else
    for (int i = 0; i < 4; ++i) {
        sha256_merkle_node_20(left[i], right[i], out[i]);
    }
#endif
}

Hash poh_hash_chain(const Hash& start, std::uint64_t iters) noexcept {
    if (iters == 0) return start;
#if SOLANA_HAS_ARM_SHA256
    // TEACHING NOTE:
    // Notice we NEVER byte-swap back and forth inside the PoH loop!
    // The output `s0, s1` of iteration `i` is ALREADY in big-endian word order
    // (uint32x4_t), which is the EXACT format `m0, m1` expects on iteration `i+1`!
    // Eliminating 2× `vrev32q_u8` + stack loads/stores per iteration shaves
    // ~4–6 cycles off every single sequential PoH hash!
    const uint32x4_t iv0 = vld1q_u32(IV256 + 0);
    const uint32x4_t iv1 = vld1q_u32(IV256 + 4);
    const uint32x4_t p2  = {0x80000000U, 0U, 0U, 0U};
    const uint32x4_t p3  = {0U, 0U, 0U, 256U};

    uint32x4_t cur0 = load_be32x4(start.data() + 0);
    uint32x4_t cur1 = load_be32x4(start.data() + 16);

    for (std::uint64_t i = 0; i < iters; ++i) {
        uint32x4_t s0 = iv0;
        uint32x4_t s1 = iv1;
        sha256_compress_arm_regs(s0, s1, cur0, cur1, p2, p3);
        cur0 = s0;
        cur1 = s1;
    }

    Hash out;
    store_be32x4(out.data() + 0, cur0);
    store_be32x4(out.data() + 16, cur1);
    return out;
#else
    Hash cur = start;
    for (std::uint64_t i = 0; i < iters; ++i) {
        sha256_32(cur.data(), cur.data());
    }
    return cur;
#endif
}

void poh_hash_chain_x4(Hash hashes[4], std::uint64_t iters) noexcept {
    if (iters == 0) return;
#if SOLANA_HAS_ARM_SHA256
    const uint32x4_t iv0 = vld1q_u32(IV256 + 0);
    const uint32x4_t iv1 = vld1q_u32(IV256 + 4);
    const uint32x4_t p2  = {0x80000000U, 0U, 0U, 0U};
    const uint32x4_t p3  = {0U, 0U, 0U, 256U};

    uint32x4_t cur0[4] = {
        load_be32x4(hashes[0].data()), load_be32x4(hashes[1].data()),
        load_be32x4(hashes[2].data()), load_be32x4(hashes[3].data())
    };
    uint32x4_t cur1[4] = {
        load_be32x4(hashes[0].data() + 16), load_be32x4(hashes[1].data() + 16),
        load_be32x4(hashes[2].data() + 16), load_be32x4(hashes[3].data() + 16)
    };

    for (std::uint64_t iter = 0; iter < iters; ++iter) {
        uint32x4_t s0[4] = {iv0, iv0, iv0, iv0};
        uint32x4_t s1[4] = {iv1, iv1, iv1, iv1};
        uint32x4_t m0[4] = {cur0[0], cur0[1], cur0[2], cur0[3]};
        uint32x4_t m1[4] = {cur1[0], cur1[1], cur1[2], cur1[3]};
        uint32x4_t m2[4] = {p2, p2, p2, p2};
        uint32x4_t m3[4] = {p3, p3, p3, p3};
        sha256_compress_arm_x4(s0, s1, m0, m1, m2, m3);
        for (int i = 0; i < 4; ++i) {
            cur0[i] = s0[i];
            cur1[i] = s1[i];
        }
    }

    for (int i = 0; i < 4; ++i) {
        store_be32x4(hashes[i].data() + 0, cur0[i]);
        store_be32x4(hashes[i].data() + 16, cur1[i]);
    }
#else
    for (int i = 0; i < 4; ++i) {
        hashes[i] = poh_hash_chain(hashes[i], iters);
    }
#endif
}

} // namespace solana::crypto
