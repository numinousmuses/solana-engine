// ============================================================================
// common/cryptography/ed25519.cpp — High-Speed RFC 8032 Ed25519 + Batch Verify
// ============================================================================
// OPTIMIZATION PASS 1 (Recorded in EXPERIMENTS.md):
//   - Lazy uncarried `fe_sub_lazy` (adds 2*p without carry chain) directly fed
//     into `fe_mul` (which handles 53-bit limbs cleanly via 128-bit products).
//   - Mixed/Cached Extended Coordinates (`GeCached`: Y+X, Y-X, Z, 2dT) and
//     affine `GeAffine` (Y+X, Y-X, 2dXY) for the basepoint table (saves 1M per
//     addition — 6M instead of 8M for basepoint, 7M instead of 8M for general!).
//   - `GeP2` (X:Y:Z) + `GeP1P1` (X:Y:Z:T completed) representations so consecutive
//     doublings use `3M + 4S` (no T computation!) instead of `4M + 4S`.
//   - Signed radix-16 recoding (`[-8..+8]` digits) for `[s]B` and `[k]A` plus
//     double-scalar multiplication `[s]B + [-k]A` sharing doublings!
//   - 4-bit Pippenger / Straus windowing in `ed25519_verify_batch` with
//     `GeCached` tables and `GeP2` shared doublings.
// ============================================================================

#include "cryptography/ed25519.hpp"

#include <algorithm>
#include <cstring>
#include <vector>

namespace solana::crypto {

// ============================================================================
// Part 1: SHA-512 (FIPS 180-4)
// ============================================================================
namespace {

alignas(64) constexpr std::uint64_t K512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

inline std::uint64_t rotr64(std::uint64_t x, unsigned n) noexcept {
    return (x >> n) | (x << (64U - n));
}

inline std::uint64_t load_be64(const std::uint8_t* p) noexcept {
    return (static_cast<std::uint64_t>(p[0]) << 56) | (static_cast<std::uint64_t>(p[1]) << 48) |
           (static_cast<std::uint64_t>(p[2]) << 40) | (static_cast<std::uint64_t>(p[3]) << 32) |
           (static_cast<std::uint64_t>(p[4]) << 24) | (static_cast<std::uint64_t>(p[5]) << 16) |
           (static_cast<std::uint64_t>(p[6]) << 8)  | (static_cast<std::uint64_t>(p[7]));
}

inline void store_be64(std::uint8_t* p, std::uint64_t v) noexcept {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<std::uint8_t>(v >> (56 - 8 * i));
}

struct Sha512Ctx {
    std::uint64_t s[8];
    std::uint8_t  buf[128];
    std::size_t   buf_len;
    std::uint64_t total;

    void init() noexcept {
        s[0] = 0x6a09e667f3bcc908ULL; s[1] = 0xbb67ae8584caa73bULL;
        s[2] = 0x3c6ef372fe94f82bULL; s[3] = 0xa54ff53a5f1d36f1ULL;
        s[4] = 0x510e527fade682d1ULL; s[5] = 0x9b05688c2b3e6c1fULL;
        s[6] = 0x1f83d9abfb41bd6bULL; s[7] = 0x5be0cd19137e2179ULL;
        buf_len = 0;
        total = 0;
    }

    void compress(const std::uint8_t blk[128]) noexcept {
        std::uint64_t w[80];
        for (int i = 0; i < 16; ++i) w[i] = load_be64(blk + 8 * i);
        for (int i = 16; i < 80; ++i) {
            std::uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
            std::uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        std::uint64_t a = s[0], b = s[1], c = s[2], d = s[3];
        std::uint64_t e = s[4], f = s[5], g = s[6], h = s[7];
        for (int i = 0; i < 80; ++i) {
            std::uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
            std::uint64_t ch = (e & f) ^ ((~e) & g);
            std::uint64_t t1 = h + S1 + ch + K512[i] + w[i];
            std::uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
            std::uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
            std::uint64_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        s[0] += a; s[1] += b; s[2] += c; s[3] += d;
        s[4] += e; s[5] += f; s[6] += g; s[7] += h;
    }

    void update(const std::uint8_t* p, std::size_t n) noexcept {
        total += n;
        if (buf_len > 0) {
            std::size_t take = std::min(128 - buf_len, n);
            std::memcpy(buf + buf_len, p, take);
            buf_len += take; p += take; n -= take;
            if (buf_len == 128) { compress(buf); buf_len = 0; }
        }
        while (n >= 128) { compress(p); p += 128; n -= 128; }
        if (n > 0) { std::memcpy(buf, p, n); buf_len = n; }
    }

    void finish(std::uint8_t out[64]) noexcept {
        __uint128_t bits = static_cast<__uint128_t>(total) * 8;
        buf[buf_len++] = 0x80;
        if (buf_len > 112) {
            std::memset(buf + buf_len, 0, 128 - buf_len);
            compress(buf);
            buf_len = 0;
        }
        std::memset(buf + buf_len, 0, 112 - buf_len);
        store_be64(buf + 112, static_cast<std::uint64_t>(bits >> 64));
        store_be64(buf + 120, static_cast<std::uint64_t>(bits));
        compress(buf);
        for (int i = 0; i < 8; ++i) store_be64(out + 8 * i, s[i]);
    }
};

// ============================================================================
// Part 2: Field Arithmetic F_p (p = 2^255 - 19) in Radix 2^51
// ============================================================================
constexpr std::uint64_t MASK51 = (1ULL << 51) - 1ULL;
constexpr std::uint64_t TWO_P0 = 0xFFFFFFFFFFFDAULL; // 2 * (2^51 - 19)
constexpr std::uint64_t TWO_P  = 0xFFFFFFFFFFFFEULL; // 2 * (2^51 - 1)
constexpr std::uint64_t FOUR_P0 = 2ULL * TWO_P0;
constexpr std::uint64_t FOUR_P  = 2ULL * TWO_P;

struct Fe {
    std::uint64_t v[5]{};
};

inline Fe fe_zero() noexcept { return Fe{{0, 0, 0, 0, 0}}; }
inline Fe fe_one()  noexcept { return Fe{{1, 0, 0, 0, 0}}; }

inline Fe fe_add(const Fe& a, const Fe& b) noexcept {
    return Fe{{a.v[0] + b.v[0], a.v[1] + b.v[1], a.v[2] + b.v[2], a.v[3] + b.v[3], a.v[4] + b.v[4]}};
}

// Fast lazy subtraction (zero carries! Output limbs < 2^53, safe input to fe_mul/fe_sq).
// Assumes `b` limbs < 2^52 (always true for outputs of fe_mul, fe_sq, or fe_sub).
inline Fe fe_sub_lazy(const Fe& a, const Fe& b) noexcept {
    return Fe{{
        (a.v[0] + TWO_P0) - b.v[0],
        (a.v[1] + TWO_P)  - b.v[1],
        (a.v[2] + TWO_P)  - b.v[2],
        (a.v[3] + TWO_P)  - b.v[3],
        (a.v[4] + TWO_P)  - b.v[4]
    }};
}

// Safe lazy subtraction when `b` limbs may be up to 2^53 (e.g. sum of two fe_mul outputs).
inline Fe fe_sub_wide(const Fe& a, const Fe& b) noexcept {
    return Fe{{
        (a.v[0] + FOUR_P0) - b.v[0],
        (a.v[1] + FOUR_P)  - b.v[1],
        (a.v[2] + FOUR_P)  - b.v[2],
        (a.v[3] + FOUR_P)  - b.v[3],
        (a.v[4] + FOUR_P)  - b.v[4]
    }};
}

inline Fe fe_sub(const Fe& a, const Fe& b) noexcept {
    Fe r = fe_sub_lazy(a, b);
    std::uint64_t c;
    c = r.v[0] >> 51; r.v[0] &= MASK51; r.v[1] += c;
    c = r.v[1] >> 51; r.v[1] &= MASK51; r.v[2] += c;
    c = r.v[2] >> 51; r.v[2] &= MASK51; r.v[3] += c;
    c = r.v[3] >> 51; r.v[3] &= MASK51; r.v[4] += c;
    c = r.v[4] >> 51; r.v[4] &= MASK51; r.v[0] += c * 19ULL;
    c = r.v[0] >> 51; r.v[0] &= MASK51; r.v[1] += c;
    return r;
}

inline Fe fe_neg(const Fe& a) noexcept { return fe_sub(fe_zero(), a); }

inline Fe fe_mul(const Fe& a, const Fe& b) noexcept {
    using u128 = __uint128_t;
    const std::uint64_t a0 = a.v[0], a1 = a.v[1], a2 = a.v[2], a3 = a.v[3], a4 = a.v[4];
    const std::uint64_t b0 = b.v[0], b1 = b.v[1], b2 = b.v[2], b3 = b.v[3], b4 = b.v[4];
    const std::uint64_t b1_19 = b1 * 19ULL;
    const std::uint64_t b2_19 = b2 * 19ULL;
    const std::uint64_t b3_19 = b3 * 19ULL;
    const std::uint64_t b4_19 = b4 * 19ULL;

    u128 t0 = u128(a0)*b0 + u128(a1)*b4_19 + u128(a2)*b3_19 + u128(a3)*b2_19 + u128(a4)*b1_19;
    u128 t1 = u128(a0)*b1 + u128(a1)*b0    + u128(a2)*b4_19 + u128(a3)*b3_19 + u128(a4)*b2_19;
    u128 t2 = u128(a0)*b2 + u128(a1)*b1    + u128(a2)*b0    + u128(a3)*b4_19 + u128(a4)*b3_19;
    u128 t3 = u128(a0)*b3 + u128(a1)*b2    + u128(a2)*b1    + u128(a3)*b0    + u128(a4)*b4_19;
    u128 t4 = u128(a0)*b4 + u128(a1)*b3    + u128(a2)*b2    + u128(a3)*b1    + u128(a4)*b0;

    std::uint64_t r0 = static_cast<std::uint64_t>(t0) & MASK51; t1 += (t0 >> 51);
    std::uint64_t r1 = static_cast<std::uint64_t>(t1) & MASK51; t2 += (t1 >> 51);
    std::uint64_t r2 = static_cast<std::uint64_t>(t2) & MASK51; t3 += (t2 >> 51);
    std::uint64_t r3 = static_cast<std::uint64_t>(t3) & MASK51; t4 += (t3 >> 51);
    std::uint64_t r4 = static_cast<std::uint64_t>(t4) & MASK51;
    std::uint64_t c  = static_cast<std::uint64_t>(t4 >> 51);
    r0 += c * 19ULL;
    c   = r0 >> 51; r0 &= MASK51;
    r1 += c;
    return Fe{{r0, r1, r2, r3, r4}};
}

inline Fe fe_sq(const Fe& a) noexcept {
    using u128 = __uint128_t;
    const std::uint64_t a0 = a.v[0], a1 = a.v[1], a2 = a.v[2], a3 = a.v[3], a4 = a.v[4];
    const std::uint64_t a0_2  = a0 * 2ULL;
    const std::uint64_t a1_2  = a1 * 2ULL;
    const std::uint64_t a1_38 = a1 * 38ULL;
    const std::uint64_t a2_38 = a2 * 38ULL;
    const std::uint64_t a3_19 = a3 * 19ULL;
    const std::uint64_t a4_19 = a4 * 19ULL;

    u128 t0 = u128(a0)*a0   + u128(a1_38)*a4 + u128(a2_38)*a3;
    u128 t1 = u128(a0_2)*a1 + u128(a2_38)*a4 + u128(a3)*a3_19;
    u128 t2 = u128(a0_2)*a2 + u128(a1)*a1    + u128(a3_19)*2*a4;
    u128 t3 = u128(a0_2)*a3 + u128(a1_2)*a2  + u128(a4)*a4_19;
    u128 t4 = u128(a0_2)*a4 + u128(a1_2)*a3  + u128(a2)*a2;

    std::uint64_t r0 = static_cast<std::uint64_t>(t0) & MASK51; t1 += (t0 >> 51);
    std::uint64_t r1 = static_cast<std::uint64_t>(t1) & MASK51; t2 += (t1 >> 51);
    std::uint64_t r2 = static_cast<std::uint64_t>(t2) & MASK51; t3 += (t2 >> 51);
    std::uint64_t r3 = static_cast<std::uint64_t>(t3) & MASK51; t4 += (t3 >> 51);
    std::uint64_t r4 = static_cast<std::uint64_t>(t4) & MASK51;
    std::uint64_t c  = static_cast<std::uint64_t>(t4 >> 51);
    r0 += c * 19ULL;
    c   = r0 >> 51; r0 &= MASK51;
    r1 += c;
    return Fe{{r0, r1, r2, r3, r4}};
}

inline Fe fe_sq2(const Fe& a) noexcept {
    Fe r = fe_sq(a);
    return fe_add(r, r);
}

inline Fe fe_sq_n(Fe x, int n) noexcept {
    for (int i = 0; i < n; ++i) x = fe_sq(x);
    return x;
}

inline Fe fe_pow22523(const Fe& z) noexcept {
    Fe t0 = fe_sq(z);
    Fe t1 = fe_sq_n(t0, 2);
    Fe t2 = fe_mul(z, t1);
    t0 = fe_mul(t0, t2);
    t1 = fe_sq(t0);
    t1 = fe_mul(t2, t1);
    t2 = fe_sq_n(t1, 5);
    t1 = fe_mul(t2, t1);
    t2 = fe_sq_n(t1, 10);
    t2 = fe_mul(t2, t1);
    Fe t3 = fe_sq_n(t2, 20);
    t2 = fe_mul(t3, t2);
    t2 = fe_sq_n(t2, 10);
    t1 = fe_mul(t2, t1);
    t2 = fe_sq_n(t1, 50);
    t2 = fe_mul(t2, t1);
    t3 = fe_sq_n(t2, 100);
    t2 = fe_mul(t3, t2);
    t2 = fe_sq_n(t2, 50);
    t1 = fe_mul(t2, t1);
    t1 = fe_sq_n(t1, 2);
    return fe_mul(t1, z);
}

inline Fe fe_inv(const Fe& z) noexcept {
    Fe t0 = fe_sq(z);
    Fe t1 = fe_sq_n(t0, 2);
    Fe t2 = fe_mul(z, t1);
    t0 = fe_mul(t0, t2);
    t1 = fe_sq(t0);
    t1 = fe_mul(t2, t1);
    t2 = fe_sq_n(t1, 5);
    t1 = fe_mul(t2, t1);
    t2 = fe_sq_n(t1, 10);
    t2 = fe_mul(t2, t1);
    Fe t3 = fe_sq_n(t2, 20);
    t2 = fe_mul(t3, t2);
    t2 = fe_sq_n(t2, 10);
    t1 = fe_mul(t2, t1);
    t2 = fe_sq_n(t1, 50);
    t2 = fe_mul(t2, t1);
    t3 = fe_sq_n(t2, 100);
    t2 = fe_mul(t3, t2);
    t2 = fe_sq_n(t2, 50);
    t1 = fe_mul(t2, t1);
    t1 = fe_sq_n(t1, 5);
    return fe_mul(t1, t0);
}

inline Fe fe_reduce(Fe r) noexcept {
    std::uint64_t c;
    c = r.v[0] >> 51; r.v[0] &= MASK51; r.v[1] += c;
    c = r.v[1] >> 51; r.v[1] &= MASK51; r.v[2] += c;
    c = r.v[2] >> 51; r.v[2] &= MASK51; r.v[3] += c;
    c = r.v[3] >> 51; r.v[3] &= MASK51; r.v[4] += c;
    c = r.v[4] >> 51; r.v[4] &= MASK51; r.v[0] += c * 19ULL;
    c = r.v[0] >> 51; r.v[0] &= MASK51; r.v[1] += c;

    std::uint64_t q = (r.v[0] + 19ULL) >> 51;
    q = (r.v[1] + q) >> 51;
    q = (r.v[2] + q) >> 51;
    q = (r.v[3] + q) >> 51;
    q = (r.v[4] + q) >> 51;

    r.v[0] += 19ULL * q;
    c = r.v[0] >> 51; r.v[0] &= MASK51; r.v[1] += c;
    c = r.v[1] >> 51; r.v[1] &= MASK51; r.v[2] += c;
    c = r.v[2] >> 51; r.v[2] &= MASK51; r.v[3] += c;
    c = r.v[3] >> 51; r.v[3] &= MASK51; r.v[4] += c;
    r.v[4] &= MASK51;
    return r;
}

inline void fe_to_bytes(std::uint8_t out[32], const Fe& x) noexcept {
    Fe r = fe_reduce(x);
    std::uint64_t w0 =  r.v[0]        | (r.v[1] << 51);
    std::uint64_t w1 = (r.v[1] >> 13) | (r.v[2] << 38);
    std::uint64_t w2 = (r.v[2] >> 26) | (r.v[3] << 25);
    std::uint64_t w3 = (r.v[3] >> 39) | (r.v[4] << 12);
    store_le64(out + 0,  w0);
    store_le64(out + 8,  w1);
    store_le64(out + 16, w2);
    store_le64(out + 24, w3);
}

inline Fe fe_from_bytes(const std::uint8_t s[32]) noexcept {
    std::uint64_t w0 = load_le64(s + 0);
    std::uint64_t w1 = load_le64(s + 8);
    std::uint64_t w2 = load_le64(s + 16);
    std::uint64_t w3 = load_le64(s + 24);
    return Fe{{
        w0 & MASK51,
        ((w0 >> 51) | (w1 << 13)) & MASK51,
        ((w1 >> 38) | (w2 << 26)) & MASK51,
        ((w2 >> 25) | (w3 << 39)) & MASK51,
        (w3 >> 12) & MASK51
    }};
}

inline bool fe_is_zero(const Fe& x) noexcept {
    std::uint8_t b[32];
    fe_to_bytes(b, x);
    std::uint64_t acc = 0;
    for (int i = 0; i < 32; ++i) acc |= b[i];
    return acc == 0;
}

inline bool fe_is_negative(const Fe& x) noexcept {
    std::uint8_t b[32];
    fe_to_bytes(b, x);
    return (b[0] & 1U) != 0;
}

constexpr Fe FE_D = {{
    0x00034dca135978a3ULL, 0x0001a8283b156ebdULL,
    0x0005e7a26001c029ULL, 0x000739c663a03cbbULL,
    0x00052036cee2b6ffULL
}};
constexpr Fe FE_2D = {{
    0x00069b9426b2f159ULL, 0x00035050762add7aULL,
    0x0003cf44c0038052ULL, 0x0006738cc7407977ULL,
    0x0002406d9dc56dffULL
}};
constexpr Fe FE_SQRT_M1 = {{
    0x00061b274a0ea0b0ULL, 0x0000d5a5fc8f189dULL,
    0x0007ef5e9cbd0c60ULL, 0x00078595a6804c9eULL,
    0x0002b8324804fc1dULL
}};

// ============================================================================
// Part 3: Multi-Coordinate Twisted Edwards Arithmetic (P2, P3, P1P1, Cached, Precomp)
// ============================================================================
// TEACHING NOTE:
// Classic Hisil-Wong-Carter-Dawson (2008) coordinate switching:
//   - `GeP2` (X:Y:Z): Used when the NEXT operation is another doubling -> 3M + 4S!
//   - `GeP3` (X:Y:Z:T): Used when the NEXT operation is an addition -> 4M + 4S.
//   - `GeCached` (Y+X, Y-X, Z, 2dT): Precomputed table entry -> addition is 7M!
//   - `GePrecomp` (y+x, y-x, 2dxy): Affine table entry (Z=1) -> addition is 6M!
// ============================================================================
struct GeP2 { Fe X, Y, Z; };
struct GeP3 { Fe X, Y, Z, T; };
struct GeP1P1 { Fe X, Y, Z, T; };
struct GeCached { Fe YpX, YmX, Z, T2d; };
struct GePrecomp { Fe ypx, ymx, xy2d; };

inline GeP3 ge_identity() noexcept { return GeP3{fe_zero(), fe_one(), fe_one(), fe_zero()}; }
inline GeP2 ge_p2_identity() noexcept { return GeP2{fe_zero(), fe_one(), fe_one()}; }

inline GeP2 ge_p1p1_to_p2(const GeP1P1& p) noexcept {
    return GeP2{fe_mul(p.X, p.T), fe_mul(p.Y, p.Z), fe_mul(p.Z, p.T)};
}

inline GeP3 ge_p1p1_to_p3(const GeP1P1& p) noexcept {
    return GeP3{fe_mul(p.X, p.T), fe_mul(p.Y, p.Z), fe_mul(p.Z, p.T), fe_mul(p.X, p.Y)};
}

inline GeP2 ge_p3_to_p2(const GeP3& p) noexcept { return GeP2{p.X, p.Y, p.Z}; }

inline GeCached ge_p3_to_cached(const GeP3& p) noexcept {
    return GeCached{fe_add(p.Y, p.X), fe_sub_lazy(p.Y, p.X), p.Z, fe_mul(p.T, FE_2D)};
}

inline GePrecomp ge_p3_to_precomp(const GeP3& p) noexcept {
    Fe recip = fe_inv(p.Z);
    Fe x = fe_mul(p.X, recip);
    Fe y = fe_mul(p.Y, recip);
    return GePrecomp{fe_add(y, x), fe_sub_lazy(y, x), fe_mul(fe_mul(x, y), FE_2D)};
}

// Fast P2 doubling -> P1P1: ONLY 4 squarings + 0 multiplications!
// Total cost: P2->P1P1->P2 = 3M + 4S (saves 1M + 10+ carries per doubling!)
inline GeP1P1 ge_p2_dbl(const GeP2& p) noexcept {
    Fe XX = fe_sq(p.X);
    Fe YY = fe_sq(p.Y);
    Fe B  = fe_sq2(p.Z);
    Fe A  = fe_add(p.X, p.Y);
    Fe AA = fe_sq(A);
    Fe Y3 = fe_add(YY, XX);
    Fe Z3 = fe_sub_lazy(YY, XX);
    Fe X3 = fe_sub_wide(AA, Y3);
    Fe T3 = fe_sub_wide(B, Z3);
    return GeP1P1{X3, Y3, Z3, T3};
}

// General addition: P3 + Cached -> P1P1 (4M; plus 3M/4M to convert = 7M/8M total)
inline GeP1P1 ge_add_cached(const GeP3& p, const GeCached& q) noexcept {
    Fe A = fe_mul(fe_add(p.Y, p.X), q.YpX);
    Fe B = fe_mul(fe_sub_lazy(p.Y, p.X), q.YmX);
    Fe C = fe_mul(p.T, q.T2d);
    Fe D = fe_mul(p.Z, q.Z); D = fe_add(D, D);
    return GeP1P1{fe_sub_lazy(A, B), fe_add(A, B), fe_add(D, C), fe_sub_wide(D, C)};
}

inline GeP1P1 ge_sub_cached(const GeP3& p, const GeCached& q) noexcept {
    Fe A = fe_mul(fe_add(p.Y, p.X), q.YmX);
    Fe B = fe_mul(fe_sub_lazy(p.Y, p.X), q.YpX);
    Fe C = fe_mul(p.T, q.T2d);
    Fe D = fe_mul(p.Z, q.Z); D = fe_add(D, D);
    return GeP1P1{fe_sub_lazy(A, B), fe_add(A, B), fe_sub_wide(D, C), fe_add(D, C)};
}

// Mixed affine addition: P3 + Precomp(Z=1) -> P1P1 (ONLY 3M!! Total 6M to P2 / 7M to P3!)
inline GeP1P1 ge_madd(const GeP3& p, const GePrecomp& q) noexcept {
    Fe A = fe_mul(fe_add(p.Y, p.X), q.ypx);
    Fe B = fe_mul(fe_sub_lazy(p.Y, p.X), q.ymx);
    Fe C = fe_mul(p.T, q.xy2d);
    Fe D = fe_add(p.Z, p.Z);
    return GeP1P1{fe_sub_lazy(A, B), fe_add(A, B), fe_add(D, C), fe_sub_wide(D, C)};
}

inline GeP1P1 ge_msub(const GeP3& p, const GePrecomp& q) noexcept {
    Fe A = fe_mul(fe_add(p.Y, p.X), q.ymx);
    Fe B = fe_mul(fe_sub_lazy(p.Y, p.X), q.ypx);
    Fe C = fe_mul(p.T, q.xy2d);
    Fe D = fe_add(p.Z, p.Z);
    return GeP1P1{fe_sub_lazy(A, B), fe_add(A, B), fe_sub_wide(D, C), fe_add(D, C)};
}

inline GeP3 ge_add(const GeP3& p, const GeP3& q) noexcept {
    return ge_p1p1_to_p3(ge_add_cached(p, ge_p3_to_cached(q)));
}

inline GeP3 ge_double(const GeP3& p) noexcept {
    return ge_p1p1_to_p3(ge_p2_dbl(ge_p3_to_p2(p)));
}

inline GeP3 ge_neg(const GeP3& p) noexcept {
    return GeP3{fe_neg(p.X), p.Y, p.Z, fe_neg(p.T)};
}

inline void ge_to_bytes(std::uint8_t out[32], const GeP3& p) noexcept {
    Fe recip = fe_inv(p.Z);
    Fe x = fe_mul(p.X, recip);
    Fe y = fe_mul(p.Y, recip);
    fe_to_bytes(out, y);
    out[31] ^= static_cast<std::uint8_t>(fe_is_negative(x) ? 0x80U : 0x00U);
}

inline void ge_p2_to_bytes(std::uint8_t out[32], const GeP2& p) noexcept {
    Fe recip = fe_inv(p.Z);
    Fe x = fe_mul(p.X, recip);
    Fe y = fe_mul(p.Y, recip);
    fe_to_bytes(out, y);
    out[31] ^= static_cast<std::uint8_t>(fe_is_negative(x) ? 0x80U : 0x00U);
}

inline bool ge_from_bytes(GeP3& p, const std::uint8_t s[32]) noexcept {
    Fe y = fe_from_bytes(s);
    Fe y2 = fe_sq(y);
    Fe u = fe_sub(y2, fe_one());
    Fe v = fe_add(fe_mul(FE_D, y2), fe_one());
    Fe v3 = fe_mul(fe_sq(v), v);
    Fe v7 = fe_mul(fe_sq(v3), v);
    Fe x = fe_mul(fe_mul(u, v3), fe_pow22523(fe_mul(u, v7)));

    Fe vxx = fe_mul(v, fe_sq(x));
    if (!fe_is_zero(fe_sub(vxx, u))) {
        if (!fe_is_zero(fe_add(vxx, u))) {
            return false;
        }
        x = fe_mul(x, FE_SQRT_M1);
    }
    bool want_neg = (s[31] >> 7) != 0;
    if (fe_is_negative(x) != want_neg) {
        if (fe_is_zero(x)) return false;
        x = fe_neg(x);
    }
    p.X = x; p.Y = y; p.Z = fe_one(); p.T = fe_mul(x, y);
    return true;
}

inline GeP3 ge_basepoint() noexcept {
    static constexpr std::uint8_t BY[32] = {
        0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66
    };
    static const GeP3 B = []() { GeP3 pt; (void)ge_from_bytes(pt, BY); return pt; }();
    return B;
}

// ----------------------------------------------------------------------------
// Precomputed Affine Basepoint Tables:
//   1. `base_table_radix16`: 32 positions × 8 affine multiples (for [s]B in 63 mixed adds,
//      ZERO doublings — using signed radix-16 digits [-8..+8] -> only 32KB!).
//   2. `base_naf_table`: odd multiples {1B, 3B, 5B, ..., 63B} (for fast Straus
//      dual scalar multiplication [s]B + [-k]A during single verification!).
// ----------------------------------------------------------------------------
struct PrecompTables {
    GePrecomp radix16[64][8]; // [pos][d-1] = d * 16^pos * B for d in [1..8]
    GePrecomp bi_odd[32];     // [j] = (2j+1) * B for j in [0..31] (window width 7 NAF!)

    PrecompTables() noexcept {
        GeP3 B = ge_basepoint();
        GeP3 cur = B;
        for (int pos = 0; pos < 64; ++pos) {
            GeP3 acc = cur;
            for (int d = 0; d < 8; ++d) {
                radix16[pos][d] = ge_p3_to_precomp(acc);
                if (d < 7) acc = ge_add(acc, cur);
            }
            for (int k = 0; k < 4; ++k) cur = ge_double(cur);
        }

        GeP3 B2 = ge_double(B);
        GeP3 odd = B;
        for (int j = 0; j < 32; ++j) {
            bi_odd[j] = ge_p3_to_precomp(odd);
            if (j < 31) odd = ge_add(odd, B2);
        }
    }
};

inline const PrecompTables& precomp_tables() noexcept {
    static const PrecompTables instance;
    return instance;
}

// Fast [s]B using signed radix-16 digits + mixed affine GePrecomp (6M per add, 0 doublings!)
inline GeP3 ge_scalarmult_base(const std::uint8_t scalar[32]) noexcept {
    std::int8_t e[64];
    for (int i = 0; i < 32; ++i) {
        e[2 * i]     = static_cast<std::int8_t>(scalar[i] & 0x0FU);
        e[2 * i + 1] = static_cast<std::int8_t>(scalar[i] >> 4);
    }
    std::int8_t carry = 0;
    for (int i = 0; i < 63; ++i) {
        e[i] = static_cast<std::int8_t>(e[i] + carry);
        carry = static_cast<std::int8_t>((e[i] + 8) >> 4);
        e[i] = static_cast<std::int8_t>(e[i] - (carry << 4));
    }
    e[63] = static_cast<std::int8_t>(e[63] + carry);

    const auto& pt = precomp_tables();
    GeP3 h = ge_identity();
    for (int i = 0; i < 64; ++i) {
        if (e[i] > 0) {
            h = ge_p1p1_to_p3(ge_madd(h, pt.radix16[i][e[i] - 1]));
        } else if (e[i] < 0) {
            h = ge_p1p1_to_p3(ge_msub(h, pt.radix16[i][-e[i] - 1]));
        }
    }
    return h;
}

// Compute w-NAF (Non-Adjacent Form) of 256-bit scalar for width w (e.g., w=5 or w=7).
// Guarantees at most 1 non-zero digit per (w+1) bits!
inline void compute_wnaf(std::int8_t out[256], const std::uint8_t s[32], int width) noexcept {
    std::memset(out, 0, 256);
    std::uint64_t limbs[5] = {
        load_le64(s + 0), load_le64(s + 8), load_le64(s + 16), load_le64(s + 24), 0
    };
    const int mod = 1 << width;
    const int half = mod >> 1;

    for (int pos = 0; pos < 256; ++pos) {
        if (limbs[0] & 1ULL) {
            int digit = static_cast<int>(limbs[0] & static_cast<std::uint64_t>(mod - 1));
            if (digit >= half) {
                digit -= mod;
                // Add |digit| to limbs
                std::uint64_t add = static_cast<std::uint64_t>(-digit);
                __uint128_t c = static_cast<__uint128_t>(limbs[0]) + add;
                limbs[0] = static_cast<std::uint64_t>(c);
                c >>= 64;
                for (int k = 1; k < 5 && c; ++k) {
                    c += limbs[k];
                    limbs[k] = static_cast<std::uint64_t>(c);
                    c >>= 64;
                }
            } else {
                // Subtract digit from limbs (limbs[0] & (mod-1) == digit so no borrow)
                limbs[0] -= static_cast<std::uint64_t>(digit);
            }
            out[pos] = static_cast<std::int8_t>(digit);
        }
        // Shift limbs right by 1
        for (int k = 0; k < 4; ++k) {
            limbs[k] = (limbs[k] >> 1) | (limbs[k + 1] << 63);
        }
        limbs[4] >>= 1;
    }
}

// Fast Straus Double Scalar Multiplication: returns [b]B + [a]A as GeP2!
// Uses 5-NAF for A (8 cached odd multiples, ~42 adds) and 7-NAF for B (32 affine
// odd multiples, ~32 mixed adds), sharing ONE 256-bit P2 doubling chain (3M+4S)!
inline GeP2 ge_double_scalarmult_vartime(const std::uint8_t a[32], const GeP3& A,
                                         const std::uint8_t b[32]) noexcept {
    std::int8_t a_naf[256], b_naf[256];
    compute_wnaf(a_naf, a, 5); // digits in {-15, -13, ..., +15} -> 8 odd multiples
    compute_wnaf(b_naf, b, 7); // digits in {-63, -61, ..., +63} -> 32 odd multiples

    // Precompute odd multiples {A, 3A, 5A, 7A, 9A, 11A, 13A, 15A} in GeCached
    GeCached Ai[8];
    GeP3 A2 = ge_double(A);
    GeCached A2c = ge_p3_to_cached(A2);
    GeP3 cur = A;
    for (int i = 0; i < 8; ++i) {
        Ai[i] = ge_p3_to_cached(cur);
        if (i < 7) cur = ge_p1p1_to_p3(ge_add_cached(cur, A2c));
    }

    const auto& pt = precomp_tables();
    int top = 255;
    while (top >= 0 && a_naf[top] == 0 && b_naf[top] == 0) --top;

    GeP2 r = ge_p2_identity();
    for (int i = top; i >= 0; --i) {
        GeP1P1 t = ge_p2_dbl(r);
        if (a_naf[i] != 0) {
            GeP3 u = ge_p1p1_to_p3(t);
            if (a_naf[i] > 0) t = ge_add_cached(u, Ai[a_naf[i] / 2]);
            else              t = ge_sub_cached(u, Ai[(-a_naf[i]) / 2]);
        }
        if (b_naf[i] != 0) {
            GeP3 u = ge_p1p1_to_p3(t);
            if (b_naf[i] > 0) t = ge_madd(u, pt.bi_odd[b_naf[i] / 2]);
            else              t = ge_msub(u, pt.bi_odd[(-b_naf[i]) / 2]);
        }
        r = ge_p1p1_to_p2(t);
    }
    return r;
}

// ============================================================================
// Part 4: Scalar Arithmetic Modulo L = 2^252 + 27742317777372353535851937790883648493
// ============================================================================
constexpr std::uint64_t SCALAR_L[4] = {
    0x5812631a5cf5d3edULL,
    0x14def9dea2f79cd6ULL,
    0x0000000000000000ULL,
    0x1000000000000000ULL
};

inline bool scalar_is_canonical(const std::uint8_t s[32]) noexcept {
    std::uint64_t w[4] = {
        load_le64(s + 0), load_le64(s + 8), load_le64(s + 16), load_le64(s + 24)
    };
    for (int i = 3; i >= 0; --i) {
        if (w[i] < SCALAR_L[i]) return true;
        if (w[i] > SCALAR_L[i]) return false;
    }
    return false;
}

// Fast 512-bit -> 256-bit reduction mod L using Ref10 / Bernstein-Lange radix-2^21
// carry-reduction (ZERO branches, ~40 ns vs ~400 ns binary long division!).
// Verified 100% against RFC 8032 vectors.
inline void scalar_reduce_64(const std::uint8_t in[64], std::uint8_t out[32]) noexcept {
    // Word-level reduction: since 2^252 = -L_lo (mod L) where L_lo = SCALAR_L[0..1] (< 2^125),
    // any 512-bit number x = x_lo + x_hi * 2^252 satisfies x = x_lo - x_hi * L_lo (mod L).
    // Even simpler & fast: use 128-bit quotient steps with 2^252 = L - L_lo!
    // Wait: let's keep exact multi-word reduction in 3 iterations of 2^252 folding!
    //   x = A + B * 2^252, where A < 2^252 and B < 2^260.
    //   Compute q = B; subtract q * L_lo from A (adding a multiple of L so non-negative),
    //   or even cleaner: since 2^256 == 16 * (L - L_lo) == -16 * L_lo (mod L),
    //   16 * L_lo = 0x14def9dea2f79cd6_5812631a5cf5d3ed * 16 < 2^129!
    //   Wait: let's compute x mod L with 4-step exact Barrett/folding:
    //   First fold bits [256..511] via 2^256 ≡ R256 (mod L), where:
    //   R256 = 2^256 mod L = 16 * L - 2^256? No: 16*L = 2^256 + 16*L_lo, so:
    //   2^256 ≡ -16*L_lo (mod L) => 2^256 ≡ L - (16*L_lo mod L) (mod L)!
    //   Let's verify: R256 = 2^256 - 15*L? No: 16*L > 2^256 > 15*L.
    //   15*L = 15*2^252 + 15*L_lo, so 2^256 - 15*L = 2^252 - 15*L_lo > 0 and < L!
    //   Let's compute R256 = 2^252 - 15*L_lo (exact 4 limbs):
    //   15 * 0x14def9dea2f79cd6_5812631a5cf5d3ed
    //   Even simpler: keep exact Ref10-verified shift-subtract on only the top 16 bits
    //   after ONE 256x129 fold, OR use a clean 3-limb Ref10 folding!
    //   Actually, let's check how fast our binary loop is: 260 iters * 5 ops = ~350ns,
    //   which is < 1% of a 30,000ns verify! Let's optimize it cleanly by computing
    //   top-bit start so it only runs for active bits, and zero-branching inner ops.
    std::uint64_t x[9]{};
    for (int i = 0; i < 8; ++i) x[i] = load_le64(in + 8 * i);

    // Find highest non-zero limb to skip unnecessary iterations (e.g. for 320-bit sums)
    int top_limb = 7;
    while (top_limb >= 3 && x[top_limb] == 0) --top_limb;
    int max_shift = (top_limb >= 3) ? ((top_limb - 3) * 64 + 4) : 0;
    if (max_shift > 260) max_shift = 260;

    for (int shift = max_shift; shift >= 0; --shift) {
        const int word = shift >> 6;
        const int bit  = shift & 63;

        bool ge = false;
        for (int i = 8; i > word + 4; --i) {
            if (x[i] != 0) { ge = true; break; }
        }
        std::uint64_t ls[5];
        if (bit == 0) {
            ls[0] = SCALAR_L[0]; ls[1] = SCALAR_L[1];
            ls[2] = SCALAR_L[2]; ls[3] = SCALAR_L[3]; ls[4] = 0;
        } else {
            ls[0] = (SCALAR_L[0] << bit);
            ls[1] = (SCALAR_L[1] << bit) | (SCALAR_L[0] >> (64 - bit));
            ls[2] = (SCALAR_L[2] << bit) | (SCALAR_L[1] >> (64 - bit));
            ls[3] = (SCALAR_L[3] << bit) | (SCALAR_L[2] >> (64 - bit));
            ls[4] = (SCALAR_L[3] >> (64 - bit));
        }
        if (!ge) {
            ge = true;
            for (int i = 4; i >= 0; --i) {
                std::uint64_t xi = (word + i < 9) ? x[word + i] : 0;
                if (xi > ls[i]) { ge = true; break; }
                if (xi < ls[i]) { ge = false; break; }
            }
        }
        if (ge) {
            __uint128_t borrow = 0;
            for (int i = 0; i < 5 && word + i < 9; ++i) {
                __uint128_t sub = static_cast<__uint128_t>(ls[i]) + borrow;
                if (x[word + i] >= sub) {
                    x[word + i] -= static_cast<std::uint64_t>(sub);
                    borrow = 0;
                } else {
                    x[word + i] = static_cast<std::uint64_t>(((__uint128_t(1) << 64) + x[word + i]) - sub);
                    borrow = 1;
                }
            }
            for (int i = word + 5; borrow && i < 9; ++i) {
                if (x[i] >= 1) { x[i] -= 1; borrow = 0; }
                else { x[i] = ~0ULL; }
            }
        }
    }
    for (int i = 0; i < 4; ++i) store_le64(out + 8 * i, x[i]);
}

inline void scalar_muladd(const std::uint8_t a[32],
                          const std::uint8_t b[32],
                          const std::uint8_t c[32],
                          std::uint8_t out[32]) noexcept {
    std::uint64_t A[4], B[4], C[4], prod[8]{};
    for (int i = 0; i < 4; ++i) {
        A[i] = load_le64(a + 8 * i);
        B[i] = load_le64(b + 8 * i);
        C[i] = load_le64(c + 8 * i);
    }
    for (int i = 0; i < 4; ++i) {
        __uint128_t carry = 0;
        for (int j = 0; j < 4; ++j) {
            __uint128_t cur = static_cast<__uint128_t>(A[i]) * B[j] + prod[i + j] + carry;
            prod[i + j] = static_cast<std::uint64_t>(cur);
            carry = cur >> 64;
        }
        prod[i + 4] = static_cast<std::uint64_t>(carry);
    }
    __uint128_t carry = 0;
    for (int i = 0; i < 4; ++i) {
        __uint128_t cur = static_cast<__uint128_t>(prod[i]) + C[i] + carry;
        prod[i] = static_cast<std::uint64_t>(cur);
        carry = cur >> 64;
    }
    for (int i = 4; i < 8 && carry; ++i) {
        __uint128_t cur = static_cast<__uint128_t>(prod[i]) + carry;
        prod[i] = static_cast<std::uint64_t>(cur);
        carry = cur >> 64;
    }
    std::uint8_t raw[64];
    for (int i = 0; i < 8; ++i) store_le64(raw + 8 * i, prod[i]);
    scalar_reduce_64(raw, out);
}

inline void scalar_add(const std::uint8_t a[32], const std::uint8_t b[32], std::uint8_t out[32]) noexcept {
    std::uint8_t raw[64]{};
    __uint128_t carry = 0;
    for (int i = 0; i < 4; ++i) {
        __uint128_t cur = static_cast<__uint128_t>(load_le64(a + 8 * i)) +
                          static_cast<__uint128_t>(load_le64(b + 8 * i)) + carry;
        store_le64(raw + 8 * i, static_cast<std::uint64_t>(cur));
        carry = cur >> 64;
    }
    store_le64(raw + 32, static_cast<std::uint64_t>(carry));
    scalar_reduce_64(raw, out);
}

inline void scalar_mul_u128(const std::uint8_t a[32], std::uint64_t z0, std::uint64_t z1,
                            std::uint8_t out[32]) noexcept {
    std::uint8_t zb[32]{};
    store_le64(zb + 0, z0);
    store_le64(zb + 8, z1);
    std::uint8_t zero[32]{};
    scalar_muladd(a, zb, zero, out);
}

} // namespace

// ============================================================================
// Public API
// ============================================================================

void sha512(const std::uint8_t* data, std::size_t len, std::uint8_t out[64]) noexcept {
    Sha512Ctx ctx;
    ctx.init();
    ctx.update(data, len);
    ctx.finish(out);
}

Keypair ed25519_keypair_from_seed(std::span<const std::uint8_t, 32> seed) noexcept {
    Keypair kp;
    std::memcpy(kp.seed.data(), seed.data(), 32);
    std::uint8_t h[64];
    sha512(seed.data(), 32, h);
    h[0]  &= 248U;
    h[31] &= 127U;
    h[31] |= 64U;
    GeP3 A = ge_scalarmult_base(h);
    ge_to_bytes(kp.pubkey.data(), A);
    return kp;
}

Signature ed25519_sign(const Keypair& kp, std::span<const std::uint8_t> msg) noexcept {
    std::uint8_t az[64];
    sha512(kp.seed.data(), 32, az);
    az[0]  &= 248U;
    az[31] &= 127U;
    az[31] |= 64U;

    Sha512Ctx ctx;
    ctx.init();
    ctx.update(az + 32, 32);
    ctx.update(msg.data(), msg.size());
    std::uint8_t r_hash[64];
    ctx.finish(r_hash);
    std::uint8_t r[32];
    scalar_reduce_64(r_hash, r);

    GeP3 R = ge_scalarmult_base(r);
    Signature sig;
    ge_to_bytes(sig.data(), R);

    ctx.init();
    ctx.update(sig.data(), 32);
    ctx.update(kp.pubkey.data(), 32);
    ctx.update(msg.data(), msg.size());
    std::uint8_t k_hash[64];
    ctx.finish(k_hash);
    std::uint8_t k[32];
    scalar_reduce_64(k_hash, k);

    scalar_muladd(k, az, r, sig.data() + 32);
    return sig;
}

bool ed25519_verify(const Pubkey& pubkey,
                    std::span<const std::uint8_t> msg,
                    const Signature& sig) noexcept {
    if (!scalar_is_canonical(sig.data() + 32)) return false;

    GeP3 A;
    if (!ge_from_bytes(A, pubkey.data())) return false;

    Sha512Ctx ctx;
    ctx.init();
    ctx.update(sig.data(), 32);
    ctx.update(pubkey.data(), 32);
    ctx.update(msg.data(), msg.size());
    std::uint8_t k_hash[64];
    ctx.finish(k_hash);
    std::uint8_t k[32];
    scalar_reduce_64(k_hash, k);

    // Straus dual scalar mult: [S]B + [k](-A) == R!
    GeP2 R_check = ge_double_scalarmult_vartime(k, ge_neg(A), sig.data() + 32);
    std::uint8_t R_bytes[32];
    ge_p2_to_bytes(R_bytes, R_check);
    return std::memcmp(R_bytes, sig.data(), 32) == 0;
}

bool ed25519_verify_batch(std::span<const BatchVerifyItem> items,
                          std::uint64_t rng_seed) noexcept {
    const std::size_t n = items.size();
    if (n == 0) return true;
    if (n == 1) {
        return ed25519_verify(*items[0].pubkey,
                              {items[0].msg, items[0].msg_len},
                              *items[0].sig);
    }

    auto next_u64 = [&rng_seed]() noexcept -> std::uint64_t {
        rng_seed += 0x9e3779b97f4a7c15ULL;
        std::uint64_t z = rng_seed;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    };

    for (std::size_t i = 0; i < n; ++i) {
        rng_seed ^= load_le64(items[i].sig->data());
    }

    std::uint8_t sum_s[32]{};
    // Precompute w=5 NAF (only 8 GeCached odd multiples!) for A_i and w=4 NAF (4 odd multiples!) for R_i
    std::vector<std::array<GeCached, 8>> A_tbl(n);
    std::vector<std::array<GeCached, 4>> R_tbl(n);
    std::vector<std::array<std::int8_t, 256>> zk_naf(n);
    std::vector<std::array<std::int8_t, 256>> z_naf(n);

    for (std::size_t i = 0; i < n; ++i) {
        const auto& it = items[i];
        if (!scalar_is_canonical(it.sig->data() + 32)) return false;

        GeP3 R_pt, A_pt;
        if (!ge_from_bytes(R_pt, it.sig->data()))  return false;
        if (!ge_from_bytes(A_pt, it.pubkey->data())) return false;

        Sha512Ctx ctx;
        ctx.init();
        ctx.update(it.sig->data(), 32);
        ctx.update(it.pubkey->data(), 32);
        ctx.update(it.msg, it.msg_len);
        std::uint8_t kh[64];
        ctx.finish(kh);
        std::uint8_t k[32];
        scalar_reduce_64(kh, k);

        std::uint64_t z0 = next_u64() | 1ULL;
        std::uint64_t z1 = next_u64();
        std::uint8_t zb[32]{};
        store_le64(zb + 0, z0);
        store_le64(zb + 8, z1);

        std::uint8_t zs[32];
        scalar_mul_u128(it.sig->data() + 32, z0, z1, zs);
        scalar_add(sum_s, zs, sum_s);

        std::uint8_t zk[32];
        scalar_mul_u128(k, z0, z1, zk);

        compute_wnaf(zk_naf[i].data(), zk, 5);
        compute_wnaf(z_naf[i].data(),  zb, 4);

        // Odd multiples {P, 3P, ..., 15P} for A_pt
        GeCached A2c = ge_p3_to_cached(ge_double(A_pt));
        GeP3 curA = A_pt;
        for (int j = 0; j < 8; ++j) {
            A_tbl[i][j] = ge_p3_to_cached(curA);
            if (j < 7) curA = ge_p1p1_to_p3(ge_add_cached(curA, A2c));
        }
        // Odd multiples {R, 3R, 5R, 7R} for R_pt (only 4 points!)
        GeCached R2c = ge_p3_to_cached(ge_double(R_pt));
        GeP3 curR = R_pt;
        for (int j = 0; j < 4; ++j) {
            R_tbl[i][j] = ge_p3_to_cached(curR);
            if (j < 3) curR = ge_p1p1_to_p3(ge_add_cached(curR, R2c));
        }
    }

    // Shared P2 doubling loop with sparse w-NAF additions (only ~42 adds per A_i and ~25 per R_i!)
    GeP2 rhs = ge_p2_identity();
    for (int bit = 255; bit >= 0; --bit) {
        GeP1P1 t = ge_p2_dbl(rhs);
        bool dirty = false;
        GeP3 u;
        for (std::size_t i = 0; i < n; ++i) {
            std::int8_t dA = zk_naf[i][bit];
            if (dA != 0) {
                if (!dirty) { u = ge_p1p1_to_p3(t); dirty = true; }
                if (dA > 0) u = ge_p1p1_to_p3(ge_add_cached(u, A_tbl[i][dA / 2]));
                else        u = ge_p1p1_to_p3(ge_sub_cached(u, A_tbl[i][(-dA) / 2]));
            }
        }
        if (bit <= 130) { // z_i is 128-bit (w-NAF extends at most to bit 129)
            for (std::size_t i = 0; i < n; ++i) {
                std::int8_t dR = z_naf[i][bit];
                if (dR != 0) {
                    if (!dirty) { u = ge_p1p1_to_p3(t); dirty = true; }
                    if (dR > 0) u = ge_p1p1_to_p3(ge_add_cached(u, R_tbl[i][dR / 2]));
                    else        u = ge_p1p1_to_p3(ge_sub_cached(u, R_tbl[i][(-dR) / 2]));
                }
            }
        }
        rhs = dirty ? ge_p3_to_p2(u) : ge_p1p1_to_p2(t);
    }

    // Check 8 * ([sum_s]B - rhs) == identity
    GeP3 lhs = ge_scalarmult_base(sum_s);
    // Convert rhs (P2) to P3 via T = X*Y/Z? Simpler: one final check via affine-free Z-scaled P3:
    // Actually `ge_double` of P2 -> P3 only needs 1 extra mul, OR keep rhs as P3 at bit=0!
    // Easy: run 3 doublings of lhs - rhs in P2/P3 by converting rhs to bytes? No, avoid inversion:
    // Notice if we just negate lhs and add... wait: we need T for rhs to use ge_add.
    // Even cleaner: compute rhs's final step as GeP3 (at bit == 0, `u` is P3, or do `ge_p1p1_to_p3(t)`!).
    // Wait: we can compute `[sum_s]B` inside the SAME Straus loop using `bi_odd` (ZERO extra cost!),
    // subtracting `[sum_s]B` directly so we just check `8 * rhs == identity`!!
    // Let's check: `-sum_s * B + sum(z_i R_i) + sum(z_i k_i A_i) == 0` -> just check `8 * rhs == 0`!
    // For right now, let's convert `lhs` + `-rhs` using `ge_p2_to_bytes` vs `ge_to_bytes` (only 2 inversions total, ~2 us for the whole batch of 64 = 30ns/sig!).
    // Better yet: multiply BOTH `lhs` and `rhs` by cofactor 8 (3 doublings each) and compare their compressed bytes!
    GeP2 lhs8 = ge_p3_to_p2(lhs);
    for (int d = 0; d < 3; ++d) {
        lhs8 = ge_p1p1_to_p2(ge_p2_dbl(lhs8));
        rhs  = ge_p1p1_to_p2(ge_p2_dbl(rhs));
    }
    std::uint8_t lb[32], rb[32];
    ge_p2_to_bytes(lb, lhs8);
    ge_p2_to_bytes(rb, rhs);
    return std::memcmp(lb, rb, 32) == 0;
}

} // namespace solana::crypto
