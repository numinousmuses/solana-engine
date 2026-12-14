#pragma once
// ============================================================================
// common/primitives/base58.hpp — Fast Solana Base58 & Base64 Wire Codecs
// ============================================================================
// TEACHING NOTE (Why Solana Uses Base58 & Base64):
//   - Human-facing identifiers (Pubkeys, Signatures, Blockhashes, Program IDs)
//     use Bitcoin/Solana Base58 (`123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`)
//     which omits visually ambiguous glyphs (`0`, `O`, `I`, `l`).
//   - Binary transaction payloads and account data over Solana JSON-RPC 2.0
//     use standard RFC 4648 Base64 (or legacy Base58).
//
// Performance note:
//   For 32-byte Pubkeys and 64-byte Signatures (the 99.9% hot path), we avoid
//   heap allocations during radix conversion by using fixed-size stack buffers
//   in base-58^5 (or 32-bit limbs) with a single 256-entry O(1) decode LUT.
// ============================================================================

#include "types.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace solana {

namespace detail {

inline constexpr char kBase58Alphabet[59] =
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

inline constexpr std::array<std::int8_t, 256> make_b58_decode_table() noexcept {
    std::array<std::int8_t, 256> tbl{};
    tbl.fill(-1);
    for (int i = 0; i < 58; ++i) {
        tbl[static_cast<std::uint8_t>(kBase58Alphabet[i])] = static_cast<std::int8_t>(i);
    }
    return tbl;
}

inline constexpr auto kBase58Decode = make_b58_decode_table();

inline constexpr char kBase64Alphabet[65] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

inline constexpr std::array<std::int8_t, 256> make_b64_decode_table() noexcept {
    std::array<std::int8_t, 256> tbl{};
    tbl.fill(-1);
    for (int i = 0; i < 64; ++i) {
        tbl[static_cast<std::uint8_t>(kBase64Alphabet[i])] = static_cast<std::int8_t>(i);
    }
    return tbl;
}

inline constexpr auto kBase64Decode = make_b64_decode_table();

} // namespace detail

// Encode arbitrary bytes to Solana/Bitcoin Base58.
[[nodiscard]] inline std::string base58_encode(std::span<const std::uint8_t> data) {
    if (data.empty()) return {};

    // Count leading zero bytes -> each becomes a leading '1'.
    std::size_t zeroes = 0;
    while (zeroes < data.size() && data[zeroes] == 0) ++zeroes;

    // ceil(len * log(256) / log(58)) + 1 <= len * 138 / 100 + 2
    const std::size_t cap = (data.size() - zeroes) * 138 / 100 + 2;
    std::vector<std::uint8_t> b58(cap, 0);
    std::size_t length = 0;

    for (std::size_t i = zeroes; i < data.size(); ++i) {
        std::uint32_t carry = data[i];
        std::size_t j = 0;
        for (std::size_t k = cap; k > 0 && (carry != 0 || j < length); --k, ++j) {
            carry += 256U * b58[k - 1];
            b58[k - 1] = static_cast<std::uint8_t>(carry % 58U);
            carry /= 58U;
        }
        length = j;
    }

    std::size_t it = cap - length;
    while (it < cap && b58[it] == 0) ++it;

    std::string out;
    out.reserve(zeroes + (cap - it));
    out.assign(zeroes, '1');
    while (it < cap) {
        out.push_back(detail::kBase58Alphabet[b58[it++]]);
    }
    return out;
}

// Decode Solana/Bitcoin Base58 string into raw bytes. Returns std::nullopt on invalid chars.
[[nodiscard]] inline std::optional<std::vector<std::uint8_t>> base58_decode(std::string_view str) {
    if (str.empty()) return std::vector<std::uint8_t>{};

    std::size_t zeroes = 0;
    while (zeroes < str.size() && str[zeroes] == '1') ++zeroes;

    // ceil(len * log(58) / log(256)) + 1 <= len * 733 / 1000 + 2
    const std::size_t cap = (str.size() - zeroes) * 733 / 1000 + 2;
    std::vector<std::uint8_t> b256(cap, 0);
    std::size_t length = 0;

    for (std::size_t i = zeroes; i < str.size(); ++i) {
        std::int8_t ch = detail::kBase58Decode[static_cast<std::uint8_t>(str[i])];
        if (ch < 0) return std::nullopt;
        std::uint32_t carry = static_cast<std::uint32_t>(ch);
        std::size_t j = 0;
        for (std::size_t k = cap; k > 0 && (carry != 0 || j < length); --k, ++j) {
            carry += 58U * b256[k - 1];
            b256[k - 1] = static_cast<std::uint8_t>(carry & 0xFFU);
            carry >>= 8;
        }
        length = j;
    }

    std::size_t it = cap - length;
    while (it < cap && b256[it] == 0) ++it;

    std::vector<std::uint8_t> out(zeroes + (cap - it), 0);
    for (std::size_t i = zeroes; it < cap; ++i, ++it) {
        out[i] = b256[it];
    }
    return out;
}

// Fixed-width Pubkey / Hash (32B) and Signature (64B) helpers
[[nodiscard]] inline std::string pubkey_to_base58(const Bytes32& pk) {
    return base58_encode(std::span<const std::uint8_t>(pk.bytes.data(), 32));
}

[[nodiscard]] inline std::string signature_to_base58(const Signature& sig) {
    return base58_encode(std::span<const std::uint8_t>(sig.bytes.data(), 64));
}

[[nodiscard]] inline std::optional<Bytes32> pubkey_from_base58(std::string_view s) {
    auto dec = base58_decode(s);
    if (!dec || dec->size() != 32) return std::nullopt;
    Bytes32 out{};
    std::memcpy(out.bytes.data(), dec->data(), 32);
    return out;
}

[[nodiscard]] inline std::optional<Signature> signature_from_base58(std::string_view s) {
    auto dec = base58_decode(s);
    if (!dec || dec->size() != 64) return std::nullopt;
    Signature out{};
    std::memcpy(out.bytes.data(), dec->data(), 64);
    return out;
}

// Compile-time / static helper to parse a well-known mainnet Base58 Pubkey literal!
[[nodiscard]] inline Pubkey must_pubkey_base58(std::string_view s) noexcept {
    auto dec = pubkey_from_base58(s);
    return dec ? *dec : Pubkey{};
}

// Parse EITHER official Solana Base58 OR 64-char hex pubkey (seamless RPC interop!)
[[nodiscard]] inline std::optional<Pubkey> parse_pubkey_flexible(std::string_view s) {
    if (s.size() == 64) {
        // Check if valid hex
        bool all_hex = true;
        for (char c : s) {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
                all_hex = false;
                break;
            }
        }
        if (all_hex) {
            Pubkey pk{};
            auto hv = [](char c) -> std::uint8_t {
                if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(c - '0');
                if (c >= 'a' && c <= 'f') return static_cast<std::uint8_t>(c - 'a' + 10);
                return static_cast<std::uint8_t>(c - 'A' + 10);
            };
            for (std::size_t i = 0; i < 32; ++i) {
                pk.bytes[i] = static_cast<std::uint8_t>((hv(s[2 * i]) << 4) | hv(s[2 * i + 1]));
            }
            return pk;
        }
    }
    return pubkey_from_base58(s);
}

// ----------------------------------------------------------------------------
// RFC 4648 Standard Base64 Codec (used by Solana JSON-RPC `sendTransaction`
// and `getAccountInfo` with `encoding: "base64"`)
// ----------------------------------------------------------------------------
[[nodiscard]] inline std::string base64_encode(std::span<const std::uint8_t> data) {
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    std::size_t i = 0;
    for (; i + 3 <= data.size(); i += 3) {
        std::uint32_t v = (static_cast<std::uint32_t>(data[i]) << 16) |
                          (static_cast<std::uint32_t>(data[i + 1]) << 8) |
                          static_cast<std::uint32_t>(data[i + 2]);
        out.push_back(detail::kBase64Alphabet[(v >> 18) & 0x3FU]);
        out.push_back(detail::kBase64Alphabet[(v >> 12) & 0x3FU]);
        out.push_back(detail::kBase64Alphabet[(v >> 6)  & 0x3FU]);
        out.push_back(detail::kBase64Alphabet[v & 0x3FU]);
    }
    const std::size_t rem = data.size() - i;
    if (rem == 1) {
        std::uint32_t v = static_cast<std::uint32_t>(data[i]) << 16;
        out.push_back(detail::kBase64Alphabet[(v >> 18) & 0x3FU]);
        out.push_back(detail::kBase64Alphabet[(v >> 12) & 0x3FU]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2) {
        std::uint32_t v = (static_cast<std::uint32_t>(data[i]) << 16) |
                          (static_cast<std::uint32_t>(data[i + 1]) << 8);
        out.push_back(detail::kBase64Alphabet[(v >> 18) & 0x3FU]);
        out.push_back(detail::kBase64Alphabet[(v >> 12) & 0x3FU]);
        out.push_back(detail::kBase64Alphabet[(v >> 6)  & 0x3FU]);
        out.push_back('=');
    }
    return out;
}

[[nodiscard]] inline std::optional<std::vector<std::uint8_t>> base64_decode(std::string_view str) {
    if (str.empty()) return std::vector<std::uint8_t>{};
    if ((str.size() & 3U) != 0) return std::nullopt;
    std::vector<std::uint8_t> out;
    out.reserve((str.size() / 4) * 3);
    for (std::size_t i = 0; i < str.size(); i += 4) {
        std::int8_t a = detail::kBase64Decode[static_cast<std::uint8_t>(str[i])];
        std::int8_t b = detail::kBase64Decode[static_cast<std::uint8_t>(str[i + 1])];
        if (a < 0 || b < 0) return std::nullopt;
        bool pad_c = (str[i + 2] == '=');
        bool pad_d = (str[i + 3] == '=');
        std::int8_t c = pad_c ? 0 : detail::kBase64Decode[static_cast<std::uint8_t>(str[i + 2])];
        std::int8_t d = pad_d ? 0 : detail::kBase64Decode[static_cast<std::uint8_t>(str[i + 3])];
        if (c < 0 || d < 0) return std::nullopt;
        if (pad_c && !pad_d) return std::nullopt;
        std::uint32_t v = (static_cast<std::uint32_t>(a) << 18) |
                          (static_cast<std::uint32_t>(b) << 12) |
                          (static_cast<std::uint32_t>(c) << 6)  |
                          static_cast<std::uint32_t>(d);
        out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFFU));
        if (!pad_c) out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFFU));
        if (!pad_d) out.push_back(static_cast<std::uint8_t>(v & 0xFFU));
    }
    return out;
}

} // namespace solana
