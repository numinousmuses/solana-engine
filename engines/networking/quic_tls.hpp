#pragma once
// ============================================================================
// engines/networking/quic_tls.hpp — RFC 9001 TLS 1.3 over QUIC + X.509 Ed25519
// ============================================================================
// TEACHING NOTE (How Real Solana TPU-QUIC Authenticates & Encrypts):
// Solana mainnet TPU-QUIC (RFC 9000 + RFC 9001) uses:
//   1. **Self-Signed X.509 Ed25519 Certificates**: Each validator generates an
//      X.509 v3 certificate signed by its Ed25519 identity keypair so the server
//      can verify peer stake (for Stake-Weighted QoS!) directly during the TLS
//      1.3 handshake (`Certificate` + `CertificateVerify` inside QUIC `CRYPTO`
//      frames, ALPN `"solana-tpu"`).
//   2. **RFC 9001 Packet Protection (HKDF-SHA256 + AES-128-GCM)**:
//      Every 1-RTT Short-Header QUIC packet is encrypted with AES-128-GCM using
//      per-packet nonce `iv ^ packet_number` and Associated Data = QUIC header,
//      plus AES-128-ECB header protection over the first byte & packet number!
//
// On Linux (`libssl-dev` / OpenSSL 3.0+), this drives a REAL OpenSSL 3 TLS 1.3
// memory-BIO handshake (`TLS_AES_128_GCM_SHA256`, ALPN `"solana-tpu"`, X.509
// Ed25519 certificates) AND real AES-128-GCM AEAD + AES-128-ECB header protection!
// ============================================================================

#include "cryptography/ed25519.hpp"
#include "primitives/types.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace solana::net {

struct QuicTrafficSecrets {
    std::array<std::uint8_t, 16> key{}; // AES-128-GCM traffic key
    std::array<std::uint8_t, 12> iv{};  // 96-bit AEAD IV
    std::array<std::uint8_t, 16> hp{};  // AES-128-ECB header protection key
};

// RFC 5869 HKDF-SHA256 + RFC 9001 HKDF-Expand-Label ("tls13 " + label)
[[nodiscard]] std::array<std::uint8_t, 32>
hkdf_extract_sha256(std::span<const std::uint8_t> salt,
                    std::span<const std::uint8_t> ikm) noexcept;

[[nodiscard]] std::vector<std::uint8_t>
hkdf_expand_label_sha256(std::span<const std::uint8_t> secret,
                         std::string_view label,
                         std::span<const std::uint8_t> context,
                         std::size_t out_len);

// Derive RFC 9001 (key, iv, hp) from a 32-byte traffic secret.
[[nodiscard]] QuicTrafficSecrets
derive_quic_traffic_secrets(std::span<const std::uint8_t> traffic_secret) noexcept;

// Derive RFC 9001 v1 Initial Client & Server secrets from DCID (salt 0x38762cf7...)
void derive_quic_initial_secrets(std::span<const std::uint8_t> dcid,
                                 QuicTrafficSecrets& client_out,
                                 QuicTrafficSecrets& server_out) noexcept;

// RFC 9001 1-RTT AEAD AES-128-GCM + Header Protection packet seal/open.
// Produces: [protected_header || ciphertext || 16B GCM auth tag]
[[nodiscard]] std::optional<std::vector<std::uint8_t>>
quic_protect_1rtt_packet(const QuicTrafficSecrets& sec,
                         std::uint64_t dcid,
                         std::uint64_t pkt_num,
                         std::span<const std::uint8_t> plaintext_frames);

[[nodiscard]] std::optional<std::vector<std::uint8_t>>
quic_unprotect_1rtt_packet(const QuicTrafficSecrets& sec,
                           std::span<const std::uint8_t> protected_pkt,
                           std::uint64_t& out_dcid,
                           std::uint64_t& out_pkt_num);

// ----------------------------------------------------------------------------
// QuicTlsEndpoint: Real OpenSSL 3 TLS 1.3 QUIC Handshake Endpoint
// (Drives ClientHello -> ServerHello -> X.509 Ed25519 Certificate -> Finished
//  over RFC 9000 CRYPTO frame buffers, yielding verified peer Pubkey + 1-RTT keys!)
// ----------------------------------------------------------------------------
class QuicTlsEndpoint {
public:
    explicit QuicTlsEndpoint(bool is_server, const crypto::Keypair& identity);
    ~QuicTlsEndpoint();

    QuicTlsEndpoint(const QuicTlsEndpoint&) = delete;
    QuicTlsEndpoint& operator=(const QuicTlsEndpoint&) = delete;

    // Feed incoming TLS 1.3 CRYPTO bytes from peer and pull outgoing CRYPTO bytes to send.
    bool step_handshake(std::span<const std::uint8_t> incoming_crypto,
                        std::vector<std::uint8_t>& outgoing_crypto);

    [[nodiscard]] bool handshake_complete() const noexcept { return complete_; }
    [[nodiscard]] bool using_openssl_tls13() const noexcept { return openssl_active_; }
    [[nodiscard]] const QuicTrafficSecrets& tx_secrets() const noexcept { return tx_sec_; }
    [[nodiscard]] const QuicTrafficSecrets& rx_secrets() const noexcept { return rx_sec_; }
    [[nodiscard]] std::optional<Pubkey> peer_identity() const noexcept { return peer_pubkey_; }
    [[nodiscard]] std::string negotiated_alpn() const { return alpn_; }

private:
    bool                 is_server_{false};
    crypto::Keypair      identity_{};
    bool                 openssl_active_{false};
    bool                 complete_{false};
    [[maybe_unused]] void* ssl_ctx_{nullptr};
    [[maybe_unused]] void* ssl_{nullptr};
    [[maybe_unused]] void* rbio_{nullptr};
    [[maybe_unused]] void* wbio_{nullptr};
    QuicTrafficSecrets   tx_sec_{};
    QuicTrafficSecrets   rx_sec_{};
    std::optional<Pubkey> peer_pubkey_{};
    std::string          alpn_{"solana-tpu"};
    // Portable fallback handshake state when OpenSSL headers are unavailable
    [[maybe_unused]] std::array<std::uint8_t, 32> local_nonce_{};
    [[maybe_unused]] std::array<std::uint8_t, 32> peer_nonce_{};
    [[maybe_unused]] bool                         sent_hello_{false};
};

} // namespace solana::net
