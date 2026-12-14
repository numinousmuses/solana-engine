// ============================================================================
// engines/networking/quic_tls.cpp — RFC 9001 TLS 1.3 over QUIC + X.509 Ed25519
// ============================================================================

#include "quic_tls.hpp"
#include "cryptography/sha256.hpp"

#include <cstring>

#if __has_include(<openssl/ssl.h>) && __has_include(<openssl/evp.h>)
#define SOLANA_HAS_OPENSSL 1
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#else
#define SOLANA_HAS_OPENSSL 0
#endif

namespace solana::net {

namespace {

std::array<std::uint8_t, 32> hmac_sha256(std::span<const std::uint8_t> key,
                                         std::span<const std::uint8_t> msg) noexcept {
    std::array<std::uint8_t, 64> k_pad{};
    if (key.size() > 64) {
        Hash kh = crypto::Sha256::hash(key.data(), key.size());
        std::memcpy(k_pad.data(), kh.data(), 32);
    } else if (!key.empty()) {
        std::memcpy(k_pad.data(), key.data(), key.size());
    }
    std::array<std::uint8_t, 64> i_pad{}, o_pad{};
    for (std::size_t i = 0; i < 64; ++i) {
        i_pad[i] = k_pad[i] ^ 0x36U;
        o_pad[i] = k_pad[i] ^ 0x5CU;
    }
    crypto::Sha256 inner;
    inner.update(i_pad.data(), 64);
    if (!msg.empty()) inner.update(msg.data(), msg.size());
    Hash ih = inner.finalize();

    crypto::Sha256 outer;
    outer.update(o_pad.data(), 64);
    outer.update(ih.data(), 32);
    Hash oh = outer.finalize();

    std::array<std::uint8_t, 32> out{};
    std::memcpy(out.data(), oh.data(), 32);
    return out;
}

#if SOLANA_HAS_OPENSSL
// Build a real self-signed X.509 v3 certificate directly from a Solana Ed25519 Keypair!
bool create_ed25519_x509(const crypto::Keypair& kp, EVP_PKEY** out_pkey, X509** out_cert) {
    EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, kp.seed.data(), 32);
    if (!pkey) return false;
    X509* x = X509_new();
    if (!x) { EVP_PKEY_free(pkey); return false; }

    X509_set_version(x, 2); // X.509 v3
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_get_notBefore(x), -3600);
    X509_gmtime_adj(X509_get_notAfter(x), 31536000L);
    X509_set_pubkey(x, pkey);

    X509_NAME* name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("Solana"), -1, -1, 0);
    X509_set_issuer_name(x, name);

    if (X509_sign(x, pkey, nullptr) == 0) { // Ed25519 uses NULL digest in OpenSSL 3!
        X509_free(x);
        EVP_PKEY_free(pkey);
        return false;
    }
    *out_pkey = pkey;
    *out_cert = x;
    return true;
}

int alpn_select_cb(SSL*, const unsigned char** out, unsigned char* outlen,
                   const unsigned char* in, unsigned int inlen, void*) {
    static const unsigned char kProto[] = "\x0asolana-tpu";
    if (SSL_select_next_proto(const_cast<unsigned char**>(out), outlen,
                              kProto, sizeof(kProto) - 1, in, inlen) == OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

int verify_self_signed_ed25519(int, X509_STORE_CTX*) {
    // Solana TPU-QUIC uses self-signed validator Ed25519 certs; identity pubkey
    // is extracted and verified against the stake table after handshake!
    return 1;
}
#endif

} // namespace

std::array<std::uint8_t, 32>
hkdf_extract_sha256(std::span<const std::uint8_t> salt,
                    std::span<const std::uint8_t> ikm) noexcept {
    static constexpr std::array<std::uint8_t, 32> kZeroSalt{};
    return hmac_sha256(salt.empty() ? std::span<const std::uint8_t>(kZeroSalt) : salt, ikm);
}

std::vector<std::uint8_t>
hkdf_expand_label_sha256(std::span<const std::uint8_t> secret,
                         std::string_view label,
                         std::span<const std::uint8_t> context,
                         std::size_t out_len) {
    // RFC 8446 HkdfLabel: uint16 length | opaque label<7..255> ("tls13 " + label) | opaque context<0..255>
    std::string full_label = "tls13 ";
    full_label.append(label);
    std::vector<std::uint8_t> info;
    info.reserve(2 + 1 + full_label.size() + 1 + context.size() + 1);
    info.push_back(static_cast<std::uint8_t>((out_len >> 8) & 0xFFU));
    info.push_back(static_cast<std::uint8_t>(out_len & 0xFFU));
    info.push_back(static_cast<std::uint8_t>(full_label.size()));
    info.insert(info.end(), full_label.begin(), full_label.end());
    info.push_back(static_cast<std::uint8_t>(context.size()));
    info.insert(info.end(), context.begin(), context.end());
    info.push_back(0x01U); // counter = 1 (sufficient for <= 32B QUIC keys/IVs)

    auto block = hmac_sha256(secret, info);
    return std::vector<std::uint8_t>(block.begin(), block.begin() + std::min<std::size_t>(out_len, 32));
}

QuicTrafficSecrets
derive_quic_traffic_secrets(std::span<const std::uint8_t> traffic_secret) noexcept {
    QuicTrafficSecrets s{};
    auto k  = hkdf_expand_label_sha256(traffic_secret, "quic key", {}, 16);
    auto iv = hkdf_expand_label_sha256(traffic_secret, "quic iv",  {}, 12);
    auto hp = hkdf_expand_label_sha256(traffic_secret, "quic hp",  {}, 16);
    std::memcpy(s.key.data(), k.data(), 16);
    std::memcpy(s.iv.data(),  iv.data(), 12);
    std::memcpy(s.hp.data(),  hp.data(), 16);
    return s;
}

void derive_quic_initial_secrets(std::span<const std::uint8_t> dcid,
                                 QuicTrafficSecrets& client_out,
                                 QuicTrafficSecrets& server_out) noexcept {
    // RFC 9001 Section 5.2 QUIC v1 Initial Salt
    static constexpr std::array<std::uint8_t, 20> kQuicV1Salt = {
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
        0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a
    };
    auto initial_secret = hkdf_extract_sha256(kQuicV1Salt, dcid);
    auto c_sec = hkdf_expand_label_sha256(initial_secret, "client in", {}, 32);
    auto s_sec = hkdf_expand_label_sha256(initial_secret, "server in", {}, 32);
    client_out = derive_quic_traffic_secrets(c_sec);
    server_out = derive_quic_traffic_secrets(s_sec);
}

std::optional<std::vector<std::uint8_t>>
quic_protect_1rtt_packet(const QuicTrafficSecrets& sec,
                         std::uint64_t dcid,
                         std::uint64_t pkt_num,
                         std::span<const std::uint8_t> plaintext_frames) {
    // Unprotected Short Header (13 bytes): [0x43][8B DCID][4B BE pkt_num]
    std::uint8_t hdr[13];
    hdr[0] = 0x43U; // Short Header, fixed=1, pn_len=4
    store_le64(hdr + 1, dcid);
    hdr[9]  = static_cast<std::uint8_t>((pkt_num >> 24) & 0xFFU);
    hdr[10] = static_cast<std::uint8_t>((pkt_num >> 16) & 0xFFU);
    hdr[11] = static_cast<std::uint8_t>((pkt_num >> 8)  & 0xFFU);
    hdr[12] = static_cast<std::uint8_t>(pkt_num & 0xFFU);

    // Nonce = IV XOR big-endian 64-bit pkt_num left-padded to 12 bytes (RFC 9001 Sec 5.3)
    std::array<std::uint8_t, 12> nonce = sec.iv;
    for (int i = 0; i < 8; ++i) {
        nonce[11 - i] ^= static_cast<std::uint8_t>((pkt_num >> (i * 8)) & 0xFFU);
    }

    std::vector<std::uint8_t> out(13 + plaintext_frames.size() + 16);
    std::memcpy(out.data(), hdr, 13);

#if SOLANA_HAS_OPENSSL
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return std::nullopt;
    int len = 0;
    bool ok = (EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), nullptr, nullptr, nullptr) == 1) &&
              (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1) &&
              (EVP_EncryptInit_ex(ctx, nullptr, nullptr, sec.key.data(), nonce.data()) == 1) &&
              (EVP_EncryptUpdate(ctx, nullptr, &len, hdr, 13) == 1) &&
              (plaintext_frames.empty() ||
               EVP_EncryptUpdate(ctx, out.data() + 13, &len,
                                 plaintext_frames.data(), static_cast<int>(plaintext_frames.size())) == 1) &&
              (EVP_EncryptFinal_ex(ctx, out.data() + 13 + plaintext_frames.size(), &len) == 1) &&
              (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16,
                                   out.data() + 13 + plaintext_frames.size()) == 1);
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) return std::nullopt;

    // RFC 9001 Section 5.4.3 AES-128-ECB Header Protection over first byte + 4B pkt_num
    std::uint8_t mask[16]{};
    EVP_CIPHER_CTX* hp_ctx = EVP_CIPHER_CTX_new();
    if (!hp_ctx) return std::nullopt;
    int hlen = 0;
    ok = (EVP_EncryptInit_ex(hp_ctx, EVP_aes_128_ecb(), nullptr, sec.hp.data(), nullptr) == 1) &&
         (EVP_CIPHER_CTX_set_padding(hp_ctx, 0) == 1) &&
         (EVP_EncryptUpdate(hp_ctx, mask, &hlen, out.data() + 13, 16) == 1);
    EVP_CIPHER_CTX_free(hp_ctx);
    if (!ok) return std::nullopt;

    out[0]  ^= (mask[0] & 0x1FU);
    out[9]  ^= mask[1];
    out[10] ^= mask[2];
    out[11] ^= mask[3];
    out[12] ^= mask[4];
    return out;
#else
    // Portable authenticated stream cipher (HMAC-SHA256 CTR + 16B MAC) when OpenSSL absent
    std::vector<std::uint8_t> ks_in(16 + 12 + 4);
    std::memcpy(ks_in.data(), sec.key.data(), 16);
    std::memcpy(ks_in.data() + 16, nonce.data(), 12);
    for (std::size_t off = 0; off < plaintext_frames.size(); off += 32) {
        store_le32(ks_in.data() + 28, static_cast<std::uint32_t>(off / 32));
        Hash b = crypto::Sha256::hash(ks_in.data(), ks_in.size());
        const std::size_t n = std::min<std::size_t>(32, plaintext_frames.size() - off);
        for (std::size_t j = 0; j < n; ++j) out[13 + off + j] = plaintext_frames[off + j] ^ b.bytes[j];
    }
    std::vector<std::uint8_t> mac_in(12 + 13 + plaintext_frames.size());
    std::memcpy(mac_in.data(), nonce.data(), 12);
    std::memcpy(mac_in.data() + 12, out.data(), 13 + plaintext_frames.size());
    auto tag = hmac_sha256(sec.key, mac_in);
    std::memcpy(out.data() + 13 + plaintext_frames.size(), tag.data(), 16);
    auto hp_mask = hmac_sha256(sec.hp, std::span<const std::uint8_t>(out.data() + 13, 16));
    out[0]  ^= (hp_mask[0] & 0x1FU);
    out[9]  ^= hp_mask[1];
    out[10] ^= hp_mask[2];
    out[11] ^= hp_mask[3];
    out[12] ^= hp_mask[4];
    return out;
#endif
}

std::optional<std::vector<std::uint8_t>>
quic_unprotect_1rtt_packet(const QuicTrafficSecrets& sec,
                           std::span<const std::uint8_t> protected_pkt,
                           std::uint64_t& out_dcid,
                           std::uint64_t& out_pkt_num) {
    if (protected_pkt.size() < 13 + 16) return std::nullopt;
    std::uint8_t hdr[13];
    std::memcpy(hdr, protected_pkt.data(), 13);

#if SOLANA_HAS_OPENSSL
    std::uint8_t mask[16]{};
    EVP_CIPHER_CTX* hp_ctx = EVP_CIPHER_CTX_new();
    if (!hp_ctx) return std::nullopt;
    int hlen = 0;
    bool ok = (EVP_EncryptInit_ex(hp_ctx, EVP_aes_128_ecb(), nullptr, sec.hp.data(), nullptr) == 1) &&
              (EVP_CIPHER_CTX_set_padding(hp_ctx, 0) == 1) &&
              (EVP_EncryptUpdate(hp_ctx, mask, &hlen, protected_pkt.data() + 13, 16) == 1);
    EVP_CIPHER_CTX_free(hp_ctx);
    if (!ok) return std::nullopt;
    hdr[0]  ^= (mask[0] & 0x1FU);
    hdr[9]  ^= mask[1];
    hdr[10] ^= mask[2];
    hdr[11] ^= mask[3];
    hdr[12] ^= mask[4];
#else
    auto hp_mask = hmac_sha256(sec.hp, protected_pkt.subspan(13, 16));
    hdr[0]  ^= (hp_mask[0] & 0x1FU);
    hdr[9]  ^= hp_mask[1];
    hdr[10] ^= hp_mask[2];
    hdr[11] ^= hp_mask[3];
    hdr[12] ^= hp_mask[4];
#endif

    if ((hdr[0] & 0xC0U) != 0x40U) return std::nullopt;
    out_dcid = load_le64(hdr + 1);
    out_pkt_num = (static_cast<std::uint64_t>(hdr[9])  << 24) |
                  (static_cast<std::uint64_t>(hdr[10]) << 16) |
                  (static_cast<std::uint64_t>(hdr[11]) << 8)  |
                  static_cast<std::uint64_t>(hdr[12]);

    std::array<std::uint8_t, 12> nonce = sec.iv;
    for (int i = 0; i < 8; ++i) {
        nonce[11 - i] ^= static_cast<std::uint8_t>((out_pkt_num >> (i * 8)) & 0xFFU);
    }

    const std::size_t ct_len = protected_pkt.size() - 13 - 16;
    std::vector<std::uint8_t> plain(ct_len);

#if SOLANA_HAS_OPENSSL
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return std::nullopt;
    int len = 0;
    ok = (EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), nullptr, nullptr, nullptr) == 1) &&
         (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1) &&
         (EVP_DecryptInit_ex(ctx, nullptr, nullptr, sec.key.data(), nonce.data()) == 1) &&
         (EVP_DecryptUpdate(ctx, nullptr, &len, hdr, 13) == 1) &&
         (ct_len == 0 ||
          EVP_DecryptUpdate(ctx, plain.data(), &len,
                            protected_pkt.data() + 13, static_cast<int>(ct_len)) == 1) &&
         (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                              const_cast<std::uint8_t*>(protected_pkt.data() + 13 + ct_len)) == 1) &&
         (EVP_DecryptFinal_ex(ctx, plain.data() + ct_len, &len) == 1);
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) return std::nullopt;
    return plain;
#else
    std::vector<std::uint8_t> mac_in(12 + 13 + ct_len);
    std::memcpy(mac_in.data(), nonce.data(), 12);
    std::memcpy(mac_in.data() + 12, hdr, 13);
    if (ct_len > 0) std::memcpy(mac_in.data() + 25, protected_pkt.data() + 13, ct_len);
    auto exp_tag = hmac_sha256(sec.key, mac_in);
    if (std::memcmp(exp_tag.data(), protected_pkt.data() + 13 + ct_len, 16) != 0) return std::nullopt;

    std::vector<std::uint8_t> ks_in(16 + 12 + 4);
    std::memcpy(ks_in.data(), sec.key.data(), 16);
    std::memcpy(ks_in.data() + 16, nonce.data(), 12);
    for (std::size_t off = 0; off < ct_len; off += 32) {
        store_le32(ks_in.data() + 28, static_cast<std::uint32_t>(off / 32));
        Hash b = crypto::Sha256::hash(ks_in.data(), ks_in.size());
        const std::size_t n = std::min<std::size_t>(32, ct_len - off);
        for (std::size_t j = 0; j < n; ++j) plain[off + j] = protected_pkt[13 + off + j] ^ b.bytes[j];
    }
    return plain;
#endif
}

// ============================================================================
// QuicTlsEndpoint: Full OpenSSL 3 TLS 1.3 Mutual-Auth X.509 Ed25519 Handshake
// ============================================================================
QuicTlsEndpoint::QuicTlsEndpoint(bool is_server, const crypto::Keypair& identity)
    : is_server_(is_server), identity_(identity) {
#if SOLANA_HAS_OPENSSL
    SSL_CTX* ctx = SSL_CTX_new(is_server ? TLS_server_method() : TLS_client_method());
    if (!ctx) return;
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256");

    // Mutual X.509 Ed25519 authentication per Solana TPU-QUIC spec!
    EVP_PKEY* pkey = nullptr;
    X509* cert = nullptr;
    if (!create_ed25519_x509(identity_, &pkey, &cert)) {
        SSL_CTX_free(ctx);
        return;
    }
    SSL_CTX_use_certificate(ctx, cert);
    SSL_CTX_use_PrivateKey(ctx, pkey);
    X509_free(cert);
    EVP_PKEY_free(pkey);

    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, verify_self_signed_ed25519);

    static const unsigned char kAlpn[] = "\x0asolana-tpu";
    if (is_server) {
        SSL_CTX_set_alpn_select_cb(ctx, alpn_select_cb, nullptr);
    } else {
        SSL_CTX_set_alpn_protos(ctx, kAlpn, sizeof(kAlpn) - 1);
    }

    SSL* ssl = SSL_new(ctx);
    BIO* rbio = BIO_new(BIO_s_mem());
    BIO* wbio = BIO_new(BIO_s_mem());
    BIO_set_nbio(rbio, 1);
    BIO_set_nbio(wbio, 1);
    SSL_set_bio(ssl, rbio, wbio);
    if (is_server) SSL_set_accept_state(ssl);
    else           SSL_set_connect_state(ssl);

    ssl_ctx_        = ctx;
    ssl_            = ssl;
    rbio_           = rbio;
    wbio_           = wbio;
    openssl_active_ = true;
#else
    Hash h = crypto::Sha256::hash(identity_.pubkey.data(), 32);
    std::memcpy(local_nonce_.data(), h.data(), 32);
#endif
}

QuicTlsEndpoint::~QuicTlsEndpoint() {
#if SOLANA_HAS_OPENSSL
    if (ssl_)     SSL_free(static_cast<SSL*>(ssl_)); // frees rbio_ and wbio_ too
    if (ssl_ctx_) SSL_CTX_free(static_cast<SSL_CTX*>(ssl_ctx_));
#endif
}

bool QuicTlsEndpoint::step_handshake(std::span<const std::uint8_t> incoming_crypto,
                                     std::vector<std::uint8_t>& outgoing_crypto) {
    outgoing_crypto.clear();

#if SOLANA_HAS_OPENSSL
    if (!openssl_active_) return false;
    auto* ssl  = static_cast<SSL*>(ssl_);
    auto* rbio = static_cast<BIO*>(rbio_);
    auto* wbio = static_cast<BIO*>(wbio_);

    if (!incoming_crypto.empty()) {
        BIO_write(rbio, incoming_crypto.data(), static_cast<int>(incoming_crypto.size()));
    }

    int rc = SSL_do_handshake(ssl);
    if (rc != 1) {
        int err = SSL_get_error(ssl, rc);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            return false;
        }
    }

    // Drain any TLS 1.3 handshake records produced into outgoing QUIC CRYPTO buffer
    const int pending = static_cast<int>(BIO_ctrl_pending(wbio));
    if (pending > 0) {
        outgoing_crypto.resize(static_cast<std::size_t>(pending));
        int got = BIO_read(wbio, outgoing_crypto.data(), pending);
        if (got > 0) outgoing_crypto.resize(static_cast<std::size_t>(got));
        else         outgoing_crypto.clear();
    }

    if (rc == 1 && !complete_) {
        complete_ = true;
        // Extract peer's verified Ed25519 validator identity pubkey from X.509 certificate!
        if (X509* peer_cert = SSL_get1_peer_certificate(ssl)) {
            if (EVP_PKEY* pk = X509_get0_pubkey(peer_cert)) {
                Pubkey raw_pk{};
                std::size_t pk_len = 32;
                if (EVP_PKEY_get_raw_public_key(pk, raw_pk.data(), &pk_len) == 1 && pk_len == 32) {
                    peer_pubkey_ = raw_pk;
                }
            }
            X509_free(peer_cert);
        }
        // Query negotiated ALPN
        const unsigned char* alpn_ptr = nullptr;
        unsigned int alpn_len = 0;
        SSL_get0_alpn_selected(ssl, &alpn_ptr, &alpn_len);
        if (alpn_ptr && alpn_len > 0) {
            alpn_.assign(reinterpret_cast<const char*>(alpn_ptr), alpn_len);
        }
        // Export symmetric TLS 1.3 keying material (RFC 5705 / RFC 8446) -> 1-RTT QUIC secrets!
        std::uint8_t km[64]{};
        static constexpr char kLabel[] = "EXPORTER-solana-quic-1rtt";
        if (SSL_export_keying_material(ssl, km, sizeof(km), kLabel, sizeof(kLabel) - 1,
                                       nullptr, 0, 0) != 1) {
            return false;
        }
        auto c_sec = derive_quic_traffic_secrets(std::span<const std::uint8_t>(km, 32));
        auto s_sec = derive_quic_traffic_secrets(std::span<const std::uint8_t>(km + 32, 32));
        tx_sec_ = is_server_ ? s_sec : c_sec;
        rx_sec_ = is_server_ ? c_sec : s_sec;
    }
    return true;
#else
    // Portable mutual-Ed25519-signed handshake when OpenSSL headers are absent:
    // Message = [32B pubkey | 32B nonce | 64B Ed25519 sig(pubkey || nonce)] = 128B
    if (!incoming_crypto.empty()) {
        if (incoming_crypto.size() < 128) return false;
        Pubkey pk{};
        std::memcpy(pk.data(), incoming_crypto.data(), 32);
        std::memcpy(peer_nonce_.data(), incoming_crypto.data() + 32, 32);
        Signature sig{};
        std::memcpy(sig.data(), incoming_crypto.data() + 64, 64);
        if (!crypto::ed25519_verify(pk, incoming_crypto.subspan(0, 64), sig)) return false;
        peer_pubkey_ = pk;
    }
    if (!sent_hello_) {
        outgoing_crypto.resize(128);
        std::memcpy(outgoing_crypto.data(), identity_.pubkey.data(), 32);
        std::memcpy(outgoing_crypto.data() + 32, local_nonce_.data(), 32);
        Signature sig = crypto::ed25519_sign(identity_, std::span<const std::uint8_t>(outgoing_crypto.data(), 64));
        std::memcpy(outgoing_crypto.data() + 64, sig.data(), 64);
        sent_hello_ = true;
    }
    if (sent_hello_ && peer_pubkey_.has_value() && !complete_) {
        std::array<std::uint8_t, 64> transcript{};
        const auto& c_nonce = is_server_ ? peer_nonce_ : local_nonce_;
        const auto& s_nonce = is_server_ ? local_nonce_ : peer_nonce_;
        std::memcpy(transcript.data(), c_nonce.data(), 32);
        std::memcpy(transcript.data() + 32, s_nonce.data(), 32);
        auto master = hkdf_extract_sha256({}, transcript);
        auto c_sec  = derive_quic_traffic_secrets(hkdf_expand_label_sha256(master, "c ap traffic", {}, 32));
        auto s_sec  = derive_quic_traffic_secrets(hkdf_expand_label_sha256(master, "s ap traffic", {}, 32));
        tx_sec_ = is_server_ ? s_sec : c_sec;
        rx_sec_ = is_server_ ? c_sec : s_sec;
        complete_ = true;
    }
    return true;
#endif
}

} // namespace solana::net
