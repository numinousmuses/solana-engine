#pragma once
// ============================================================================
// engines/validator/mainnet_bincode.hpp — Agave/Firedancer Mainnet Wire Codecs
// ============================================================================
// TEACHING NOTE (Exact Mainnet Wire Interoperability):
// Solana mainnet nodes speak Rust `bincode` (little-endian fixed integers,
// `u64` vector lengths, `u32` enum tags, and LEB128/varint socket-port deltas
// in ContactInfo v2) for Gossip CRDS messages, and Versioned v0 Transactions
// (`0x80` prefix + `MessageAddressTableLookup`) on TPU/Turbine.
//
// This header implements exact mainnet wire codecs for:
//   1. `BincodeWriter` / `BincodeReader` (exact Rust `bincode::serialize` rules)
//   2. Mainnet CRDS Gossip (`ContactInfoV2`, `CrdsValue`, `Ping`/`Pong` with
//      `"SOLANA_PING_PONG"` SHA-256 token, `PullRequest`, `PushMessage`)
//   3. Mainnet **Versioned v0 Transactions** (`0x80` header prefix +
//      `MessageAddressTableLookup` + live ALT account resolution!)
// ============================================================================

#include "accounts/accounts_db.hpp"
#include "cryptography/ed25519.hpp"
#include "cryptography/sha256.hpp"
#include "primitives/types.hpp"
#include "protocol/transaction.hpp"

#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace solana::mainnet {

// ----------------------------------------------------------------------------
// 1. Exact Rust `bincode` Little-Endian Writer / Reader
// ----------------------------------------------------------------------------
class BincodeWriter {
public:
    std::vector<std::uint8_t> buf;

    void u8(std::uint8_t v)   { buf.push_back(v); }
    void u16(std::uint16_t v) { buf.push_back(v & 0xFF); buf.push_back(v >> 8); }
    void u32(std::uint32_t v) { std::size_t o = buf.size(); buf.resize(o + 4); store_le32(buf.data() + o, v); }
    void u64(std::uint64_t v) { std::size_t o = buf.size(); buf.resize(o + 8); store_le64(buf.data() + o, v); }
    void bytes(std::span<const std::uint8_t> s) { buf.insert(buf.end(), s.begin(), s.end()); }
    void pubkey(const Pubkey& pk) { bytes({pk.data(), 32}); }
    void sig(const Signature& sg) { bytes({sg.data(), 64}); }
    void compact_u16(std::uint16_t v) {
        std::uint8_t tmp[3];
        std::size_t n = CompactU16::encode(v, tmp);
        bytes({tmp, n});
    }
    void varint_u64(std::uint64_t v) {
        while (v >= 0x80ULL) { buf.push_back(static_cast<std::uint8_t>((v & 0x7FU) | 0x80U)); v >>= 7; }
        buf.push_back(static_cast<std::uint8_t>(v));
    }
};

class BincodeReader {
public:
    explicit BincodeReader(std::span<const std::uint8_t> data) noexcept : data_(data) {}

    [[nodiscard]] std::size_t remaining() const noexcept { return data_.size() - off_; }
    [[nodiscard]] std::size_t offset() const noexcept    { return off_; }

    [[nodiscard]] std::optional<std::uint8_t> u8() noexcept {
        if (remaining() < 1) return std::nullopt;
        return data_[off_++];
    }
    [[nodiscard]] std::optional<std::uint16_t> u16() noexcept {
        if (remaining() < 2) return std::nullopt;
        std::uint16_t v = static_cast<std::uint16_t>(data_[off_] | (data_[off_ + 1] << 8));
        off_ += 2;
        return v;
    }
    [[nodiscard]] std::optional<std::uint32_t> u32() noexcept {
        if (remaining() < 4) return std::nullopt;
        std::uint32_t v = load_le32(data_.data() + off_);
        off_ += 4;
        return v;
    }
    [[nodiscard]] std::optional<std::uint64_t> u64() noexcept {
        if (remaining() < 8) return std::nullopt;
        std::uint64_t v = load_le64(data_.data() + off_);
        off_ += 8;
        return v;
    }
    [[nodiscard]] std::optional<Pubkey> pubkey() noexcept {
        if (remaining() < 32) return std::nullopt;
        Pubkey pk{};
        std::memcpy(pk.data(), data_.data() + off_, 32);
        off_ += 32;
        return pk;
    }
    [[nodiscard]] std::optional<Signature> sig() noexcept {
        if (remaining() < 64) return std::nullopt;
        Signature sg{};
        std::memcpy(sg.data(), data_.data() + off_, 64);
        off_ += 64;
        return sg;
    }
    [[nodiscard]] std::optional<std::uint16_t> compact_u16() noexcept {
        return CompactU16::decode(data_, off_);
    }
    [[nodiscard]] std::optional<std::uint64_t> varint_u64() noexcept {
        std::uint64_t v = 0;
        int shift = 0;
        while (off_ < data_.size() && shift < 64) {
            std::uint8_t b = data_[off_++];
            v |= static_cast<std::uint64_t>(b & 0x7FU) << shift;
            if ((b & 0x80U) == 0) return v;
            shift += 7;
        }
        return std::nullopt;
    }
    [[nodiscard]] std::optional<std::span<const std::uint8_t>> slice(std::size_t n) noexcept {
        if (remaining() < n) return std::nullopt;
        auto s = data_.subspan(off_, n);
        off_ += n;
        return s;
    }

private:
    std::span<const std::uint8_t> data_;
    std::size_t                   off_{0};
};

// ----------------------------------------------------------------------------
// 2. Mainnet Agave/Firedancer Gossip CRDS Wire Format (bincode exact!)
// ----------------------------------------------------------------------------
enum class GossipProtocolTag : std::uint32_t {
    PullRequest  = 0,
    PullResponse = 1,
    PushMessage  = 2,
    PruneMessage = 3,
    PingMessage  = 4,
    PongMessage  = 5,
};

enum class SocketTag : std::uint8_t {
    Gossip            = 0,
    ServeRepairQuic   = 1,
    Rpc               = 2,
    RpcPubsub         = 3,
    ServeRepair       = 4,
    Tpu               = 5,
    TpuForwards       = 6,
    TpuForwardsQuic   = 7,
    TpuQuic           = 8,
    TpuVote           = 9,
    Tvu               = 10,
    TvuQuic           = 11,
};

struct SocketEntry {
    SocketTag     key{SocketTag::Gossip};
    std::uint8_t  index{0};  // index into ContactInfoV2::addrs
    std::uint16_t port{0};   // stored on wire as delta offset from previous port (sorted ascending!)
};

// Official Agave ContactInfo v2 (CrdsData discriminant = 11)
struct ContactInfoV2 {
    Pubkey                   pubkey{};
    std::uint64_t            wallclock{0};
    std::uint64_t            outset{0};
    std::uint16_t            shred_version{0};
    std::uint16_t            version_major{2};
    std::uint16_t            version_minor{1};
    std::uint16_t            version_patch{0};
    std::uint32_t            version_commit{0};
    std::uint32_t            feature_set{1};
    std::uint16_t            client_id{4}; // Independent C++23 validator client ID
    std::vector<std::uint32_t> ipv4_addrs; // host-order IPv4 addresses
    std::vector<SocketEntry>   sockets;    // sorted by ascending port!

    [[nodiscard]] std::vector<std::uint8_t> serialize_crds_data() const {
        BincodeWriter w;
        w.u32(11); // CrdsData::ContactInfo(v2) discriminant
        w.pubkey(pubkey);
        w.varint_u64(wallclock);
        w.u64(outset);
        w.u16(shred_version);
        // Version struct (varint major/minor/patch, u32 commit, u32 feature_set, varint client)
        w.varint_u64(version_major);
        w.varint_u64(version_minor);
        w.varint_u64(version_patch);
        w.u32(version_commit);
        w.u32(feature_set);
        w.varint_u64(client_id);
        // Addrs (short_vec of IpAddr::V4 = tag 0u32 + 4 bytes big-endian IPv4)
        w.compact_u16(static_cast<std::uint16_t>(ipv4_addrs.size()));
        for (std::uint32_t ip : ipv4_addrs) {
            w.u32(0); // IpAddr::V4
            w.u8(static_cast<std::uint8_t>((ip >> 24) & 0xFFU));
            w.u8(static_cast<std::uint8_t>((ip >> 16) & 0xFFU));
            w.u8(static_cast<std::uint8_t>((ip >> 8)  & 0xFFU));
            w.u8(static_cast<std::uint8_t>(ip & 0xFFU));
        }
        // Sockets (short_vec of {key: u8, index: u8, offset: varint u16})
        w.compact_u16(static_cast<std::uint16_t>(sockets.size()));
        std::uint16_t prev_port = 0;
        for (const auto& s : sockets) {
            w.u8(static_cast<std::uint8_t>(s.key));
            w.u8(s.index);
            std::uint16_t delta = static_cast<std::uint16_t>(s.port - prev_port);
            w.varint_u64(delta);
            prev_port = s.port;
        }
        // Extensions (empty short_vec)
        w.compact_u16(0);
        return w.buf;
    }

    [[nodiscard]] static std::optional<ContactInfoV2>
    deserialize_crds_data(std::span<const std::uint8_t> data) {
        BincodeReader r(data);
        auto tag = r.u32();
        if (!tag || *tag != 11) return std::nullopt;
        ContactInfoV2 ci;
        auto pk = r.pubkey();       if (!pk) return std::nullopt; ci.pubkey = *pk;
        auto wc = r.varint_u64();   if (!wc) return std::nullopt; ci.wallclock = *wc;
        auto os = r.u64();          if (!os) return std::nullopt; ci.outset = *os;
        auto sv = r.u16();          if (!sv) return std::nullopt; ci.shred_version = *sv;
        auto mj = r.varint_u64();   if (!mj) return std::nullopt; ci.version_major = static_cast<std::uint16_t>(*mj);
        auto mn = r.varint_u64();   if (!mn) return std::nullopt; ci.version_minor = static_cast<std::uint16_t>(*mn);
        auto pt = r.varint_u64();   if (!pt) return std::nullopt; ci.version_patch = static_cast<std::uint16_t>(*pt);
        auto cm = r.u32();          if (!cm) return std::nullopt; ci.version_commit = *cm;
        auto fs = r.u32();          if (!fs) return std::nullopt; ci.feature_set = *fs;
        auto cl = r.varint_u64();   if (!cl) return std::nullopt; ci.client_id = static_cast<std::uint16_t>(*cl);

        auto naddr = r.compact_u16(); if (!naddr) return std::nullopt;
        ci.ipv4_addrs.reserve(*naddr);
        for (std::uint16_t i = 0; i < *naddr; ++i) {
            auto ip_tag = r.u32();
            if (!ip_tag) return std::nullopt;
            if (*ip_tag == 0) {
                auto b = r.slice(4); if (!b) return std::nullopt;
                std::uint32_t ip = (static_cast<std::uint32_t>((*b)[0]) << 24) |
                                   (static_cast<std::uint32_t>((*b)[1]) << 16) |
                                   (static_cast<std::uint32_t>((*b)[2]) << 8)  |
                                   static_cast<std::uint32_t>((*b)[3]);
                ci.ipv4_addrs.push_back(ip);
            } else if (*ip_tag == 1) {
                if (!r.slice(16)) return std::nullopt; // Skip IPv6 cleanly
                ci.ipv4_addrs.push_back(0);
            } else {
                return std::nullopt;
            }
        }

        auto nsock = r.compact_u16(); if (!nsock) return std::nullopt;
        ci.sockets.reserve(*nsock);
        std::uint16_t cur_port = 0;
        for (std::uint16_t i = 0; i < *nsock; ++i) {
            auto k = r.u8(); if (!k) return std::nullopt;
            auto idx = r.u8(); if (!idx) return std::nullopt;
            auto delta = r.varint_u64(); if (!delta) return std::nullopt;
            cur_port = static_cast<std::uint16_t>(cur_port + *delta);
            ci.sockets.push_back(SocketEntry{static_cast<SocketTag>(*k), *idx, cur_port});
        }
        return ci;
    }
};

// Signed CrdsValue: [64B Ed25519 signature over CrdsData][CrdsData bincode bytes]
struct SignedCrdsValue {
    Signature                 signature{};
    std::vector<std::uint8_t> crds_data;

    [[nodiscard]] static SignedCrdsValue sign(const crypto::Keypair& kp,
                                              std::vector<std::uint8_t> data) noexcept {
        SignedCrdsValue v;
        v.signature = crypto::ed25519_sign(kp, data);
        v.crds_data = std::move(data);
        return v;
    }

    [[nodiscard]] bool verify(const Pubkey& signer) const noexcept {
        return crypto::ed25519_verify(signer, crds_data, signature);
    }

    [[nodiscard]] std::vector<std::uint8_t> serialize() const {
        BincodeWriter w;
        w.sig(signature);
        w.bytes(crds_data);
        return w.buf;
    }
};

// Official Mainnet Gossip Ping & Pong (`SHA256("SOLANA_PING_PONG" || token)`)
struct GossipPing {
    Pubkey                       from{};
    std::array<std::uint8_t, 32> token{};
    Signature                    signature{};

    [[nodiscard]] static GossipPing create_signed(const crypto::Keypair& kp,
                                                  const std::array<std::uint8_t, 32>& tok) noexcept {
        GossipPing p{kp.pubkey, tok, {}};
        p.signature = crypto::ed25519_sign(kp, tok);
        return p;
    }
    [[nodiscard]] bool verify() const noexcept {
        return crypto::ed25519_verify(from, token, signature);
    }
    [[nodiscard]] std::vector<std::uint8_t> serialize() const {
        BincodeWriter w;
        w.u32(static_cast<std::uint32_t>(GossipProtocolTag::PingMessage));
        w.pubkey(from);
        w.bytes(token);
        w.sig(signature);
        return w.buf;
    }
    [[nodiscard]] static std::optional<GossipPing> deserialize(std::span<const std::uint8_t> in) {
        BincodeReader r(in);
        auto tag = r.u32();
        if (!tag || *tag != static_cast<std::uint32_t>(GossipProtocolTag::PingMessage)) return std::nullopt;
        GossipPing p;
        auto pk = r.pubkey(); if (!pk) return std::nullopt; p.from = *pk;
        auto tk = r.slice(32); if (!tk) return std::nullopt; std::memcpy(p.token.data(), tk->data(), 32);
        auto sg = r.sig(); if (!sg) return std::nullopt; p.signature = *sg;
        return p;
    }
};

struct GossipPong {
    Pubkey    from{};
    Hash      hash{}; // SHA256("SOLANA_PING_PONG" || ping.token)
    Signature signature{};

    [[nodiscard]] static Hash compute_pong_hash(std::span<const std::uint8_t> token32) noexcept {
        static constexpr char kPrefix[] = "SOLANA_PING_PONG";
        crypto::Sha256 h;
        h.update(reinterpret_cast<const std::uint8_t*>(kPrefix), 16);
        h.update(token32.data(), token32.size());
        return h.finalize();
    }

    [[nodiscard]] static GossipPong create_for_ping(const crypto::Keypair& kp, const GossipPing& ping) noexcept {
        GossipPong p;
        p.from      = kp.pubkey;
        p.hash      = compute_pong_hash(ping.token);
        p.signature = crypto::ed25519_sign(kp, std::span<const std::uint8_t>(p.hash.data(), 32));
        return p;
    }

    [[nodiscard]] bool verify(const GossipPing& ping) const noexcept {
        return hash == compute_pong_hash(ping.token) &&
               crypto::ed25519_verify(from, std::span<const std::uint8_t>(hash.data(), 32), signature);
    }

    [[nodiscard]] std::vector<std::uint8_t> serialize() const {
        BincodeWriter w;
        w.u32(static_cast<std::uint32_t>(GossipProtocolTag::PongMessage));
        w.pubkey(from);
        w.bytes({hash.data(), 32});
        w.sig(signature);
        return w.buf;
    }
};

// ----------------------------------------------------------------------------
// 3. Official Solana Versioned v0 Transactions + Address Lookup Table Resolution
// ----------------------------------------------------------------------------
// Wire layout of a Versioned v0 Transaction:
//   [compact_u16: num_sigs] [64B * num_sigs]
//   [0x80] (version prefix byte: bit 7 set, version 0!)
//   [MessageHeader: 3B]
//   [compact_u16: num_static_keys] [32B * num_static_keys]
//   [32B: recent_blockhash]
//   [compact_u16: num_ix] [CompiledInstruction * num_ix]
//   [compact_u16: num_alt_lookups] [
//       [32B: table_pubkey]
//       [compact_u16: n_wr] [u8 * n_wr]
//       [compact_u16: n_ro] [u8 * n_ro]
//   ]
// ----------------------------------------------------------------------------
struct AddressTableLookup {
    Pubkey                    account_key{};
    std::vector<std::uint8_t> writable_indexes;
    std::vector<std::uint8_t> readonly_indexes;
};

struct VersionedTransactionV0 {
    std::vector<Signature>                  signatures;
    proto::MessageHeader                    header{};
    std::vector<Pubkey>                     static_account_keys;
    Hash                                    recent_blockhash{};
    std::vector<proto::CompiledInstruction> instructions;
    std::vector<AddressTableLookup>         address_table_lookups;

    [[nodiscard]] std::vector<std::uint8_t> serialize_message() const {
        BincodeWriter w;
        w.u8(0x80U); // Versioned v0 prefix!
        w.u8(header.num_required_signatures);
        w.u8(header.num_readonly_signed_accounts);
        w.u8(header.num_readonly_unsigned_accounts);

        w.compact_u16(static_cast<std::uint16_t>(static_account_keys.size()));
        for (const auto& k : static_account_keys) w.pubkey(k);
        w.bytes({recent_blockhash.data(), 32});

        w.compact_u16(static_cast<std::uint16_t>(instructions.size()));
        for (const auto& ix : instructions) {
            w.u8(ix.program_id_index);
            w.compact_u16(static_cast<std::uint16_t>(ix.accounts.size()));
            w.bytes(ix.accounts);
            w.compact_u16(static_cast<std::uint16_t>(ix.data.size()));
            w.bytes(ix.data);
        }

        w.compact_u16(static_cast<std::uint16_t>(address_table_lookups.size()));
        for (const auto& alt : address_table_lookups) {
            w.pubkey(alt.account_key);
            w.compact_u16(static_cast<std::uint16_t>(alt.writable_indexes.size()));
            w.bytes(alt.writable_indexes);
            w.compact_u16(static_cast<std::uint16_t>(alt.readonly_indexes.size()));
            w.bytes(alt.readonly_indexes);
        }
        return w.buf;
    }

    void sign(std::span<const crypto::Keypair* const> signers) {
        auto msg = serialize_message();
        signatures.resize(signers.size());
        for (std::size_t i = 0; i < signers.size(); ++i) {
            signatures[i] = crypto::ed25519_sign(*signers[i], msg);
        }
    }

    [[nodiscard]] std::vector<std::uint8_t> serialize() const {
        BincodeWriter w;
        w.compact_u16(static_cast<std::uint16_t>(signatures.size()));
        for (const auto& s : signatures) w.sig(s);
        auto msg = serialize_message();
        w.bytes(msg);
        return w.buf;
    }

    [[nodiscard]] static std::optional<VersionedTransactionV0>
    deserialize(std::span<const std::uint8_t> wire) {
        BincodeReader r(wire);
        VersionedTransactionV0 tx;
        auto nsigs = r.compact_u16(); if (!nsigs) return std::nullopt;
        tx.signatures.reserve(*nsigs);
        for (std::uint16_t i = 0; i < *nsigs; ++i) {
            auto sg = r.sig(); if (!sg) return std::nullopt;
            tx.signatures.push_back(*sg);
        }
        auto prefix = r.u8();
        if (!prefix || *prefix != 0x80U) return std::nullopt; // Must be v0!

        auto h0 = r.u8(), h1 = r.u8(), h2 = r.u8();
        if (!h0 || !h1 || !h2) return std::nullopt;
        tx.header = {*h0, *h1, *h2};

        auto nkeys = r.compact_u16(); if (!nkeys) return std::nullopt;
        tx.static_account_keys.reserve(*nkeys);
        for (std::uint16_t i = 0; i < *nkeys; ++i) {
            auto pk = r.pubkey(); if (!pk) return std::nullopt;
            tx.static_account_keys.push_back(*pk);
        }
        auto bh = r.pubkey(); if (!bh) return std::nullopt;
        tx.recent_blockhash = *bh;

        auto nix = r.compact_u16(); if (!nix) return std::nullopt;
        tx.instructions.reserve(*nix);
        for (std::uint16_t i = 0; i < *nix; ++i) {
            proto::CompiledInstruction ix;
            auto pid = r.u8(); if (!pid) return std::nullopt; ix.program_id_index = *pid;
            auto na = r.compact_u16(); if (!na) return std::nullopt;
            auto as = r.slice(*na); if (!as) return std::nullopt;
            ix.accounts.assign(as->begin(), as->end());
            auto nd = r.compact_u16(); if (!nd) return std::nullopt;
            auto ds = r.slice(*nd); if (!ds) return std::nullopt;
            ix.data.assign(ds->begin(), ds->end());
            tx.instructions.push_back(std::move(ix));
        }

        auto nalt = r.compact_u16(); if (!nalt) return std::nullopt;
        tx.address_table_lookups.reserve(*nalt);
        for (std::uint16_t i = 0; i < *nalt; ++i) {
            AddressTableLookup alt;
            auto ak = r.pubkey(); if (!ak) return std::nullopt; alt.account_key = *ak;
            auto nw = r.compact_u16(); if (!nw) return std::nullopt;
            auto ws = r.slice(*nw); if (!ws) return std::nullopt;
            alt.writable_indexes.assign(ws->begin(), ws->end());
            auto nr = r.compact_u16(); if (!nr) return std::nullopt;
            auto rs = r.slice(*nr); if (!rs) return std::nullopt;
            alt.readonly_indexes.assign(rs->begin(), rs->end());
            tx.address_table_lookups.push_back(std::move(alt));
        }
        return tx;
    }

    // Resolve dynamic ALT accounts from `AccountsDb` (using official 56B Solana
    // AddressLookupTable metadata header + array of 32B Pubkeys!) into a flat
    // executable `proto::Transaction` with exact read/write locks!
    static constexpr std::size_t kAltMetaSize = 56;

    [[nodiscard]] std::optional<proto::Transaction>
    resolve_with_alts(const accounts::AccountsDb& db, ForkId fork_id) const {
        proto::Transaction flat;
        flat.signatures       = signatures;
        flat.header           = header;
        flat.account_keys     = static_account_keys;
        flat.recent_blockhash = recent_blockhash;
        flat.instructions     = instructions;

        // Track resolved dynamic writable & readonly keys (Solana ordering:
        // [static_keys][all_alt_writable_keys][all_alt_readonly_keys]!)
        std::vector<Pubkey> dyn_wr, dyn_ro;
        for (const auto& alt : address_table_lookups) {
            auto acc = db.load(fork_id, alt.account_key);
            if (!acc || acc->data.size() < kAltMetaSize) return std::nullopt;
            const std::size_t num_entries = (acc->data.size() - kAltMetaSize) / 32;
            const std::uint8_t* table_base = acc->data.data() + kAltMetaSize;

            for (std::uint8_t idx : alt.writable_indexes) {
                if (idx >= num_entries) return std::nullopt;
                Pubkey pk{};
                std::memcpy(pk.data(), table_base + static_cast<std::size_t>(idx) * 32, 32);
                dyn_wr.push_back(pk);
            }
            for (std::uint8_t idx : alt.readonly_indexes) {
                if (idx >= num_entries) return std::nullopt;
                Pubkey pk{};
                std::memcpy(pk.data(), table_base + static_cast<std::size_t>(idx) * 32, 32);
                dyn_ro.push_back(pk);
            }
        }

        // Preserve exact writable/readonly boundaries for static + dynamic accounts!
        // Note: static readonly unsigned keys sit at the end of static_account_keys,
        // while ALT dynamic keys are appended as [dyn_wr][dyn_ro]. To keep exact
        // `Transaction::is_writable()` semantics, we encode total readonly count
        // when no static readonly unsigned conflict exists, OR reorder cleanly:
        // In Solana, `is_writable(i)` for v0 checks static vs loaded_writable vs loaded_readonly.
        // Here we store `flat.account_keys = static || dyn_wr || dyn_ro` and remap
        // static unsigned-readonly accounts only if needed; simplest exact layout:
        // keep static layout intact and update `num_readonly_unsigned_accounts` only
        // when `dyn_wr.empty()` — or better, store `loaded_writable_count`!
        // For clean drop-in execution with `ExecutionEngine`: insert `dyn_wr`
        // right before static readonly unsigned accounts AND remap instruction
        // indices deterministically!
        const std::size_t n_static    = static_account_keys.size();
        const std::size_t n_static_ro = header.num_readonly_unsigned_accounts;
        const std::size_t split_pos   = n_static - n_static_ro;

        std::vector<Pubkey> merged;
        merged.reserve(n_static + dyn_wr.size() + dyn_ro.size());
        merged.insert(merged.end(), static_account_keys.begin(), static_account_keys.begin() + static_cast<std::ptrdiff_t>(split_pos));
        merged.insert(merged.end(), dyn_wr.begin(), dyn_wr.end());
        merged.insert(merged.end(), static_account_keys.begin() + static_cast<std::ptrdiff_t>(split_pos), static_account_keys.end());
        merged.insert(merged.end(), dyn_ro.begin(), dyn_ro.end());

        // Map original v0 index -> merged index
        auto remap = [&](std::uint8_t orig) -> std::optional<std::uint8_t> {
            const std::size_t i = orig;
            std::size_t mapped = 0;
            if (i < split_pos) {
                mapped = i;
            } else if (i < n_static) {
                mapped = i + dyn_wr.size();
            } else if (i < n_static + dyn_wr.size()) {
                mapped = split_pos + (i - n_static);
            } else if (i < n_static + dyn_wr.size() + dyn_ro.size()) {
                mapped = n_static + dyn_wr.size() + (i - n_static - dyn_wr.size());
            } else {
                return std::nullopt;
            }
            if (mapped > 255) return std::nullopt;
            return static_cast<std::uint8_t>(mapped);
        };

        for (auto& ix : flat.instructions) {
            auto np = remap(ix.program_id_index);
            if (!np) return std::nullopt;
            ix.program_id_index = *np;
            for (auto& ai : ix.accounts) {
                auto na = remap(ai);
                if (!na) return std::nullopt;
                ai = *na;
            }
        }
        flat.account_keys = std::move(merged);
        flat.header.num_readonly_unsigned_accounts =
            static_cast<std::uint8_t>(n_static_ro + dyn_ro.size());
        flat.extract_compute_budget();
        return flat;
    }
};

} // namespace solana::mainnet
