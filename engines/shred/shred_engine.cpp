// ============================================================================
// engines/shred/shred_engine.cpp — 4-Way Hardware SHA-256 Merkle + RS Shredder
// ============================================================================

#include "shred_engine.hpp"

#include <algorithm>
#include <cassert>
#include <cstring>

namespace solana::shred {

namespace {
// Header byte offsets inside ShredPacket::raw[0..1228]:
//   [0..64]   Signature
//   [64]      variant = type | proof_len
//   [65..73]  slot (u64)
//   [73..77]  index (u32)
//   [77..79]  version (u16)
//   [79..83]  fec_set_index (u32)
//   [83..84]  num_data (u8)
//   [84..85]  num_coding (u8)
//   [85..86]  pos_in_fec (u8)
//   [86..88]  payload_data_len (u16)
//   [88..1088] 1000-byte FEC-coded payload
//   [1088..1088 + proof_len*20] Merkle proof nodes (up to 120B)
constexpr std::size_t kProofOffset = SHRED_HEADER_SIZE + SHRED_PAYLOAD_SIZE; // 1088
static_assert(kProofOffset + MAX_MERKLE_PROOF_LEN * MERKLE_NODE_SIZE <= SHRED_PACKET_SIZE);

std::uint8_t ceil_log2(std::size_t n) noexcept {
    std::uint8_t d = 0;
    std::size_t p = 1;
    while (p < n) { p <<= 1; ++d; }
    return d;
}

} // namespace

ShredType     ShredPacket::type() const noexcept             { return static_cast<ShredType>(raw[64] & 0xF0U); }
std::uint8_t  ShredPacket::proof_len() const noexcept        { return raw[64] & 0x0FU; }
Slot          ShredPacket::slot() const noexcept             { return load_le64(raw.data() + 65); }
std::uint32_t ShredPacket::index() const noexcept            { return load_le32(raw.data() + 73); }
std::uint32_t ShredPacket::fec_set_index() const noexcept    { return load_le32(raw.data() + 79); }
std::uint16_t ShredPacket::num_data() const noexcept         { return raw[83]; }
std::uint16_t ShredPacket::num_coding() const noexcept       { return raw[84]; }
std::uint16_t ShredPacket::pos_in_fec() const noexcept       { return raw[85]; }
std::uint16_t ShredPacket::payload_data_len() const noexcept { return load_le16(raw.data() + 86); }
Signature     ShredPacket::signature() const noexcept {
    Signature s; std::memcpy(s.data(), raw.data(), 64); return s;
}

MerkleRoot20 compute_shred_leaf(const ShredPacket& pkt) noexcept {
    crypto::Sha256 ctx;
    const std::uint8_t leaf_prefix = 0x00;
    ctx.update(&leaf_prefix, 1);
    // Hash header[64..88] + payload[88..1088] (excludes signature[0..64] and Merkle proof[1088..])
    ctx.update(pkt.raw.data() + 64, kProofOffset - 64);
    Hash full = ctx.finalize();
    MerkleRoot20 out;
    std::memcpy(out.data(), full.data(), MERKLE_NODE_SIZE);
    return out;
}

std::optional<MerkleRoot20> verify_shred_merkle(const ShredPacket& pkt) noexcept {
    const std::uint8_t depth = pkt.proof_len();
    if (depth == 0 || depth > MAX_MERKLE_PROOF_LEN) return std::nullopt;
    const std::uint16_t pos = pkt.pos_in_fec();
    const std::uint16_t total = static_cast<std::uint16_t>(pkt.num_data() + pkt.num_coding());
    if (total == 0 || pos >= total) return std::nullopt;

    MerkleRoot20 cur = compute_shred_leaf(pkt);
    std::size_t idx = pos;
    for (std::uint8_t lvl = 0; lvl < depth; ++lvl) {
        const std::uint8_t* sib = pkt.raw.data() + kProofOffset + static_cast<std::size_t>(lvl) * MERKLE_NODE_SIZE;
        MerkleRoot20 parent;
        if ((idx & 1U) == 0) {
            crypto::sha256_merkle_node_20(cur.data(), sib, parent.data());
        } else {
            crypto::sha256_merkle_node_20(sib, cur.data(), parent.data());
        }
        cur = parent;
        idx >>= 1;
    }
    return cur;
}

bool verify_shred_full(const ShredPacket& pkt, const Pubkey& leader_pk) noexcept {
    auto root = verify_shred_merkle(pkt);
    if (!root) return false;
    return crypto::ed25519_verify(leader_pk, *root, pkt.signature());
}

// ============================================================================
// Shredder (Leader-side): NEON RS + 4-Way Hardware SHA-256 Merkle Tree
// ============================================================================
Shredder::Shredder(std::size_t data_per_fec, std::size_t coding_per_fec)
    : data_per_fec_(data_per_fec),
      coding_per_fec_(coding_per_fec),
      rs_(data_per_fec, coding_per_fec) {}

std::vector<ShredPacket> Shredder::shred_payload(Slot slot,
                                                 std::uint32_t start_fec_index,
                                                 std::span<const std::uint8_t> payload_bytes,
                                                 const crypto::Keypair& leader_kp) const {
    const std::size_t total_per_fec = data_per_fec_ + coding_per_fec_;
    const std::uint8_t depth = ceil_log2(total_per_fec);
    const std::size_t tree_leaves = std::size_t(1) << depth;

    const std::size_t fec_payload_cap = data_per_fec_ * SHRED_PAYLOAD_SIZE;
    const std::size_t num_fec_sets = std::max<std::size_t>(
        1, (payload_bytes.size() + fec_payload_cap - 1) / fec_payload_cap);

    std::vector<ShredPacket> all_shreds;
    all_shreds.reserve(num_fec_sets * total_per_fec);

    std::vector<const std::uint8_t*> data_ptrs(data_per_fec_);
    std::vector<std::uint8_t*>       coding_ptrs(coding_per_fec_);
    std::vector<MerkleRoot20>        nodes(2 * tree_leaves);

    for (std::size_t f = 0; f < num_fec_sets; ++f) {
        const std::uint32_t fec_idx = start_fec_index + static_cast<std::uint32_t>(f * data_per_fec_);
        const std::size_t base_out  = all_shreds.size();
        all_shreds.resize(base_out + total_per_fec);

        // 1. Populate Data shreds
        for (std::size_t d = 0; d < data_per_fec_; ++d) {
            auto& pkt = all_shreds[base_out + d];
            pkt.raw[64] = static_cast<std::uint8_t>(static_cast<std::uint8_t>(ShredType::Data) | depth);
            store_le64(pkt.raw.data() + 65, slot);
            store_le32(pkt.raw.data() + 73, fec_idx + static_cast<std::uint32_t>(d));
            store_le16(pkt.raw.data() + 77, 1);
            store_le32(pkt.raw.data() + 79, fec_idx);
            pkt.raw[83] = static_cast<std::uint8_t>(data_per_fec_);
            pkt.raw[84] = static_cast<std::uint8_t>(coding_per_fec_);
            pkt.raw[85] = static_cast<std::uint8_t>(d);

            std::size_t global_off = f * fec_payload_cap + d * SHRED_PAYLOAD_SIZE;
            std::size_t copy_len = 0;
            if (global_off < payload_bytes.size()) {
                copy_len = std::min(SHRED_PAYLOAD_SIZE, payload_bytes.size() - global_off);
                std::memcpy(pkt.raw.data() + SHRED_HEADER_SIZE, payload_bytes.data() + global_off, copy_len);
            }
            store_le16(pkt.raw.data() + 86, static_cast<std::uint16_t>(copy_len));
            data_ptrs[d] = pkt.raw.data() + SHRED_HEADER_SIZE;
        }

        // 2. Populate Coding shred headers + run 4-way fused NEON Reed-Solomon encode!
        for (std::size_t c = 0; c < coding_per_fec_; ++c) {
            auto& pkt = all_shreds[base_out + data_per_fec_ + c];
            pkt.raw[64] = static_cast<std::uint8_t>(static_cast<std::uint8_t>(ShredType::Coding) | depth);
            store_le64(pkt.raw.data() + 65, slot);
            store_le32(pkt.raw.data() + 73, fec_idx + static_cast<std::uint32_t>(c));
            store_le16(pkt.raw.data() + 77, 1);
            store_le32(pkt.raw.data() + 79, fec_idx);
            pkt.raw[83] = static_cast<std::uint8_t>(data_per_fec_);
            pkt.raw[84] = static_cast<std::uint8_t>(coding_per_fec_);
            pkt.raw[85] = static_cast<std::uint8_t>(data_per_fec_ + c);
            store_le16(pkt.raw.data() + 86, 0);
            coding_ptrs[c] = pkt.raw.data() + SHRED_HEADER_SIZE;
        }
        rs_.encode(data_ptrs, coding_ptrs, SHRED_PAYLOAD_SIZE);

        // 3. Build binary Merkle tree bottom-up using 4-way interleaved ARMv8 SHA-256!
        for (std::size_t i = 0; i < total_per_fec; ++i) {
            nodes[tree_leaves + i] = compute_shred_leaf(all_shreds[base_out + i]);
        }
        for (std::size_t i = total_per_fec; i < tree_leaves; ++i) {
            nodes[tree_leaves + i] = nodes[tree_leaves + total_per_fec - 1];
        }

        for (std::size_t lvl_sz = tree_leaves >> 1; lvl_sz >= 1; lvl_sz >>= 1) {
            std::size_t k = 0;
            for (; k + 4 <= lvl_sz; k += 4) {
                const std::uint8_t* l[4] = {
                    nodes[2 * (lvl_sz + k + 0)].data(), nodes[2 * (lvl_sz + k + 1)].data(),
                    nodes[2 * (lvl_sz + k + 2)].data(), nodes[2 * (lvl_sz + k + 3)].data()
                };
                const std::uint8_t* r[4] = {
                    nodes[2 * (lvl_sz + k + 0) + 1].data(), nodes[2 * (lvl_sz + k + 1) + 1].data(),
                    nodes[2 * (lvl_sz + k + 2) + 1].data(), nodes[2 * (lvl_sz + k + 3) + 1].data()
                };
                std::uint8_t* o[4] = {
                    nodes[lvl_sz + k + 0].data(), nodes[lvl_sz + k + 1].data(),
                    nodes[lvl_sz + k + 2].data(), nodes[lvl_sz + k + 3].data()
                };
                crypto::sha256_merkle_node_20_x4(l, r, o);
            }
            for (; k < lvl_sz; ++k) {
                crypto::sha256_merkle_node_20(nodes[2 * (lvl_sz + k)].data(),
                                              nodes[2 * (lvl_sz + k) + 1].data(),
                                              nodes[lvl_sz + k].data());
            }
        }

        // 4. Sign the SINGLE Merkle root ONCE for all 64 shreds + embed each shred's proof!
        const MerkleRoot20& root = nodes[1];
        Signature sig = crypto::ed25519_sign(leader_kp, root);

        for (std::size_t i = 0; i < total_per_fec; ++i) {
            auto& pkt = all_shreds[base_out + i];
            std::memcpy(pkt.raw.data(), sig.data(), 64);
            std::size_t node_idx = tree_leaves + i;
            for (std::uint8_t lvl = 0; lvl < depth; ++lvl) {
                std::size_t sib_idx = node_idx ^ 1U;
                std::memcpy(pkt.raw.data() + kProofOffset + static_cast<std::size_t>(lvl) * MERKLE_NODE_SIZE,
                            nodes[sib_idx].data(), MERKLE_NODE_SIZE);
                node_idx >>= 1;
            }
        }
    }

    return all_shreds;
}

// ============================================================================
// ShredAssembler (Validator-side): Dedup + Verify + Streaming NEON RS Recovery
// ============================================================================
bool ShredAssembler::ingest(const ShredPacket& pkt, const Pubkey& leader_pk, bool verify_sig) {
    const std::size_t dc = pkt.num_data();
    const std::size_t cc = pkt.num_coding();
    const std::size_t total = dc + cc;
    const std::size_t pos = pkt.pos_in_fec();

    if (dc == 0 || cc == 0 || total > 128 || pos >= total) {
        ++stats_.malformed_or_bad_sig;
        return false;
    }

    auto maybe_root = verify_shred_merkle(pkt);
    if (!maybe_root) {
        ++stats_.malformed_or_bad_sig;
        return false;
    }

    FecKey key{pkt.slot(), pkt.fec_set_index()};
    auto& bucket = buckets_[key];

    if (bucket.data_cnt == 0) {
        // First shred of this FEC set: verify Ed25519 signature over Merkle root ONCE!
        if (verify_sig && !crypto::ed25519_verify(leader_pk, *maybe_root, pkt.signature())) {
            buckets_.erase(key);
            ++stats_.malformed_or_bad_sig;
            return false;
        }
        bucket.data_cnt      = dc;
        bucket.coding_cnt    = cc;
        bucket.root          = *maybe_root;
        bucket.root_verified = true;
        bucket.present.assign(total, 0);
        bucket.shreds.resize(total);
    } else {
        // Subsequent shreds in the same FEC set ONLY need Merkle root equality!
        // (Zero redundant Ed25519 verifications — 64× reduction in sigverify CPU!!)
        if (bucket.data_cnt != dc || bucket.coding_cnt != cc || *maybe_root != bucket.root) {
            ++stats_.malformed_or_bad_sig;
            return false;
        }
    }

    if (bucket.present[pos]) {
        ++stats_.duplicates;
        return false;
    }

    bucket.shreds[pos]  = pkt;
    bucket.present[pos] = 1;
    ++bucket.received_count;
    ++stats_.accepted;

    if (bucket.completed || bucket.received_count < dc) {
        return false;
    }

    // We now have >= `data_cnt` verified shreds -> reconstruct all data payloads!
    bool need_rs = false;
    std::size_t missing_data = 0;
    for (std::size_t d = 0; d < dc; ++d) {
        if (!bucket.present[d]) { need_rs = true; ++missing_data; }
    }

    if (need_rs) {
        ReedSolomonCodec rs(dc, cc);
        std::vector<std::uint8_t*> ptrs(total);
        for (std::size_t i = 0; i < total; ++i) {
            ptrs[i] = bucket.shreds[i].raw.data() + SHRED_HEADER_SIZE;
        }
        if (!rs.recover(ptrs, bucket.present, SHRED_PAYLOAD_SIZE)) {
            return false;
        }
        ++stats_.fec_sets_recovered;
        stats_.shreds_recovered += missing_data;
    }

    // Reassemble contiguous data bytes
    bucket.reconstructed.reserve(dc * SHRED_PAYLOAD_SIZE);
    for (std::size_t d = 0; d < dc; ++d) {
        std::size_t len = bucket.present[d] ? bucket.shreds[d].payload_data_len() : SHRED_PAYLOAD_SIZE;
        if (len > SHRED_PAYLOAD_SIZE) len = SHRED_PAYLOAD_SIZE;
        const std::uint8_t* p = bucket.shreds[d].raw.data() + SHRED_HEADER_SIZE;
        bucket.reconstructed.insert(bucket.reconstructed.end(), p, p + len);
    }
    bucket.completed = true;
    return true;
}

std::optional<std::vector<std::uint8_t>> ShredAssembler::take_fec_payload(Slot slot,
                                                                          std::uint32_t fec_set_index) {
    FecKey key{slot, fec_set_index};
    auto it = buckets_.find(key);
    if (it == buckets_.end() || !it->second.completed) return std::nullopt;
    auto out = std::move(it->second.reconstructed);
    buckets_.erase(it);
    return out;
}

} // namespace solana::shred
