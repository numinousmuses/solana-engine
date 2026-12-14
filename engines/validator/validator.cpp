// ============================================================================
// engines/validator/validator.cpp — End-to-End Integrated Validator Pipeline
// ============================================================================

#include "validator.hpp"

#include <algorithm>
#include <cstring>

namespace solana::validator {

std::vector<std::uint8_t> serialize_block(const replay::Block& blk) {
    std::vector<std::uint8_t> out;
    out.reserve(16384);

    auto push_u64 = [&](std::uint64_t v) {
        std::uint8_t b[8]; store_le64(b, v); out.insert(out.end(), b, b + 8);
    };
    auto push_u32 = [&](std::uint32_t v) {
        std::uint8_t b[4]; store_le32(b, v); out.insert(out.end(), b, b + 4);
    };

    push_u64(blk.slot);
    push_u64(blk.parent_slot);
    out.insert(out.end(), blk.parent_bank_hash.data(), blk.parent_bank_hash.data() + 32);
    out.insert(out.end(), blk.parent_poh_hash.data(),  blk.parent_poh_hash.data() + 32);
    push_u32(static_cast<std::uint32_t>(blk.entries.size()));

    for (const auto& e : blk.entries) {
        push_u64(e.num_hashes);
        out.insert(out.end(), e.hash.data(), e.hash.data() + 32);
        push_u32(static_cast<std::uint32_t>(e.transactions.size()));
        for (const auto& tx : e.transactions) {
            auto wire = tx.serialize();
            push_u32(static_cast<std::uint32_t>(wire.size()));
            out.insert(out.end(), wire.begin(), wire.end());
            push_u64(tx.compute_unit_limit);
            push_u64(tx.priority_fee_micro_lamports);
        }
    }
    return out;
}

std::optional<replay::Block> deserialize_block(std::span<const std::uint8_t> bytes) {
    std::size_t off = 0;
    auto need = [&](std::size_t n) { return off + n <= bytes.size(); };
    if (!need(8 + 8 + 32 + 32 + 4)) return std::nullopt;

    replay::Block blk;
    blk.slot        = load_le64(bytes.data() + off); off += 8;
    blk.parent_slot = load_le64(bytes.data() + off); off += 8;
    std::memcpy(blk.parent_bank_hash.data(), bytes.data() + off, 32); off += 32;
    std::memcpy(blk.parent_poh_hash.data(),  bytes.data() + off, 32); off += 32;
    std::uint32_t num_entries = load_le32(bytes.data() + off); off += 4;
    blk.entries.resize(num_entries);

    for (std::uint32_t e = 0; e < num_entries; ++e) {
        if (!need(8 + 32 + 4)) return std::nullopt;
        blk.entries[e].num_hashes = load_le64(bytes.data() + off); off += 8;
        std::memcpy(blk.entries[e].hash.data(), bytes.data() + off, 32); off += 32;
        std::uint32_t num_txs = load_le32(bytes.data() + off); off += 4;
        blk.entries[e].transactions.reserve(num_txs);

        for (std::uint32_t t = 0; t < num_txs; ++t) {
            if (!need(4)) return std::nullopt;
            std::uint32_t wlen = load_le32(bytes.data() + off); off += 4;
            if (!need(wlen + 16)) return std::nullopt;
            auto tx = proto::Transaction::deserialize({bytes.data() + off, wlen});
            if (!tx) return std::nullopt;
            off += wlen;
            tx->compute_unit_limit          = load_le64(bytes.data() + off); off += 8;
            tx->priority_fee_micro_lamports = load_le64(bytes.data() + off); off += 8;
            blk.entries[e].transactions.push_back(std::move(*tx));
        }
    }
    return blk;
}

ValidatorNode::ValidatorNode(const crypto::Keypair& identity,
                             const Hash& genesis_bank_hash,
                             const Hash& genesis_poh_hash)
    : identity_(identity),
      db_(64),
      producer_(db_, programs_),
      replayer_(db_, programs_),
      shredder_(32, 32) {
    tip_ = SlotCommitment{0, db_.root_fork(), genesis_bank_hash, genesis_poh_hash, true};
    slot_forks_[0] = tip_;
}

std::size_t ValidatorNode::ingest_quic_packets(std::span<const std::vector<std::uint8_t>> quic_packets,
                                               bool verify_sigs) {
    std::size_t admitted = 0;
    for (const auto& pkt : quic_packets) {
        (void)quic_.process_packet(pkt, [&](std::uint64_t, std::uint64_t, std::span<const std::uint8_t> payload) {
            // Fast zero-copy structural validation first
            auto view = proto::TransactionView::parse(payload);
            if (!view) return;
            if (verify_sigs) {
                for (std::uint16_t s = 0; s < view->num_signatures; ++s) {
                    if (!crypto::ed25519_verify(view->account_keys[s],
                                                {view->message_ptr, view->message_len},
                                                view->signatures[s])) {
                        return;
                    }
                }
            }
            auto tx = proto::Transaction::deserialize(payload);
            if (!tx) return;
            tx->extract_compute_budget();
            mempool_.push_back(std::move(*tx));
            ++admitted;
        });
    }
    return admitted;
}

ValidatorNode::LeaderSlotOutput
ValidatorNode::produce_and_shred_slot(Slot slot, const prod::ProducerConfig& cfg) {
    LeaderSlotOutput out;
    out.produced = producer_.produce_block(
        slot, tip_.slot, tip_.fork_id, tip_.bank_hash, tip_.poh_hash, mempool_, cfg);
    mempool_.clear();

    auto bytes = serialize_block(out.produced.block);
    out.serialized_block_bytes = bytes.size();
    out.shreds = shredder_.shred_payload(slot, 0, bytes, identity_);

    tip_ = SlotCommitment{slot, out.produced.leader_fork, out.produced.bank_hash,
                          out.produced.block.entries.back().hash, false};
    slot_forks_[slot] = tip_;
    return out;
}

std::optional<replay::ReplayResult>
ValidatorNode::receive_shreds_and_replay(Slot slot,
                                         std::span<const shred::ShredPacket> shreds,
                                         const Pubkey& leader_pk,
                                         std::size_t expected_block_bytes,
                                         bool verify_shred_sigs) {
    // Feed shreds into ShredAssembler (handles out-of-order, dupes, Merkle/Ed25519, NEON RS recovery)
    std::vector<std::uint32_t> completed_fecs;
    for (const auto& s : shreds) {
        if (assembler_.ingest(s, leader_pk, verify_shred_sigs)) {
            completed_fecs.push_back(s.fec_set_index());
        }
    }
    if (completed_fecs.empty()) return std::nullopt;
    std::sort(completed_fecs.begin(), completed_fecs.end());

    // Stitch FEC payloads back into raw block bytes
    std::vector<std::uint8_t> raw;
    raw.reserve(expected_block_bytes + 1024);
    for (std::uint32_t fidx : completed_fecs) {
        auto chunk = assembler_.take_fec_payload(slot, fidx);
        if (!chunk) return std::nullopt;
        raw.insert(raw.end(), chunk->begin(), chunk->end());
    }
    if (raw.size() < expected_block_bytes) return std::nullopt;
    raw.resize(expected_block_bytes);

    auto blk = deserialize_block(raw);
    if (!blk) return std::nullopt;

    auto parent_it = slot_forks_.find(blk->parent_slot);
    if (parent_it == slot_forks_.end()) return std::nullopt;

    auto rres = replayer_.replay_block(parent_it->second.fork_id, *blk, {true, false, true});
    if (rres.error != replay::ReplayError::Ok) return std::nullopt;

    tip_ = SlotCommitment{slot, rres.fork_id, rres.bank_hash, rres.final_poh_hash, false};
    slot_forks_[slot] = tip_;
    return rres;
}

bool ValidatorNode::finalize_root(Slot slot) {
    auto it = slot_forks_.find(slot);
    if (it == slot_forks_.end()) return false;
    db_.set_root(it->second.fork_id);
    it->second.rooted = true;
    return true;
}

} // namespace solana::validator
