// ============================================================================
// engines/validator/full_validator.cpp — Complete Standalone Solana Validator
// ============================================================================

#include "full_validator.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <sstream>

namespace solana::validator {

namespace {
std::uint64_t steady_ms() noexcept {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
}
} // namespace

FullValidator::FullValidator(FullValidatorConfig cfg)
    : cfg_(std::move(cfg)),
      db_(64),
      producer_(db_, programs_),
      replayer_(db_, programs_),
      shredder_(32, 32),
      tower_(cfg_.tower_max_lockout_history),
      fork_choice_(cfg_.leader_schedule, 0, db_.root_fork(), cfg_.genesis_bank_hash),
      gossip_(cfg_.identity, ContactInfo{cfg_.identity.pubkey}),
      repair_turbine_(cfg_.identity) {
    tip_ = SlotCommitment{0, db_.root_fork(), cfg_.genesis_bank_hash, cfg_.genesis_poh_hash, true};
    slots_[0] = tip_;
}

FullValidator::~FullValidator() {
    stop();
}

bool FullValidator::start() {
    if (!cfg_.ledger_dir.empty()) {
        (void)db_.enable_durable_log(cfg_.ledger_dir + "/accounts.wal", false);
        (void)blockstore_.enable_persistence(cfg_.ledger_dir + "/blockstore.wal");
    }

    // 1. Bind TPU QUIC/UDP socket
    if (!tpu_sock_.bind_ipv4(cfg_.tpu_port, cfg_.loopback_only)) return false;

    // 2. Bind TVU Turbine + Repair UDP sockets
    if (!repair_turbine_.start(cfg_.tvu_port, cfg_.repair_port, cfg_.loopback_only)) return false;

    // 3. Start TCP Snapshot Server
    if (!snap_server_.start(
            cfg_.snapshot_port,
            [this]() {
                std::lock_guard<std::mutex> lk(state_mu_);
                // Export snapshot at finalized root if available, else current tip!
                Slot s = fork_choice_.root_slot();
                auto it = slots_.find(s);
                const SlotCommitment& c = (it != slots_.end()) ? it->second : tip_;
                return create_snapshot_archive(db_, c.fork_id, c.slot, c.bank_hash, c.poh_hash);
            },
            cfg_.loopback_only)) {
        return false;
    }

    // 4. Start HTTP JSON-RPC 2.0 Server
    RpcCallbacks cbs;
    cbs.get_slot             = [this]() { return tip_slot(); };
    cbs.get_root_slot        = [this]() { return root_slot(); };
    cbs.get_latest_blockhash = [this]() { return tip_poh_hash(); };
    cbs.get_balance          = [this](const Pubkey& pk) {
        return db_.load_lamports(tip_fork_id(), pk);
    };
    cbs.get_account_info_json = [this](const Pubkey& pk) -> std::string {
        auto acc = db_.load(tip_fork_id(), pk);
        if (!acc) return "null";
        std::ostringstream os;
        os << "{\"lamports\":" << acc->lamports
           << ",\"owner\":\"" << acc->owner.to_hex() << "\""
           << ",\"executable\":" << (acc->executable ? "true" : "false")
           << ",\"dataLen\":" << acc->data.size() << "}";
        return os.str();
    };
    cbs.get_epoch_info_json = [this]() -> std::string {
        Slot s = tip_slot();
        std::uint64_t spe = std::max<std::uint64_t>(1, cfg_.leader_schedule.slots_per_epoch());
        std::ostringstream os;
        os << "{\"epoch\":" << (s / spe)
           << ",\"slotIndex\":" << (s % spe)
           << ",\"slotsInEpoch\":" << spe
           << ",\"absoluteSlot\":" << s << "}";
        return os.str();
    };
    cbs.get_cluster_nodes_json = [this]() -> std::string {
        auto ps = gossip_.peers();
        std::ostringstream os;
        os << "[";
        for (std::size_t i = 0; i < ps.size(); ++i) {
            if (i > 0) os << ",";
            os << "{\"pubkey\":\"" << ps[i].identity.to_hex()
               << "\",\"gossip\":\"127.0.0.1:" << ps[i].gossip_port
               << "\",\"tpu\":\"127.0.0.1:" << ps[i].tpu_port
               << "\",\"tvu\":\"127.0.0.1:" << ps[i].tvu_port
               << "\",\"rpc\":\"127.0.0.1:" << ps[i].rpc_port << "\"}";
        }
        os << "]";
        return os.str();
    };
    cbs.send_transaction = [this](std::span<const std::uint8_t> wire) {
        return submit_wire_transaction(wire);
    };
    cbs.request_airdrop = [this](const Pubkey& pk, Lamports lam) -> bool {
        if (!cfg_.allow_airdrop) return false;
        std::lock_guard<std::mutex> lk(state_mu_);
        auto existing = db_.load(tip_.fork_id, pk);
        accounts::Account acc = existing.value_or(accounts::Account{0, programs::SYSTEM_PROGRAM, false, 0, {}});
        acc.lamports += lam;
        db_.store(tip_.fork_id, pk, acc);
        return true;
    };
    if (!rpc_.start(cfg_.rpc_port, std::move(cbs), cfg_.loopback_only)) return false;

    // 5. Bind Gossip UDP socket with all real bound ports advertised in ContactInfo!
    gossip_.set_endpoints(tpu_sock_.local_port(),
                          repair_turbine_.tvu_port(),
                          repair_turbine_.repair_port(),
                          snap_server_.bound_port(),
                          rpc_.bound_port());
    if (!gossip_.start(cfg_.gossip_port, cfg_.loopback_only)) return false;
    running_ = true;
    return true;
}

void FullValidator::stop() {
    running_ = false;
    rpc_.stop();
    snap_server_.stop();
    repair_turbine_.stop();
    gossip_.stop();
}

void FullValidator::connect_entrypoint(std::uint32_t ipv4, std::uint16_t gossip_port) {
    gossip_.add_entrypoint(ipv4, gossip_port);
}

bool FullValidator::bootstrap_from_peer_snapshot(std::uint32_t peer_ipv4,
                                                 std::uint16_t peer_snapshot_port) {
    auto archive = fetch_snapshot_tcp(peer_ipv4, peer_snapshot_port);
    if (!archive) return false;

    std::lock_guard<std::mutex> lk(state_mu_);
    ForkId snap_fork = db_.create_fork(db_.root_fork(), 0);
    auto meta = restore_snapshot_archive(*archive, db_, snap_fork);
    if (!meta) return false;

    db_.set_root(snap_fork);
    SlotCommitment sc{meta->slot, snap_fork, meta->bank_hash, meta->poh_hash, true};
    tip_ = sc;
    slots_[meta->slot] = sc;
    fork_choice_.add_fork(meta->slot, 0, snap_fork, meta->bank_hash);
    fork_choice_.set_root(meta->slot);
    return true;
}

std::optional<std::string>
FullValidator::submit_wire_transaction(std::span<const std::uint8_t> wire_tx) {
    auto view = proto::TransactionView::parse(wire_tx);
    if (!view) return std::nullopt;
    if (cfg_.verify_tx_sigs) {
        for (std::uint16_t s = 0; s < view->num_signatures; ++s) {
            if (!crypto::ed25519_verify(view->account_keys[s],
                                        {view->message_ptr, view->message_len},
                                        view->signatures[s])) {
                return std::nullopt;
            }
        }
    }
    auto tx = proto::Transaction::deserialize(wire_tx);
    if (!tx) return std::nullopt;
    tx->extract_compute_budget();

    // Return signature hex string
    static constexpr char kHex[] = "0123456789abcdef";
    std::string sig_hex(128, '0');
    for (std::size_t i = 0; i < 64; ++i) {
        sig_hex[2 * i]     = kHex[tx->signatures[0].bytes[i] >> 4];
        sig_hex[2 * i + 1] = kHex[tx->signatures[0].bytes[i] & 0x0F];
    }
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        mempool_.push_back(std::move(*tx));
    }
    return sig_hex;
}

void FullValidator::cast_and_broadcast_vote_locked(Slot slot, const Hash& bank_hash) {
    if (!tower_.can_vote(slot, [this](Slot anc, Slot desc) {
            return fork_choice_.is_ancestor(anc, desc);
        })) {
        return;
    }

    auto new_root = tower_.record_vote(slot);
    VoteRecord vote = VoteRecord::create_signed(cfg_.identity, slot, bank_hash, steady_ms());
    (void)fork_choice_.process_vote(vote);
    gossip_.broadcast_vote(vote);

    if (new_root) {
        auto it = slots_.find(*new_root);
        if (it != slots_.end()) {
            db_.set_root(it->second.fork_id);
            it->second.rooted = true;
            fork_choice_.set_root(*new_root);
        }
    }
}

bool FullValidator::produce_slot_if_leader(Slot slot) {
    if (cfg_.leader_schedule.leader_at(slot) != cfg_.identity.pubkey) {
        return false;
    }

    std::vector<proto::Transaction> batch;
    SlotCommitment parent;
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        // Build on heaviest fork from Ghost ForkChoice!
        Slot best = fork_choice_.best_slot();
        auto bit = slots_.find(best);
        parent = (bit != slots_.end()) ? bit->second : tip_;
        batch.swap(mempool_);
    }

    prod::ProducerConfig pcfg;
    pcfg.ticks_per_slot  = cfg_.ticks_per_slot;
    pcfg.hashes_per_tick = cfg_.hashes_per_tick;

    auto produced = producer_.produce_block(
        slot, parent.slot, parent.fork_id, parent.bank_hash, parent.poh_hash, batch, pcfg);

    auto block_bytes = serialize_block(produced.block);
    auto shreds      = shredder_.shred_payload(slot, 0, block_bytes, cfg_.identity);

    // Persist in local Blockstore (serves future Repair requests!)
    blockstore_.insert_slot_shreds(slot, block_bytes.size(), produced.bank_hash, shreds);

    // Register in ForkChoice, update tip, vote via Tower BFT, and gossip vote!
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        SlotCommitment sc{slot, produced.leader_fork, produced.bank_hash,
                          produced.block.entries.back().hash, false};
        slots_[slot] = sc;
        tip_ = sc;
        fork_choice_.add_fork(slot, parent.slot, produced.leader_fork, produced.bank_hash);
        cast_and_broadcast_vote_locked(slot, produced.bank_hash);
    }

    // Fanout shreds over real UDP Turbine to all Gossip peers!
    auto peers = gossip_.peers();
    (void)repair_turbine_.turbine_broadcast(slot, block_bytes.size(), shreds, peers,
                                            cfg_.turbine_drop_percent);
    return true;
}

bool FullValidator::try_replay_slot_locked(Slot slot) {
    auto pit = pending_slots_.find(slot);
    if (pit == pending_slots_.end() || pit->second.replayed) return false;
    auto& ps = pit->second;
    if (ps.expected_block_bytes == 0 || ps.completed_fecs.empty()) return false;

    const std::size_t fec_cap = 32 * shred::SHRED_PAYLOAD_SIZE;
    const std::size_t needed_fecs = std::max<std::size_t>(
        1, (ps.expected_block_bytes + fec_cap - 1) / fec_cap);
    if (ps.completed_fecs.size() < needed_fecs) return false;

    std::sort(ps.completed_fecs.begin(), ps.completed_fecs.end());
    std::vector<std::uint8_t> raw;
    raw.reserve(ps.expected_block_bytes + 1024);
    for (std::uint32_t fidx : ps.completed_fecs) {
        auto chunk = assembler_.take_fec_payload(slot, fidx);
        if (!chunk) return false;
        raw.insert(raw.end(), chunk->begin(), chunk->end());
    }
    if (raw.size() < ps.expected_block_bytes) return false;
    raw.resize(ps.expected_block_bytes);

    auto blk = deserialize_block(raw);
    if (!blk) return false;

    auto parent_it = slots_.find(blk->parent_slot);
    if (parent_it == slots_.end()) {
        return false; // Parent slot not replayed yet (orphan — will retry after parent arrives!)
    }

    auto rres = replayer_.replay_block(parent_it->second.fork_id, *blk, {true, false, true});
    if (rres.error != replay::ReplayError::Ok) return false;

    ps.replayed = true;
    blockstore_.insert_slot_shreds(slot, ps.expected_block_bytes, rres.bank_hash, ps.raw_shreds);

    SlotCommitment sc{slot, rres.fork_id, rres.bank_hash, rres.final_poh_hash, false};
    slots_[slot] = sc;
    fork_choice_.add_fork(slot, blk->parent_slot, rres.fork_id, rres.bank_hash);

    // Update active tip according to Ghost heaviest-subtree fork choice!
    Slot best = fork_choice_.best_slot();
    auto bit = slots_.find(best);
    if (bit != slots_.end()) tip_ = bit->second;

    cast_and_broadcast_vote_locked(slot, rres.bank_hash);
    return true;
}

void FullValidator::request_repair_for_slot(Slot slot) {
    auto peers = gossip_.peers();
    for (const auto& p : peers) {
        if (p.identity == cfg_.identity.pubkey || p.repair_port == 0) continue;
        repair_turbine_.request_slot_repair(p.ipv4, p.repair_port, slot);
    }
}

std::size_t FullValidator::poll_and_process() {
    std::size_t events = 0;

    // 1. Poll Gossip UDP (ContactInfo discovery + incoming Tower BFT votes!)
    events += gossip_.poll_once([this](const VoteRecord& vote) {
        (void)fork_choice_.process_vote(vote);
    });

    // 2. Poll TPU UDP/QUIC socket for client transactions
    std::uint32_t rx_idx[32];
    std::size_t allocd = 0;
    for (std::size_t i = 0; i < 32; ++i) {
        auto id = tpu_pool_.alloc();
        if (!id) break;
        rx_idx[allocd++] = *id;
    }
    if (allocd > 0) {
        std::size_t recvd = tpu_sock_.recv_batch(&tpu_pool_[0], rx_idx, allocd);
        events += recvd;
        for (std::size_t i = 0; i < recvd; ++i) {
            const auto& pkt = tpu_pool_[rx_idx[i]];
            (void)quic_.process_packet({pkt.data.data(), pkt.len},
                                       [this](std::uint64_t, std::uint64_t, std::span<const std::uint8_t> tx_wire) {
                                           (void)submit_wire_transaction(tx_wire);
                                       });
        }
        for (std::size_t i = 0; i < allocd; ++i) tpu_pool_.free(rx_idx[i]);
    }

    // 3. Poll TVU Turbine + Repair UDP sockets (also serves remote repair requests!)
    std::vector<Slot> touched_slots;
    events += repair_turbine_.poll_once(blockstore_, [&](const RepairAndTurbineService::ReceivedShred& r) {
        std::lock_guard<std::mutex> lk(state_mu_);
        if (slots_.contains(r.slot)) return; // Already replayed!
        Pubkey leader_pk = cfg_.leader_schedule.leader_at(r.slot);
        auto& ps = pending_slots_[r.slot];
        ps.expected_block_bytes = r.serialized_block_bytes;
        ps.raw_shreds.push_back(r.packet);
        if (assembler_.ingest(r.packet, leader_pk, true)) {
            std::uint32_t fidx = r.packet.fec_set_index();
            if (std::find(ps.completed_fecs.begin(), ps.completed_fecs.end(), fidx) == ps.completed_fecs.end()) {
                ps.completed_fecs.push_back(fidx);
            }
            touched_slots.push_back(r.slot);
        }
    });

    // 4. Attempt to replay any ready slots in ascending slot order (handles out-of-order repair!)
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        std::vector<Slot> candidates;
        for (const auto& [s, ps] : pending_slots_) {
            if (!ps.replayed && !ps.completed_fecs.empty()) candidates.push_back(s);
        }
        std::sort(candidates.begin(), candidates.end());
        for (Slot s : candidates) {
            (void)try_replay_slot_locked(s);
        }
    }

    return events;
}

Slot FullValidator::tip_slot() const noexcept {
    std::lock_guard<std::mutex> lk(state_mu_);
    return tip_.slot;
}

Slot FullValidator::root_slot() const noexcept {
    return fork_choice_.root_slot();
}

Hash FullValidator::tip_bank_hash() const noexcept {
    std::lock_guard<std::mutex> lk(state_mu_);
    return tip_.bank_hash;
}

Hash FullValidator::tip_poh_hash() const noexcept {
    std::lock_guard<std::mutex> lk(state_mu_);
    return tip_.poh_hash;
}

ForkId FullValidator::tip_fork_id() const noexcept {
    std::lock_guard<std::mutex> lk(state_mu_);
    return tip_.fork_id;
}

std::optional<Hash> FullValidator::bank_hash_at(Slot slot) const {
    std::lock_guard<std::mutex> lk(state_mu_);
    auto it = slots_.find(slot);
    return (it != slots_.end()) ? std::optional<Hash>(it->second.bank_hash) : std::nullopt;
}

} // namespace solana::validator
