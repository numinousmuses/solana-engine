// ============================================================================
// engines/production/production_engine.cpp — Real-Time Leader Block Builder
// ============================================================================

#include "production_engine.hpp"

#include <chrono>

namespace solana::prod {

BlockProducer::BlockProducer(accounts::AccountsDb& db,
                             exec::ProgramCache& cache,
                             std::size_t num_threads)
    : db_(db),
      exec_(db, cache, exec::ExecutionConfig{false, true, 4}),
      pool_(num_threads) {}

ProducedBlock BlockProducer::produce_block(Slot slot,
                                           Slot parent_slot,
                                           ForkId parent_fork,
                                           const Hash& parent_bank_hash,
                                           const Hash& parent_poh_hash,
                                           std::span<const proto::Transaction> mempool,
                                           const ProducerConfig& cfg) {
    using Clock = std::chrono::steady_clock;
    auto t0 = Clock::now();

    ProducedBlock out;
    out.block.slot             = slot;
    out.block.parent_slot      = parent_slot;
    out.block.parent_bank_hash = parent_bank_hash;
    out.block.parent_poh_hash  = parent_poh_hash;

    // Stage 1: Pack conflict-free parallel waves maximizing fee revenue
    auto t_pack0 = Clock::now();
    std::vector<sched::TxLockSet> candidates;
    candidates.reserve(mempool.size());
    for (std::size_t i = 0; i < mempool.size(); ++i) {
        candidates.push_back(sched::TxLockSet::from_transaction(
            static_cast<std::uint32_t>(i), mempool[i]));
    }
    auto plan = cfg.use_fee_density_packer
                    ? sched::LeaderScheduler::pack_block(candidates, cfg.sched_cfg)
                    : sched::LeaderScheduler::pack_block_fifo(candidates, cfg.sched_cfg);
    auto t_pack1 = Clock::now();
    out.pack_ms = std::chrono::duration<double, std::milli>(t_pack1 - t_pack0).count();

    // Stage 2: Execute each conflict-free wave in parallel on the leader's fork!
    ForkId fork = db_.create_fork(parent_fork, slot);
    out.leader_fork = fork;

    Hash cur_poh = parent_poh_hash;
    std::vector<Pubkey> all_modified;
    all_modified.reserve(plan.included_txs * 3);
    std::uint64_t total_sigs = 0;

    double exec_acc_ms = 0.0;
    double poh_acc_ms  = 0.0;

    for (const auto& wave : plan.waves) {
        if (wave.tx_indices.empty()) continue;

        auto te0 = Clock::now();
        std::vector<exec::TxExecutionResult> wres(wave.tx_indices.size());
        // Every tx inside `wave` is guaranteed pairwise conflict-free by LeaderScheduler!
        pool_.parallel_for(wave.tx_indices.size(), 1, [&](std::size_t j) {
            wres[j] = exec_.execute_transaction(fork, mempool[wave.tx_indices[j]]);
        });
        auto te1 = Clock::now();
        exec_acc_ms += std::chrono::duration<double, std::milli>(te1 - te0).count();

        proto::Entry entry;
        entry.transactions.reserve(wave.tx_indices.size());
        for (std::size_t j = 0; j < wave.tx_indices.size(); ++j) {
            const auto& r = wres[j];
            if (r.fee_committed) {
                const auto& tx = mempool[wave.tx_indices[j]];
                entry.transactions.push_back(tx);
                out.total_fees += r.fee_charged;
                out.total_cu_used += r.cu_consumed;
                total_sigs += tx.signatures.size();
                if (r.error == exec::TxError::Ok) ++out.included_txs;
                else                              ++out.failed_txs;
                all_modified.insert(all_modified.end(),
                                    r.modified_accounts.begin(),
                                    r.modified_accounts.end());
            }
        }

        if (!entry.transactions.empty()) {
            auto tp0 = Clock::now();
            std::uint64_t pre_hashes = (cfg.hashes_per_entry > 0) ? (cfg.hashes_per_entry - 1) : 0;
            Hash pre    = crypto::poh_hash_chain(cur_poh, pre_hashes);
            Hash merkle = proto::Entry::compute_tx_merkle_root(entry.transactions);
            cur_poh     = crypto::poh_mixin(pre, merkle);
            entry.num_hashes = std::max<std::uint64_t>(1, cfg.hashes_per_entry);
            entry.hash       = cur_poh;
            out.block.entries.push_back(std::move(entry));
            auto tp1 = Clock::now();
            poh_acc_ms += std::chrono::duration<double, std::milli>(tp1 - tp0).count();
        }
    }

    // Stage 3: Emit closing PoH tick(s) to seal the slot
    auto tp0 = Clock::now();
    for (std::uint64_t t = 0; t < cfg.ticks_per_slot; ++t) {
        cur_poh = crypto::poh_hash_chain(cur_poh, cfg.hashes_per_tick);
        proto::Entry tick;
        tick.num_hashes = cfg.hashes_per_tick;
        tick.hash       = cur_poh;
        out.block.entries.push_back(std::move(tick));
    }
    auto tp1 = Clock::now();
    poh_acc_ms += std::chrono::duration<double, std::milli>(tp1 - tp0).count();

    // Stage 4: Compute leader's canonical Bank Hash
    out.accounts_delta_hash = db_.compute_delta_hash(fork, all_modified);
    crypto::Sha256 bh;
    bh.update(parent_bank_hash.data(), 32);
    bh.update(out.accounts_delta_hash.data(), 32);
    std::uint8_t sig_bytes[8];
    store_le64(sig_bytes, total_sigs);
    bh.update(sig_bytes, 8);
    bh.update(cur_poh.data(), 32);
    out.bank_hash = bh.finalize();

    out.exec_ms  = exec_acc_ms;
    out.poh_ms   = poh_acc_ms;
    out.total_ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
    return out;
}

} // namespace solana::prod
