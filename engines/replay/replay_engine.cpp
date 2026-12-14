// ============================================================================
// engines/replay/replay_engine.cpp — Parallel PoH + Fork-Aware Block Replay
// ============================================================================

#include "replay_engine.hpp"

#include <atomic>
#include <chrono>
#include <cstring>

namespace solana::replay {

ReplayEngine::ReplayEngine(accounts::AccountsDb& db,
                           exec::ProgramCache& cache,
                           std::size_t num_threads)
    : db_(db),
      exec_(db, cache, exec::ExecutionConfig{false, true, 4}),
      scheduler_(num_threads),
      poh_pool_(num_threads) {}

bool ReplayEngine::verify_poh_parallel(const Hash& parent_poh,
                                       std::span<const proto::Entry> entries) {
    if (entries.empty()) return true;
    const std::size_t n = entries.size();
    std::atomic<bool> all_ok{true};

    // Each entry i verifies independently from `start_hash = (i==0 ? parent_poh : entries[i-1].hash)`!
    poh_pool_.parallel_for(n, 1, [&](std::size_t i) {
        if (!all_ok.load(std::memory_order_relaxed)) return;
        const Hash& start = (i == 0) ? parent_poh : entries[i - 1].hash;
        const auto& e = entries[i];

        Hash computed;
        if (e.transactions.empty()) {
            computed = crypto::poh_hash_chain(start, e.num_hashes);
        } else {
            // Tick/mixin rule: hash (num_hashes - 1) times, then mixin tx Merkle root!
            std::uint64_t pre_hashes = (e.num_hashes > 0) ? (e.num_hashes - 1) : 0;
            Hash pre = crypto::poh_hash_chain(start, pre_hashes);
            Hash merkle = proto::Entry::compute_tx_merkle_root(e.transactions);
            computed = crypto::poh_mixin(pre, merkle);
        }
        if (computed != e.hash) {
            all_ok.store(false, std::memory_order_release);
        }
    });

    return all_ok.load(std::memory_order_acquire);
}

ReplayResult ReplayEngine::replay_block(ForkId parent_fork,
                                        const Block& block,
                                        ReplayConfig cfg) {
    using Clock = std::chrono::steady_clock;
    auto t_start = Clock::now();
    ReplayResult res;

    if (block.entries.empty()) {
        res.error = ReplayError::EmptyBlock;
        return res;
    }

    // Stage 1: Parallel PoH Verification
    auto t_poh0 = Clock::now();
    if (cfg.verify_poh) {
        if (!verify_poh_parallel(block.parent_poh_hash, block.entries)) {
            res.error = ReplayError::InvalidPohChain;
            return res;
        }
    }
    auto t_poh1 = Clock::now();
    res.poh_ms = std::chrono::duration<double, std::milli>(t_poh1 - t_poh0).count();
    res.final_poh_hash = block.entries.back().hash;

    // Flatten all transactions in exact canonical block order
    std::vector<const proto::Transaction*> tx_ptrs;
    std::size_t total_txs = 0;
    for (const auto& e : block.entries) total_txs += e.transactions.size();
    tx_ptrs.reserve(total_txs);
    for (const auto& e : block.entries) {
        for (const auto& tx : e.transactions) tx_ptrs.push_back(&tx);
    }
    res.total_txs = total_txs;

    // Optional Stage 2: Parallel Ed25519 Signature Verification
    if (cfg.verify_signatures && total_txs > 0) {
        std::atomic<bool> sigs_ok{true};
        poh_pool_.parallel_for(total_txs, 16, [&](std::size_t i) {
            if (!sigs_ok.load(std::memory_order_relaxed)) return;
            const auto& tx = *tx_ptrs[i];
            auto msg = tx.serialize_message();
            for (std::size_t s = 0; s < tx.signatures.size(); ++s) {
                if (!crypto::ed25519_verify(tx.account_keys[s], msg, tx.signatures[s])) {
                    sigs_ok.store(false, std::memory_order_release);
                    return;
                }
            }
        });
        if (!sigs_ok.load(std::memory_order_acquire)) {
            res.error = ReplayError::InvalidSignature;
            return res;
        }
    }

    // Stage 3: Create child fork & execute all transactions
    auto t_exec0 = Clock::now();
    ForkId fork = db_.create_fork(parent_fork, block.slot);
    res.fork_id = fork;

    std::vector<exec::TxExecutionResult> tx_results(total_txs);
    if (total_txs > 0) {
        if (cfg.parallel_execution) {
            std::vector<sched::TxLockSet> locks;
            locks.reserve(total_txs);
            for (std::size_t i = 0; i < total_txs; ++i) {
                locks.push_back(sched::TxLockSet::from_transaction(
                    static_cast<std::uint32_t>(i), *tx_ptrs[i]));
            }
            scheduler_.schedule_and_execute(locks, [&](std::uint32_t idx) {
                tx_results[idx] = exec_.execute_transaction(fork, *tx_ptrs[idx]);
            });
        } else {
            for (std::size_t i = 0; i < total_txs; ++i) {
                tx_results[i] = exec_.execute_transaction(fork, *tx_ptrs[i]);
            }
        }
    }
    auto t_exec1 = Clock::now();
    res.exec_ms = std::chrono::duration<double, std::milli>(t_exec1 - t_exec0).count();

    // Stage 4: Collect modified accounts + compute deterministic consensus Bank Hash
    auto t_hash0 = Clock::now();
    std::vector<Pubkey> modified;
    modified.reserve(total_txs * 3);
    for (std::size_t i = 0; i < total_txs; ++i) {
        const auto& r = tx_results[i];
        res.total_fees += r.fee_charged;
        res.total_signatures += tx_ptrs[i]->signatures.size();
        if (r.error == exec::TxError::Ok) ++res.succeeded_txs;
        else                              ++res.failed_txs;
        modified.insert(modified.end(), r.modified_accounts.begin(), r.modified_accounts.end());
    }

    res.accounts_delta_hash = db_.compute_delta_hash(fork, modified);

    // bank_hash = SHA256(parent_bank_hash || accounts_delta_hash || num_sigs_le64 || final_poh_hash)
    crypto::Sha256 bh;
    bh.update(block.parent_bank_hash.data(), 32);
    bh.update(res.accounts_delta_hash.data(), 32);
    std::uint8_t sig_bytes[8];
    store_le64(sig_bytes, res.total_signatures);
    bh.update(sig_bytes, 8);
    bh.update(res.final_poh_hash.data(), 32);
    res.bank_hash = bh.finalize();

    auto t_end = Clock::now();
    res.hash_ms  = std::chrono::duration<double, std::milli>(t_end - t_hash0).count();
    res.total_ms = std::chrono::duration<double, std::milli>(t_end - t_start).count();
    res.error = ReplayError::Ok;
    return res;
}

} // namespace solana::replay
