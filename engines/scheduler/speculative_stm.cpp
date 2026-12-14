// ============================================================================
// engines/scheduler/speculative_stm.cpp — Deterministic Block-STM for Solana
// ============================================================================

#include "speculative_stm.hpp"

#include <algorithm>
#include <map>
#include <thread>

namespace solana::sched {

namespace {

// Multi-Version Memory (MVMemory) supporting concurrent speculative reads & writes
class MvMemory {
public:
    struct Version {
        std::uint32_t incarnation{0};
        std::uint64_t value{0};
    };

    struct ReadDep {
        StateSlotKey  key;
        std::int64_t  writer_tx{-1};   // -1 = base_state
        std::uint32_t writer_inc{0};
    };

    explicit MvMemory(const std::unordered_map<StateSlotKey, std::uint64_t, StateSlotKeyHash>& base)
        : base_(base) {}

    // Read the highest version with `writer_tx < tx_idx` (or base_state if none).
    std::pair<std::uint64_t, ReadDep> read(std::size_t tx_idx, const StateSlotKey& key) const {
        std::shared_lock<std::shared_mutex> lk(mu_);
        auto it = table_.find(key);
        if (it != table_.end()) {
            const auto& vmap = it->second;
            auto lb = vmap.lower_bound(tx_idx);
            if (lb != vmap.begin()) {
                --lb;
                return {lb->second.value,
                        ReadDep{key, static_cast<std::int64_t>(lb->first), lb->second.incarnation}};
            }
        }
        auto bit = base_.find(key);
        std::uint64_t bval = (bit != base_.end()) ? bit->second : 0ULL;
        return {bval, ReadDep{key, -1, 0}};
    }

    // Install or update `tx_idx`'s write set at `incarnation`, erasing any stale keys
    // previously written by `tx_idx` that were not written in this incarnation.
    void apply_write_set(std::size_t tx_idx,
                         std::uint32_t incarnation,
                         const std::vector<StateSlotKey>& prev_keys,
                         const std::unordered_map<StateSlotKey, std::uint64_t, StateSlotKeyHash>& writes) {
        std::unique_lock<std::shared_mutex> lk(mu_);
        for (const auto& pk : prev_keys) {
            if (!writes.contains(pk)) {
                auto it = table_.find(pk);
                if (it != table_.end()) it->second.erase(tx_idx);
            }
        }
        for (const auto& [k, v] : writes) {
            table_[k][tx_idx] = Version{incarnation, v};
        }
    }

    // Validate that every read dependency in `read_set` STILL resolves to the exact
    // same `(writer_tx, writer_inc)`!
    [[nodiscard]] bool validate(std::size_t tx_idx, const std::vector<ReadDep>& read_set) const {
        std::shared_lock<std::shared_mutex> lk(mu_);
        for (const auto& rd : read_set) {
            std::int64_t  cur_tx  = -1;
            std::uint32_t cur_inc = 0;
            auto it = table_.find(rd.key);
            if (it != table_.end()) {
                const auto& vmap = it->second;
                auto lb = vmap.lower_bound(tx_idx);
                if (lb != vmap.begin()) {
                    --lb;
                    cur_tx  = static_cast<std::int64_t>(lb->first);
                    cur_inc = lb->second.incarnation;
                }
            }
            if (cur_tx != rd.writer_tx || cur_inc != rd.writer_inc) {
                return false; // Conflict detected!
            }
        }
        return true;
    }

    // Commit final highest-index version of every modified key into `out_base`.
    void commit_to(std::unordered_map<StateSlotKey, std::uint64_t, StateSlotKeyHash>& out_base) const {
        std::shared_lock<std::shared_mutex> lk(mu_);
        for (const auto& [k, vmap] : table_) {
            if (!vmap.empty()) {
                out_base[k] = vmap.rbegin()->second.value;
            }
        }
    }

private:
    const std::unordered_map<StateSlotKey, std::uint64_t, StateSlotKeyHash>& base_;
    mutable std::shared_mutex mu_;
    std::unordered_map<StateSlotKey, std::map<std::size_t, Version>, StateSlotKeyHash> table_;
};

} // namespace

SpeculativeStmExecutor::SpeculativeStmExecutor(std::size_t num_threads) {
    if (num_threads == 0) {
        num_threads = std::max<std::size_t>(1, std::thread::hardware_concurrency());
    }
    num_threads_ = num_threads;
}

StmStats SpeculativeStmExecutor::execute_block(
    std::size_t num_txs,
    std::unordered_map<StateSlotKey, std::uint64_t, StateSlotKeyHash>& base_state,
    const TxBodyFn& tx_body) {
    StmStats stats{};
    stats.total_txs = num_txs;
    if (num_txs == 0) return stats;

    MvMemory mv(base_state);

    struct TxRecord {
        std::uint32_t              incarnation{0};
        std::vector<MvMemory::ReadDep> read_set;
        std::vector<StateSlotKey>  written_keys;
    };
    std::vector<TxRecord> records(num_txs);

    // Phase 1: Initial full-parallel speculative execution across all worker threads!
    auto run_single = [&](std::size_t idx, std::uint32_t inc) {
        std::vector<MvMemory::ReadDep> reads;
        std::unordered_map<StateSlotKey, std::uint64_t, StateSlotKeyHash> local_writes;

        StmTxContext ctx(
            idx,
            [&](const StateSlotKey& k) -> std::uint64_t {
                if (auto wit = local_writes.find(k); wit != local_writes.end()) {
                    return wit->second; // Read-your-own-writes!
                }
                auto [val, dep] = mv.read(idx, k);
                reads.push_back(dep);
                return val;
            },
            [&](const StateSlotKey& k, std::uint64_t v) {
                local_writes[k] = v;
            });

        tx_body(ctx);
        mv.apply_write_set(idx, inc, records[idx].written_keys, local_writes);
        records[idx].incarnation = inc;
        records[idx].read_set    = std::move(reads);
        records[idx].written_keys.clear();
        records[idx].written_keys.reserve(local_writes.size());
        for (const auto& [k, _] : local_writes) records[idx].written_keys.push_back(k);
    };

    const std::size_t nthreads = std::min<std::size_t>(num_threads_, num_txs);
    {
        std::atomic<std::size_t> next_tx{0};
        std::vector<std::thread> workers;
        workers.reserve(nthreads);
        for (std::size_t t = 0; t < nthreads; ++t) {
            workers.emplace_back([&]() {
                for (;;) {
                    std::size_t i = next_tx.fetch_add(1, std::memory_order_relaxed);
                    if (i >= num_txs) break;
                    run_single(i, 0);
                }
            });
        }
        for (auto& w : workers) w.join();
    }
    stats.total_executions = num_txs;

    // Phase 2: Deterministic Block-STM Validation & Wave Re-Execution!
    // Scan in parallel to find invalid transactions; re-execute from the earliest
    // invalid transaction deterministically until ALL read sets validate cleanly!
    for (;;) {
        // Parallel validation of all transactions
        std::vector<std::uint8_t> invalid(num_txs, 0);
        std::atomic<std::size_t> first_bad{num_txs};
        {
            std::atomic<std::size_t> next_v{0};
            std::vector<std::thread> workers;
            workers.reserve(nthreads);
            for (std::size_t t = 0; t < nthreads; ++t) {
                workers.emplace_back([&]() {
                    for (;;) {
                        std::size_t i = next_v.fetch_add(1, std::memory_order_relaxed);
                        if (i >= num_txs) break;
                        if (!mv.validate(i, records[i].read_set)) {
                            invalid[i] = 1;
                            std::size_t cur = first_bad.load(std::memory_order_relaxed);
                            while (i < cur && !first_bad.compare_exchange_weak(cur, i)) {}
                        }
                    }
                });
            }
            for (auto& w : workers) w.join();
        }

        const std::size_t bad = first_bad.load(std::memory_order_relaxed);
        if (bad >= num_txs) break; // 100% of transactions validated deterministically!

        // Re-execute all invalidated transactions in deterministic order (guaranteed
        // strictly decreasing convergence: at least `bad` is now permanently valid!).
        for (std::size_t i = bad; i < num_txs; ++i) {
            if (invalid[i] || !mv.validate(i, records[i].read_set)) {
                run_single(i, records[i].incarnation + 1);
                ++stats.total_executions;
                ++stats.reexecutions;
            }
        }
    }

    mv.commit_to(base_state);
    stats.speculative_commits = num_txs;
    return stats;
}

} // namespace solana::sched
