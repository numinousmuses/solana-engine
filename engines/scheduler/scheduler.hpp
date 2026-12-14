#pragma once
// ============================================================================
// engines/scheduler/scheduler.hpp — Parallel Replay DAG & Leader Value Scheduler
// ============================================================================
// TEACHING NOTE (Two Fundamentally Different Scheduling Problems in Solana):
//   1. **Replay Scheduler (`ReplayScheduler`)**:
//      The leader already fixed the exact transaction order inside the block.
//      We MUST preserve every Read-After-Write (RAW), Write-After-Read (WAR),
//      and Write-After-Write (WAW) dependency on shared accounts, while running
//      all independent transactions concurrently across all CPU cores!
//      Our design builds a flat, zero-heap-churn CSR Dependency DAG in O(E)
//      using a reusable open-addressing Pubkey->DenseId table, then dispatches
//      ready nodes through a lock-free queue with atomic LSE in-degree decrements.
//
//   2. **Leader Block-Packing Scheduler (`LeaderScheduler`)**:
//      The leader receives a stream of transactions with fees, CU limits,
//      read/write account sets, and arrival timestamps, and has a strict slot
//      deadline + 48M block CU cap + 12M per-account write-lock CU cap.
//      Naive FIFO scheduling wastes block space on low-fee spam and stalls
//      worker threads behind hot-account conflicts (e.g., USDC/SOL AMM pool).
//      Our `LeaderScheduler` ranks transactions by **fee density (lamports/CU)**
//      and packs conflict-free parallel waves while enforcing exact CU caps,
//      per-account write-lock caps, and strict causal arrival-time constraints!
// ============================================================================

#include "concurrency/rings.hpp"
#include "primitives/types.hpp"
#include "protocol/transaction.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <span>
#include <vector>

namespace solana::sched {

// Lightweight transaction lock descriptor (avoids touching full wire tx during scheduling)
struct TxLockSet {
    std::uint32_t       tx_index{0};
    ComputeUnits        cu_limit{DEFAULT_TX_CU_LIMIT};
    std::uint64_t       fee_lamports{LAMPORTS_PER_SIGNATURE};
    std::uint64_t       arrival_time_ns{0};
    std::vector<Pubkey> read_locks;
    std::vector<Pubkey> write_locks;

    [[nodiscard]] static TxLockSet from_transaction(std::uint32_t idx,
                                                    const proto::Transaction& tx) {
        TxLockSet ls;
        ls.tx_index        = idx;
        ls.cu_limit        = tx.compute_unit_limit;
        ls.fee_lamports    = tx.total_fee_lamports();
        ls.arrival_time_ns = tx.arrival_time_ns;
        ls.read_locks.reserve(tx.account_keys.size());
        ls.write_locks.reserve(tx.account_keys.size());
        for (std::size_t i = 0; i < tx.account_keys.size(); ++i) {
            if (tx.is_writable(i)) ls.write_locks.push_back(tx.account_keys[i]);
            else                   ls.read_locks.push_back(tx.account_keys[i]);
        }
        return ls;
    }
};

// ----------------------------------------------------------------------------
// Compact CSR Dependency Graph built in O(total account references)
// ----------------------------------------------------------------------------
struct DependencyGraph {
    std::uint32_t              num_txs{0};
    std::uint32_t              num_unique_accounts{0};
    std::uint32_t              num_edges{0};
    std::vector<std::uint32_t> in_degree;   // length = num_txs
    std::vector<std::uint32_t> edge_head;   // linked-list head per tx (0xFFFFFFFF = end)
    std::vector<std::uint32_t> edge_to;     // destination tx index
    std::vector<std::uint32_t> edge_next;   // next edge from same source tx
};

// ----------------------------------------------------------------------------
// ReplayScheduler: Exact-Order Parallel Dependency DAG Executor
// ----------------------------------------------------------------------------
class ReplayScheduler {
public:
    explicit ReplayScheduler(std::size_t num_threads = 0);

    // Build exact RAW/WAR/WAW dependency DAG in O(N) using reusable scratch buffers.
    void build_dag(std::span<const TxLockSet> txs, DependencyGraph& out_dag);

    // Execute all transactions respecting DAG order across all worker threads!
    // `exec_fn(std::uint32_t tx_index)` is invoked exactly once per transaction,
    // guaranteed conflict-free with respect to every concurrently running tx.
    void execute_parallel(const DependencyGraph& dag,
                          const std::function<void(std::uint32_t)>& exec_fn);

    // Convenience: build DAG + execute in one call.
    void schedule_and_execute(std::span<const TxLockSet> txs,
                              const std::function<void(std::uint32_t)>& exec_fn) {
        build_dag(txs, scratch_dag_);
        execute_parallel(scratch_dag_, exec_fn);
    }

    [[nodiscard]] std::size_t thread_count() const noexcept { return pool_.thread_count(); }

private:
    // Reusable open-addressing hash table mapping Pubkey -> dense uint32_t account ID
    // (cleared via generation stamps in O(1) — ZERO allocations between blocks!)
    struct DenseKeyMap {
        std::vector<Pubkey>        keys;
        std::vector<std::uint32_t> values;
        std::vector<std::uint32_t> gen;
        std::uint32_t              cur_gen{1};
        std::uint32_t              count{0};

        void reset(std::size_t expected_keys);
        std::uint32_t get_or_assign(const Pubkey& k);
    };

    conc::WorkerPool           pool_;
    DenseKeyMap                key_map_;
    DependencyGraph            scratch_dag_;
    // Reusable per-account state for DAG construction
    std::vector<std::uint32_t> last_writer_;
    std::vector<std::uint32_t> reader_head_;
    std::vector<std::uint32_t> reader_tx_;
    std::vector<std::uint32_t> reader_next_;
};

// ----------------------------------------------------------------------------
// LeaderScheduler: Real-Time Fee-Maximizing Parallel Wave Packer
// ----------------------------------------------------------------------------
struct LeaderScheduleConfig {
    ComputeUnits  max_block_cu{MAX_BLOCK_CU};
    ComputeUnits  max_account_write_cu{MAX_ACCOUNT_WRITE_CU};
    std::size_t   max_parallel_width{16}; // Max concurrent txs per execution wave
    std::uint64_t slot_deadline_ns{400'000'000ULL};
};

struct ScheduledWave {
    std::vector<std::uint32_t> tx_indices; // All pairwise conflict-free!
};

struct LeaderScheduleResult {
    std::vector<ScheduledWave> waves;
    std::uint64_t              total_fee_lamports{0};
    ComputeUnits               total_cu_used{0};
    std::size_t                included_txs{0};
    std::size_t                dropped_txs{0};
};

class LeaderScheduler {
public:
    // Pack candidate transactions into conflict-free parallel waves maximizing
    // fee revenue while respecting block CU cap, per-account 12M write CU cap,
    // and arrival time <= `current_time_ns` (or <= `slot_deadline_ns`).
    [[nodiscard]] static LeaderScheduleResult
    pack_block(std::span<const TxLockSet> candidates,
               const LeaderScheduleConfig& cfg = {});

    // Baseline FIFO packer (for fair apples-to-apples fee-value comparison!)
    [[nodiscard]] static LeaderScheduleResult
    pack_block_fifo(std::span<const TxLockSet> candidates,
                    const LeaderScheduleConfig& cfg = {});
};

} // namespace solana::sched
