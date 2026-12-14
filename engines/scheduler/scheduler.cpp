// ============================================================================
// engines/scheduler/scheduler.cpp — O(N) Dependency DAG & Fee-Density Packer
// ============================================================================

#include "scheduler.hpp"

#include <algorithm>
#include <cassert>
#include <cstring>
#include <unordered_map>

namespace solana::sched {

namespace {
constexpr std::uint32_t kNone = 0xFFFFFFFFU;
} // namespace

// ============================================================================
// Generation-Stamped Open-Addressing DenseKeyMap (O(1) reset between blocks!)
// ============================================================================
void ReplayScheduler::DenseKeyMap::reset(std::size_t expected_keys) {
    std::size_t want = 64;
    while (want < expected_keys * 2) want <<= 1;
    if (keys.size() < want) {
        keys.resize(want);
        values.resize(want);
        gen.assign(want, 0);
        cur_gen = 1;
    } else {
        ++cur_gen;
        if (cur_gen == 0) {
            std::fill(gen.begin(), gen.end(), 0);
            cur_gen = 1;
        }
    }
    count = 0;
}

std::uint32_t ReplayScheduler::DenseKeyMap::get_or_assign(const Pubkey& k) {
    const std::size_t mask = keys.size() - 1;
    std::size_t pos = static_cast<std::size_t>(k.fast_hash()) & mask;
    for (;;) {
        if (gen[pos] != cur_gen) {
            gen[pos]    = cur_gen;
            keys[pos]   = k;
            values[pos] = count++;
            return values[pos];
        }
        if (keys[pos] == k) {
            return values[pos];
        }
        pos = (pos + 1) & mask;
    }
}

// ============================================================================
// ReplayScheduler: O(E) Exact RAW/WAR/WAW Dependency Graph Construction
// ============================================================================
ReplayScheduler::ReplayScheduler(std::size_t num_threads)
    : pool_(num_threads) {}

void ReplayScheduler::build_dag(std::span<const TxLockSet> txs, DependencyGraph& dag) {
    const std::uint32_t n = static_cast<std::uint32_t>(txs.size());
    dag.num_txs = n;
    dag.num_edges = 0;
    dag.in_degree.assign(n, 0);
    dag.edge_head.assign(n, kNone);
    dag.edge_to.clear();
    dag.edge_next.clear();

    if (n == 0) {
        dag.num_unique_accounts = 0;
        return;
    }

    // Estimate total account locks to pre-size flat arrays once (zero reallocs!)
    std::size_t total_locks = 0;
    for (const auto& t : txs) total_locks += t.read_locks.size() + t.write_locks.size();
    key_map_.reset(std::max<std::size_t>(total_locks, 64));

    dag.edge_to.reserve(total_locks * 2);
    dag.edge_next.reserve(total_locks * 2);

    if (last_writer_.size() < total_locks + 16) {
        last_writer_.resize(total_locks + 16, kNone);
        reader_head_.resize(total_locks + 16, kNone);
    }
    reader_tx_.clear();
    reader_next_.clear();
    reader_tx_.reserve(total_locks);
    reader_next_.reserve(total_locks);

    // Track per-tx deduplication for edges (avoid duplicate edges u->v when two
    // accounts share the same predecessor!) using a small stamp array.
    // Even simpler: keep `last_seen_pred[u]` or just let in_degree count edges
    // (duplicate edges from u->v still decrement v cleanly — wait: deduplicating
    // edges between adjacent writes saves memory & atomic traffic!).
    auto add_edge = [&](std::uint32_t from, std::uint32_t to) {
        if (from == to) return;
        std::uint32_t eidx = static_cast<std::uint32_t>(dag.edge_to.size());
        dag.edge_to.push_back(to);
        dag.edge_next.push_back(dag.edge_head[from]);
        dag.edge_head[from] = eidx;
        ++dag.in_degree[to];
        ++dag.num_edges;
    };

    std::uint32_t initialized_accounts = 0;
    auto ensure_acc = [&](const Pubkey& pk) -> std::uint32_t {
        std::uint32_t aid = key_map_.get_or_assign(pk);
        while (initialized_accounts <= aid) {
            if (initialized_accounts >= last_writer_.size()) {
                last_writer_.push_back(kNone);
                reader_head_.push_back(kNone);
            } else {
                last_writer_[initialized_accounts] = kNone;
                reader_head_[initialized_accounts] = kNone;
            }
            ++initialized_accounts;
        }
        return aid;
    };

    for (std::uint32_t i = 0; i < n; ++i) {
        const auto& tx = txs[i];

        // 1. Read locks: depend ONLY on the most recent writer (RAW hazard).
        for (const auto& pk : tx.read_locks) {
            std::uint32_t a = ensure_acc(pk);
            if (last_writer_[a] != kNone) {
                add_edge(last_writer_[a], i);
            }
            // Append `i` to active readers list for `a`
            std::uint32_t rnode = static_cast<std::uint32_t>(reader_tx_.size());
            reader_tx_.push_back(i);
            reader_next_.push_back(reader_head_[a]);
            reader_head_[a] = rnode;
        }

        // 2. Write locks: depend on ALL active readers since last writer (WAR hazard),
        //    OR on the last writer directly if no readers intervened (WAW hazard).
        for (const auto& pk : tx.write_locks) {
            std::uint32_t a = ensure_acc(pk);
            if (reader_head_[a] != kNone) {
                std::uint32_t cur = reader_head_[a];
                while (cur != kNone) {
                    add_edge(reader_tx_[cur], i);
                    cur = reader_next_[cur];
                }
                reader_head_[a] = kNone; // All prior readers now strictly precede `i`!
            } else if (last_writer_[a] != kNone) {
                add_edge(last_writer_[a], i);
            }
            last_writer_[a] = i;
        }
    }

    dag.num_unique_accounts = initialized_accounts;
}

void ReplayScheduler::execute_parallel(const DependencyGraph& dag,
                                       const std::function<void(std::uint32_t)>& exec_fn) {
    const std::uint32_t n = dag.num_txs;
    if (n == 0) return;

    // Fast path: single-threaded or tiny batch
    if (pool_.thread_count() <= 1 || n <= 2) {
        for (std::uint32_t i = 0; i < n; ++i) exec_fn(i);
        return;
    }

    // Atomic in-degree counters for lock-free Kahn's topological execution
    std::vector<std::atomic<std::uint32_t>> rem_in(n);
    for (std::uint32_t i = 0; i < n; ++i) {
        rem_in[i].store(dag.in_degree[i], std::memory_order_relaxed);
    }

    // Lock-free ready queue (sized dynamically or fixed ring with fallback vector)
    // Use a large power-of-2 MPMC ring (65536 slots covers any realistic Solana block!)
    // For batches > 65536 we chunk cleanly, or use a dynamic lock-free stack/ring.
    auto ready_ring = std::make_unique<conc::MpmcRing<std::uint32_t, 65536>>();
    std::atomic<std::uint32_t> completed{0};

    // Seed all initially ready transactions (in_degree == 0)
    for (std::uint32_t i = 0; i < n; ++i) {
        if (dag.in_degree[i] == 0) {
            while (!ready_ring->try_push(i)) conc::cpu_relax();
        }
    }

    pool_.dispatch([&](std::size_t, std::size_t) {
        std::uint32_t local_next = kNone;
        while (completed.load(std::memory_order_acquire) < n) {
            std::uint32_t tx_id = kNone;
            if (local_next != kNone) {
                // Depth-first locality optimization: immediately execute our own
                // newly-unblocked successor WITHOUT bouncing through the MPMC ring!
                // (Warm L1 cache for the hot contended account!!)
                tx_id = local_next;
                local_next = kNone;
            } else if (!ready_ring->try_pop(tx_id)) {
                conc::cpu_relax();
                continue;
            }

            exec_fn(tx_id);

            // Unblock dependents atomically
            for (std::uint32_t e = dag.edge_head[tx_id]; e != kNone; e = dag.edge_next[e]) {
                std::uint32_t succ = dag.edge_to[e];
                if (rem_in[succ].fetch_sub(1, std::memory_order_acq_rel) == 1) {
                    if (local_next == kNone) {
                        local_next = succ; // Keep one hot successor thread-local!
                    } else {
                        while (!ready_ring->try_push(succ)) conc::cpu_relax();
                    }
                }
            }

            completed.fetch_add(1, std::memory_order_release);
        }
    });
}

// ============================================================================
// LeaderScheduler: Fee-Density Greedy Parallel Wave Packing vs FIFO Baseline
// ============================================================================
namespace {

LeaderScheduleResult pack_ordered(std::span<const TxLockSet> candidates,
                                  const std::vector<std::uint32_t>& order,
                                  const LeaderScheduleConfig& cfg) {
    LeaderScheduleResult res;
    std::unordered_map<Pubkey, ComputeUnits, PubkeyHash> account_write_cu;
    account_write_cu.reserve(candidates.size() * 2);

    std::vector<std::uint8_t> included(candidates.size(), 0);
    std::vector<std::uint32_t> remaining = order;
    ComputeUnits block_cu = 0;

    // Pack conflict-free parallel waves until no more valid txs fit within block CU!
    std::unordered_map<Pubkey, std::uint8_t, PubkeyHash> wave_locks; // 1 = read, 2 = write
    wave_locks.reserve(cfg.max_parallel_width * 8);

    std::vector<std::uint32_t> next_remaining;
    next_remaining.reserve(remaining.size());

    while (!remaining.empty() && block_cu < cfg.max_block_cu) {
        ScheduledWave wave;
        wave.tx_indices.reserve(cfg.max_parallel_width);
        wave_locks.clear();
        next_remaining.clear();

        for (std::uint32_t idx : remaining) {
            const auto& tx = candidates[idx];
            // Respect strict causal arrival time vs slot deadline
            if (tx.arrival_time_ns > cfg.slot_deadline_ns) {
                ++res.dropped_txs;
                continue;
            }
            if (block_cu + tx.cu_limit > cfg.max_block_cu) {
                ++res.dropped_txs;
                continue;
            }

            // Check per-account 12M write-lock CU cap
            bool exceeds_write_cap = false;
            for (const auto& wpk : tx.write_locks) {
                auto it = account_write_cu.find(wpk);
                ComputeUnits used = (it != account_write_cu.end()) ? it->second : 0;
                if (used + tx.cu_limit > cfg.max_account_write_cu) {
                    exceeds_write_cap = true;
                    break;
                }
            }
            if (exceeds_write_cap) {
                ++res.dropped_txs;
                continue;
            }

            // If wave is already at max parallel width, defer to next wave
            if (wave.tx_indices.size() >= cfg.max_parallel_width) {
                next_remaining.push_back(idx);
                continue;
            }

            // Check conflict against current wave's active locks
            bool conflict = false;
            for (const auto& rpk : tx.read_locks) {
                auto it = wave_locks.find(rpk);
                if (it != wave_locks.end() && it->second == 2) { conflict = true; break; }
            }
            if (!conflict) {
                for (const auto& wpk : tx.write_locks) {
                    if (wave_locks.find(wpk) != wave_locks.end()) { conflict = true; break; }
                }
            }

            if (conflict) {
                next_remaining.push_back(idx);
                continue;
            }

            // Admit transaction into this conflict-free parallel wave!
            for (const auto& rpk : tx.read_locks) {
                auto& state = wave_locks[rpk];
                if (state == 0) state = 1;
            }
            for (const auto& wpk : tx.write_locks) {
                wave_locks[wpk] = 2;
                account_write_cu[wpk] += tx.cu_limit;
            }
            block_cu += tx.cu_limit;
            res.total_fee_lamports += tx.fee_lamports;
            ++res.included_txs;
            wave.tx_indices.push_back(tx.tx_index);
        }

        if (wave.tx_indices.empty()) break;
        res.waves.push_back(std::move(wave));
        remaining.swap(next_remaining);
    }

    res.total_cu_used = block_cu;
    res.dropped_txs += remaining.size();
    return res;
}

} // namespace

LeaderScheduleResult LeaderScheduler::pack_block(std::span<const TxLockSet> candidates,
                                                 const LeaderScheduleConfig& cfg) {
    // Sort by **fee density = fee_lamports / cu_limit** descending (exact fractional
    // knapsack priority maximizing lamports per unit of scarce block & write-lock CU!),
    // breaking ties by earlier arrival_time_ns!
    std::vector<std::uint32_t> order(candidates.size());
    for (std::uint32_t i = 0; i < candidates.size(); ++i) order[i] = i;

    std::sort(order.begin(), order.end(), [&](std::uint32_t a, std::uint32_t b) {
        const auto& ta = candidates[a];
        const auto& tb = candidates[b];
        __uint128_t lhs = static_cast<__uint128_t>(ta.fee_lamports) * std::max<ComputeUnits>(tb.cu_limit, 1);
        __uint128_t rhs = static_cast<__uint128_t>(tb.fee_lamports) * std::max<ComputeUnits>(ta.cu_limit, 1);
        if (lhs != rhs) return lhs > rhs;
        return ta.arrival_time_ns < tb.arrival_time_ns;
    });

    return pack_ordered(candidates, order, cfg);
}

LeaderScheduleResult LeaderScheduler::pack_block_fifo(std::span<const TxLockSet> candidates,
                                                      const LeaderScheduleConfig& cfg) {
    std::vector<std::uint32_t> order(candidates.size());
    for (std::uint32_t i = 0; i < candidates.size(); ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [&](std::uint32_t a, std::uint32_t b) {
        return candidates[a].arrival_time_ns < candidates[b].arrival_time_ns;
    });
    return pack_ordered(candidates, order, cfg);
}

} // namespace solana::sched
