#pragma once
// ============================================================================
// engines/production/bundle_auction.hpp — MEV Bundle Auction & MWIS Block Builder
// ============================================================================
// TEACHING NOTE (Optimal Combinatorial Leader Block Construction):
// A greedy fee-density scheduler can lose massive block value whenever a single
// small transaction with slightly higher fee/CU locks a hot DEX pool and blocks
// a high-tip 3-transaction atomic arbitrage bundle!
//
// `CombinatorialBlockBuilder` treats leader block production as a **Conflict-Graph
// Maximum-Weight Independent Set (MWIS) + Multi-Dimensional Knapsack** problem
// under Solana's exact protocol constraints:
//   1. **Atomic Bundle Simulation (`TxBundle`)**:
//      Simulates 1..5 chained transactions atomically on a scratch fork; if ANY
//      transaction reverts, the entire bundle is rejected cleanly.
//   2. **Multi-Heuristic Seed + Anytime 2-Opt Local Search**:
//      Generates valid conflict-free schedules under:
//        - Total value (fees + tip), value / CU, and value / (conflict_degree + 1)
//      Then runs deadline-bounded swap/evict-and-replace local search to evict
//      lower-value conflicting items whenever an unselected high-tip bundle
//      strictly increases total legitimate block revenue!
//   3. **Strict Protocol Compliance**:
//      Enforces causal arrival time (`arrival_ns <= cutoff_ns`), block CU cap
//      (60M CU), per-account 12M CU write lock cap, and all-or-nothing bundles.
// ============================================================================

#include "accounts/accounts_db.hpp"
#include "execution/execution_engine.hpp"
#include "primitives/types.hpp"
#include "protocol/transaction.hpp"

#include <cstdint>
#include <vector>

namespace solana::prod {

struct TxBundle {
    std::uint64_t                   bundle_id{0};
    std::vector<proto::Transaction> txs;             // 1..5 atomic transactions
    Lamports                        tip_lamports{0}; // Explicit validator tip
    std::uint64_t                   arrival_ns{0};
};

struct BlockBuildConfig {
    ComputeUnits  max_block_cu{60'000'000ULL};
    ComputeUnits  max_account_write_cu{12'000'000ULL};
    std::uint64_t cutoff_arrival_ns{~0ULL};
    std::size_t   max_local_search_iters{256};
    bool          simulate_bundles{false}; // Enable full SVM dry-run filtering
};

struct BlockBuildResult {
    std::vector<proto::Transaction> ordered_txs;
    std::vector<std::uint64_t>      included_bundle_ids;
    Lamports                        total_fee_and_tip_value{0};
    Lamports                        greedy_baseline_value{0};
    Lamports                        fifo_baseline_value{0};
    ComputeUnits                    total_cu_used{0};
    std::size_t                     bundles_simulated_rejected{0};
    std::size_t                     local_search_improvements{0};
};

class CombinatorialBlockBuilder {
public:
    // Solve for maximum-value valid block from candidate single txs + atomic bundles.
    // Optional `db`/`cache` enables live atomic SVM bundle simulation when `cfg.simulate_bundles`.
    [[nodiscard]] static BlockBuildResult
    build_optimal_block(const std::vector<proto::Transaction>& single_txs,
                        const std::vector<TxBundle>& bundles,
                        const BlockBuildConfig& cfg = {},
                        accounts::AccountsDb* db = nullptr,
                        ForkId parent_fork = 0,
                        exec::ProgramCache* cache = nullptr);
};

} // namespace solana::prod
