#pragma once
// ============================================================================
// engines/production/production_engine.hpp — Real-Time Leader Block Producer
// ============================================================================
// TEACHING NOTE (Leader Block Construction as Constrained Real-Time Optimization):
// A Solana leader owns a 400ms slot window to:
//   1. Select the highest-value valid subset of transactions from the mempool
//      (maximizing fee revenue under 48M block CU, 12M per-account write-lock CU,
//      and causal transaction arrival timestamps).
//   2. Execute conflict-free parallel waves across all worker cores.
//   3. Continuously advance the hardware SHA-256 Proof-of-History (PoH) stream
//      and mix each executed wave's transaction Merkle root into `Entry` records.
//   4. Emit a valid `replay::Block` whose PoH chain and bank hash verify bit-for-bit
//      on every follower validator!
// ============================================================================

#include "accounts/accounts_db.hpp"
#include "execution/execution_engine.hpp"
#include "replay/replay_engine.hpp"
#include "scheduler/scheduler.hpp"

#include <cstdint>
#include <span>

namespace solana::prod {

struct ProducerConfig {
    sched::LeaderScheduleConfig sched_cfg{};
    std::uint64_t               hashes_per_entry{64};     // PoH hashes mixed before each tx entry
    std::uint64_t               ticks_per_slot{64};       // Solana slot = 64 ticks
    std::uint64_t               hashes_per_tick{12'500};  // Mainnet = 12,500 hashes/tick
    bool                        use_fee_density_packer{true}; // false = FIFO baseline comparison
};

struct ProducedBlock {
    replay::Block block;
    ForkId        leader_fork{0};
    Hash          bank_hash{};
    Hash          accounts_delta_hash{};
    std::uint64_t total_fees{0};
    ComputeUnits  total_cu_used{0};
    std::size_t   included_txs{0};
    std::size_t   failed_txs{0};
    double        pack_ms{0.0};
    double        exec_ms{0.0};
    double        poh_ms{0.0};
    double        total_ms{0.0};
};

class BlockProducer {
public:
    BlockProducer(accounts::AccountsDb& db,
                  exec::ProgramCache& cache,
                  std::size_t num_threads = 0);

    [[nodiscard]] ProducedBlock
    produce_block(Slot slot,
                  Slot parent_slot,
                  ForkId parent_fork,
                  const Hash& parent_bank_hash,
                  const Hash& parent_poh_hash,
                  std::span<const proto::Transaction> mempool,
                  const ProducerConfig& cfg = {});

private:
    accounts::AccountsDb& db_;
    exec::ExecutionEngine exec_;
    conc::WorkerPool      pool_;
};

} // namespace solana::prod
