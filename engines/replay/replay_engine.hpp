#pragma once
// ============================================================================
// engines/replay/replay_engine.hpp — Parallel Fork-Aware Block Replay Engine
// ============================================================================
// TEACHING NOTE (How Solana Block Replay Achieves Sub-Millisecond Latency):
// Replaying a block from a leader consists of 4 pipeline stages:
//   1. **Parallel PoH Verification**: Even though the leader had to compute the
//      SHA-256 PoH chain *sequentially* (800,000 hashes/slot), every `Entry`
//      embeds its ending hash. Therefore, the verifier knows the starting hash
//      of EVERY entry up front and verifies all entries in PARALLEL across all
//      18 cores (and 4-way interleaved within each core via `poh_hash_chain_x4`)!
//   2. **Optional Batch Ed25519 Signature Verification**: Verifies all tx
//      signatures in parallel batches via Straus multi-scalar verification.
//   3. **Fork-Aware Parallel Transaction Execution**: Creates a new MVCC child
//      fork in `AccountsDb`, flattens block transactions in exact entry order,
//      and executes them via `ReplayScheduler` + `ExecutionEngine`.
//   4. **Deterministic Consensus Bank Hash**:
//      `bank_hash = SHA256(parent_bank_hash || accounts_delta_hash || num_sigs || last_poh)`
//      Guaranteed bit-identical between single-threaded sequential replay and
//      18-core parallel replay!
// ============================================================================

#include "accounts/accounts_db.hpp"
#include "concurrency/rings.hpp"
#include "execution/execution_engine.hpp"
#include "primitives/types.hpp"
#include "protocol/transaction.hpp"
#include "scheduler/scheduler.hpp"

#include <cstdint>
#include <span>
#include <vector>

namespace solana::replay {

struct Block {
    Slot                      slot{0};
    Slot                      parent_slot{0};
    Hash                      parent_bank_hash{};
    Hash                      parent_poh_hash{};
    std::vector<proto::Entry> entries;
};

enum class ReplayError : std::uint8_t {
    Ok = 0,
    InvalidPohChain,
    InvalidSignature,
    EmptyBlock,
};

struct ReplayConfig {
    bool verify_poh{true};
    bool verify_signatures{false};
    bool parallel_execution{true};
};

struct ReplayResult {
    ReplayError   error{ReplayError::Ok};
    ForkId        fork_id{0};
    Hash          bank_hash{};
    Hash          accounts_delta_hash{};
    Hash          final_poh_hash{};
    std::size_t   total_txs{0};
    std::size_t   succeeded_txs{0};
    std::size_t   failed_txs{0};
    std::uint64_t total_fees{0};
    std::uint64_t total_signatures{0};
    double        poh_ms{0.0};
    double        exec_ms{0.0};
    double        hash_ms{0.0};
    double        total_ms{0.0};
};

class ReplayEngine {
public:
    ReplayEngine(accounts::AccountsDb& db,
                 exec::ProgramCache& cache,
                 std::size_t num_threads = 0);

    // Verify the PoH chain of all entries in parallel across all cores!
    [[nodiscard]] bool verify_poh_parallel(const Hash& parent_poh,
                                           std::span<const proto::Entry> entries);

    // Replay a complete block onto a new child fork branching from `parent_fork`.
    [[nodiscard]] ReplayResult replay_block(ForkId parent_fork,
                                            const Block& block,
                                            ReplayConfig cfg = {});

private:
    accounts::AccountsDb&  db_;
    exec::ExecutionEngine  exec_;
    sched::ReplayScheduler scheduler_;
    conc::WorkerPool       poh_pool_;
};

} // namespace solana::replay
