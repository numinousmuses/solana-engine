#pragma once
// ============================================================================
// engines/scheduler/speculative_stm.hpp — Deterministic Block-STM for Solana
// ============================================================================
// TEACHING NOTE (Breaking Past Solana's Static Account-Lock Bottleneck):
// Standard Solana schedulers (both Agave and Firedancer's `fd_pack`) lock
// entire accounts statically before execution. If 1,000 transactions all touch
// a single hot account (e.g., an AMM router, oracle, fee vault, or USDC mint),
// static locking serializes them 100% — leaving 15+ CPU cores idle!
//
// `SpeculativeStmExecutor` implements **Deterministic Block-STM** (Optimistic
// Software Transactional Memory) adapted for Solana's account + byte-range
// state model:
//   1. Every transaction `tx_i` in `[0..N-1]` executes **speculatively in
//      parallel** against a Multi-Version Memory (`MvMemory`) keyed by
//      `(Pubkey, field_slot)`!
//   2. Each speculative execution records its exact **Read-Set** (which
//      `(key, writer_tx_idx, incarnation)` versions it read) and **Write-Set**.
//   3. A deterministic collaborative validator checks transactions in strict
//      `0..N-1` order: if `tx_i` read a version that was subsequently overwritten
//      by an earlier `tx_j (j < i)`, ONLY `tx_i` is invalidated and re-executed
//      at `incarnation + 1`!
//   4. **Guarantee**: The final committed state is **100% bit-for-bit identical
//      to sequential execution `0, 1, ..., N-1`** — while achieving full
//      multi-core parallelism on transactions that declare a shared hot account
//      but read-only or touch disjoint sub-ranges/slots!
// ============================================================================

#include "primitives/types.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <unordered_map>
#include <vector>

namespace solana::sched {

// Granular state key: `(Pubkey, sub_slot)` allows fine-grained non-conflicting
// parallel updates to disjoint byte-ranges/fields inside a single hot account!
struct StateSlotKey {
    Pubkey        account{};
    std::uint32_t sub_slot{0}; // e.g., 0=lamports, 1=reserve_a, 2=reserve_b, or chunk_idx

    bool operator==(const StateSlotKey& o) const noexcept {
        return sub_slot == o.sub_slot && account == o.account;
    }
};

struct StateSlotKeyHash {
    std::size_t operator()(const StateSlotKey& k) const noexcept {
        return static_cast<std::size_t>(wymix64(k.account.fast_hash(), k.sub_slot));
    }
};

struct StmStats {
    std::size_t total_txs{0};
    std::size_t total_executions{0};   // Includes re-executions
    std::size_t reexecutions{0};       // Conflicts caught & deterministically re-run
    std::size_t speculative_commits{0};
};

// Context passed to each speculative transaction body
class StmTxContext {
public:
    using ReadFn  = std::function<std::uint64_t(const StateSlotKey&)>;
    using WriteFn = std::function<void(const StateSlotKey&, std::uint64_t)>;

    StmTxContext(std::size_t tx_idx, ReadFn rf, WriteFn wf)
        : tx_idx_(tx_idx), read_fn_(std::move(rf)), write_fn_(std::move(wf)) {}

    [[nodiscard]] std::size_t tx_idx() const noexcept { return tx_idx_; }
    [[nodiscard]] std::uint64_t read(const StateSlotKey& k) const { return read_fn_(k); }
    void write(const StateSlotKey& k, std::uint64_t val) const { write_fn_(k, val); }

private:
    std::size_t tx_idx_;
    ReadFn      read_fn_;
    WriteFn     write_fn_;
};

// ----------------------------------------------------------------------------
// SpeculativeStmExecutor: Deterministic Parallel Block-STM Execution Engine
// ----------------------------------------------------------------------------
class SpeculativeStmExecutor {
public:
    explicit SpeculativeStmExecutor(std::size_t num_threads = 0);

    // Execute `num_txs` transactions speculatively in parallel against `base_state`,
    // applying deterministic conflict validation & re-execution, and committing
    // final exact state into `base_state`!
    using TxBodyFn = std::function<void(StmTxContext&)>;

    StmStats execute_block(std::size_t num_txs,
                           std::unordered_map<StateSlotKey, std::uint64_t, StateSlotKeyHash>& base_state,
                           const TxBodyFn& tx_body);

    [[nodiscard]] std::size_t num_threads() const noexcept { return num_threads_; }

private:
    std::size_t num_threads_;
};

} // namespace solana::sched
