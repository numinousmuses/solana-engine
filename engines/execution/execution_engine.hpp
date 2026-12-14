#pragma once
// ============================================================================
// engines/execution/execution_engine.hpp — Solana Transaction Execution Engine
// ============================================================================
// TEACHING NOTE (Exact Solana Transaction Lifecycle & Atomic Semantics):
// Every Solana transaction goes through 6 strict stages:
//   1. **Sanitization & ComputeBudget**: Parse CU limit & priority fee price.
//   2. **Fee Payer Validation & Deduction**: Account[0] MUST be a writable
//      signer with `lamports >= total_fee`. Fee is deducted up-front; even if
//      an instruction later fails, the validator keeps the fee (anti-DoS!).
//   3. **Account Loading (Transactional Snapshot)**: Load all referenced
//      accounts from `AccountsDb` at the active `ForkId` into a thread-local
//      staging vector (never mutating `AccountsDb` mid-execution!).
//   4. **Instruction Dispatch (Native + sBPF ARM64 JIT + CPI)**:
//      - `SystemProgram`: Transfer, CreateAccount, Assign, Allocate.
//      - `SplTokenProgram`: 165-byte SPL Token Transfer & MintTo.
//      - `ComputeBudgetProgram`: validated no-op.
//      - User sBPF Programs: fetched from `ProgramCache` (compiled ONCE to
//        native ARM64 JIT!), executed with exact CU metering and `SOL_CPI`!
//   5. **Protocol Invariant Enforcement**:
//      - Total lamports conserved across ALL accounts (after fee deduction).
//      - Read-only accounts MUST NOT be modified.
//      - CPI depth <= 4; no privilege escalation.
//   6. **Atomic Commit / Rollback**:
//      - On success: write modified writable accounts to `AccountsDb`.
//      - On failure: discard all instruction mutations and commit ONLY the
//        fee-payer's fee deduction!
// ============================================================================

#include "accounts/accounts_db.hpp"
#include "primitives/types.hpp"
#include "protocol/transaction.hpp"
#include "sbpf/sbpf_jit_arm64.hpp"
#include "sbpf/sbpf_vm.hpp"
#include "scheduler/scheduler.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <shared_mutex>
#include <span>
#include <unordered_map>
#include <vector>

namespace solana::exec {

enum class TxError : std::uint8_t {
    Ok = 0,
    InvalidTransaction,
    InvalidSignature,
    AccountNotFound,
    InsufficientFundsForFee,
    InsufficientFunds,
    InvalidInstructionData,
    MissingRequiredSignature,
    ReadonlyAccountModified,
    LamportImbalance,
    ProgramNotFound,
    ProgramExecutionFailed,
    ComputeUnitsExceeded,
    MaxCpiDepthExceeded,
};

struct TxExecutionResult {
    TxError       error{TxError::Ok};
    std::uint64_t fee_charged{0};
    ComputeUnits  cu_consumed{0};
    bool          fee_committed{false};
    std::vector<Pubkey> modified_accounts;
};

// ----------------------------------------------------------------------------
// ProgramCache: Thread-safe cache of verified + ARM64 JIT-compiled sBPF programs.
// Eliminates per-transaction verification & JIT compilation overhead!
// ----------------------------------------------------------------------------
class ProgramCache {
public:
    struct Entry {
        sbpf::VerifiedProgram verified;
        sbpf::JitProgram      jit;
    };

    bool deploy_program(const Pubkey& program_id,
                        std::span<const sbpf::Insn> code,
                        sbpf::JitOptLevel opt = sbpf::JitOptLevel::Optimized);

    [[nodiscard]] std::shared_ptr<const Entry> lookup(const Pubkey& program_id) const;

    [[nodiscard]] std::size_t size() const noexcept;

private:
    mutable std::shared_mutex mu_;
    std::unordered_map<Pubkey, std::shared_ptr<const Entry>, PubkeyHash> programs_;
};

struct ExecutionConfig {
    bool verify_signatures{false}; // Toggleable: execution-only vs full sigverify+exec
    bool use_jit{true};            // True = ARM64 Optimizing JIT, False = Interpreter
    std::size_t max_cpi_depth{4};
};

// ----------------------------------------------------------------------------
// ExecutionEngine: High-Throughput Single & Multi-Core SVM Transaction Engine
// ----------------------------------------------------------------------------
class ExecutionEngine {
public:
    using Config = ExecutionConfig;

    ExecutionEngine(accounts::AccountsDb& db, ProgramCache& cache, Config cfg = {});

    // Execute a single transaction atomically on `fork`.
    // Thread-safe for pairwise non-conflicting transactions (guaranteed by ReplayScheduler!).
    [[nodiscard]] TxExecutionResult execute_transaction(ForkId fork,
                                                        const proto::Transaction& tx) const;

    // Execute a batch of transactions in parallel using `ReplayScheduler`!
    [[nodiscard]] std::vector<TxExecutionResult>
    execute_batch_parallel(ForkId fork,
                           std::span<const proto::Transaction> txs,
                           sched::ReplayScheduler& scheduler) const;

    // Helper builders for common Solana transactions (used in tests & benchmarks)
    [[nodiscard]] static proto::Transaction
    make_system_transfer(const Pubkey& from, const Pubkey& to, Lamports amount,
                         std::uint64_t prio_fee_micro = 0, ComputeUnits cu_limit = 5000);

    [[nodiscard]] static proto::Transaction
    make_spl_token_transfer(const Pubkey& payer_authority, const Pubkey& src_token_acc,
                            const Pubkey& dst_token_acc, std::uint64_t amount,
                            std::uint64_t prio_fee_micro = 0, ComputeUnits cu_limit = 10'000);

    [[nodiscard]] static proto::Transaction
    make_sbpf_call(const Pubkey& payer, const Pubkey& program_id,
                   std::span<const Pubkey> writable_accounts,
                   std::span<const std::uint8_t> ix_data,
                   std::uint64_t prio_fee_micro = 0, ComputeUnits cu_limit = 200'000);

private:
    struct LoadedAccount {
        Pubkey            key;
        accounts::Account acc;
        bool              is_signer{false};
        bool              is_writable{false};
        bool              modified{false};
    };

    struct InvokeContext {
        const ExecutionEngine*       engine{nullptr};
        std::vector<LoadedAccount>*  accounts{nullptr};
        ComputeUnits                 cu_remaining{0};
        std::size_t                  cpi_depth{0};
    };

    TxError dispatch_instruction(InvokeContext& ctx,
                                 const Pubkey& program_id,
                                 std::span<const std::uint8_t> acct_indices,
                                 std::span<const std::uint8_t> ix_data) const;

    TxError exec_system_program(InvokeContext& ctx,
                                std::span<const std::uint8_t> acct_indices,
                                std::span<const std::uint8_t> ix_data) const;

    TxError exec_spl_token_program(InvokeContext& ctx,
                                   std::span<const std::uint8_t> acct_indices,
                                   std::span<const std::uint8_t> ix_data) const;

    TxError exec_sbpf_program(InvokeContext& ctx,
                              const ProgramCache::Entry& prog,
                              std::span<const std::uint8_t> acct_indices,
                              std::span<const std::uint8_t> ix_data) const;

    static std::uint64_t cpi_syscall_handler(sbpf::SyscallContext& sctx,
                                             std::uint64_t r1, std::uint64_t r2,
                                             std::uint64_t r3, std::uint64_t r4,
                                             std::uint64_t r5, sbpf::VmError& err);

    accounts::AccountsDb& db_;
    ProgramCache&         cache_;
    Config                cfg_;
    sbpf::SyscallRegistry syscalls_;
};

} // namespace solana::exec
