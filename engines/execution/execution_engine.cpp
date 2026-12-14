// ============================================================================
// engines/execution/execution_engine.cpp — SVM Execution, Native Programs & CPI
// ============================================================================

#include "execution_engine.hpp"
#include "mainnet_programs.hpp"

#include <cstring>

namespace solana::exec {

// ============================================================================
// ProgramCache
// ============================================================================
bool ProgramCache::deploy_program(const Pubkey& program_id,
                                  std::span<const sbpf::Insn> code,
                                  sbpf::JitOptLevel opt) {
    auto vr = sbpf::verify_program(code);
    if (!vr.ok()) return false;
    auto entry = std::make_shared<Entry>();
    entry->verified = std::move(*vr.program);
    entry->jit = sbpf::JitProgram::compile(entry->verified, opt);
    if (!entry->jit.valid()) return false;

    std::unique_lock<std::shared_mutex> lk(mu_);
    programs_[program_id] = std::move(entry);
    return true;
}

std::shared_ptr<const ProgramCache::Entry> ProgramCache::lookup(const Pubkey& program_id) const {
    std::shared_lock<std::shared_mutex> lk(mu_);
    auto it = programs_.find(program_id);
    return (it != programs_.end()) ? it->second : nullptr;
}

std::size_t ProgramCache::size() const noexcept {
    std::shared_lock<std::shared_mutex> lk(mu_);
    return programs_.size();
}

// ============================================================================
// ExecutionEngine
// ============================================================================
ExecutionEngine::ExecutionEngine(accounts::AccountsDb& db, ProgramCache& cache, Config cfg)
    : db_(db), cache_(cache), cfg_(cfg) {
    syscalls_.register_syscall(sbpf::syscalls::SOL_CPI, &ExecutionEngine::cpi_syscall_handler);
}

// Per-thread reusable VM scratchpad (ZERO per-transaction heap allocations for stack/heap/input!)
namespace {
struct ThreadVmScratch {
    std::vector<std::uint8_t> rodata;
    std::vector<std::uint8_t> stack;
    std::vector<std::uint8_t> heap;
    std::vector<std::uint8_t> input;

    ThreadVmScratch()
        : rodata(4096, 0),
          stack(sbpf::MAX_CALL_DEPTH * sbpf::STACK_FRAME_SIZE, 0),
          heap(32768, 0),
          input(65536, 0) {}
};

ThreadVmScratch& thread_vm_scratch() {
    thread_local ThreadVmScratch s;
    return s;
}
} // namespace

// ----------------------------------------------------------------------------
// CPI Syscall: allows a running sBPF program to invoke a native or sBPF callee!
// ABI (simplified compact CPI descriptor in guest memory):
//   r1 = program_idx (index in tx accounts)
//   r2 = acct_indices_va (pointer to `r3` uint8 account indices)
//   r3 = num_accts
//   r4 = ix_data_va (pointer to `r5` bytes of instruction data)
//   r5 = ix_data_len
// ----------------------------------------------------------------------------
std::uint64_t ExecutionEngine::cpi_syscall_handler(sbpf::SyscallContext& sctx,
                                                   std::uint64_t r1, std::uint64_t r2,
                                                   std::uint64_t r3, std::uint64_t r4,
                                                   std::uint64_t r5, sbpf::VmError& err) {
    constexpr ComputeUnits kCpiBaseCost = 1000;
    if (sctx.cu_remaining < kCpiBaseCost) {
        err = sbpf::VmError::ComputeUnitsExceeded;
        return 1;
    }
    sctx.cu_remaining -= kCpiBaseCost;

    auto* ictx = static_cast<InvokeContext*>(sctx.user_data);
    if (!ictx || !ictx->engine || !ictx->accounts) {
        err = sbpf::VmError::SyscallError;
        return 1;
    }
    if (ictx->cpi_depth >= ictx->engine->cfg_.max_cpi_depth) {
        err = sbpf::VmError::CallDepthExceeded;
        return 1;
    }
    if (r1 >= ictx->accounts->size() || r3 > 32 || r5 > 1232) {
        err = sbpf::VmError::SyscallError;
        return 1;
    }

    const std::uint8_t* idx_ptr  = (r3 > 0) ? sctx.mem->translate(r2, r3, false) : nullptr;
    const std::uint8_t* data_ptr = (r5 > 0) ? sctx.mem->translate(r4, r5, false) : nullptr;
    if ((r3 > 0 && !idx_ptr) || (r5 > 0 && !data_ptr)) {
        err = sbpf::VmError::AccessViolation;
        return 1;
    }

    std::vector<std::uint8_t> cpi_accts(idx_ptr, idx_ptr + r3);
    std::vector<std::uint8_t> cpi_data(data_ptr, data_ptr + r5);

    InvokeContext child_ctx;
    child_ctx.engine       = ictx->engine;
    child_ctx.accounts     = ictx->accounts;
    child_ctx.cu_remaining = sctx.cu_remaining;
    child_ctx.cpi_depth    = ictx->cpi_depth + 1;

    const Pubkey& prog_id = (*ictx->accounts)[r1].key;
    TxError terr = ictx->engine->dispatch_instruction(child_ctx, prog_id, cpi_accts, cpi_data);
    sctx.cu_remaining = child_ctx.cu_remaining;

    if (terr != TxError::Ok) {
        err = (terr == TxError::ComputeUnitsExceeded)
                  ? sbpf::VmError::ComputeUnitsExceeded
                  : sbpf::VmError::SyscallError;
        return static_cast<std::uint64_t>(terr);
    }
    return 0;
}

TxError ExecutionEngine::exec_system_program(InvokeContext& ctx,
                                             std::span<const std::uint8_t> acct_indices,
                                             std::span<const std::uint8_t> ix_data) const {
    constexpr ComputeUnits kSysCost = 150;
    if (ctx.cu_remaining < kSysCost) return TxError::ComputeUnitsExceeded;
    ctx.cu_remaining -= kSysCost;

    if (ix_data.size() < 4) return TxError::InvalidInstructionData;
    std::uint32_t tag = load_le32(ix_data.data());

    if (tag == 2) { // SystemInstruction::Transfer { lamports: u64 }
        if (ix_data.size() < 12 || acct_indices.size() < 2) return TxError::InvalidInstructionData;
        std::uint8_t from_i = acct_indices[0];
        std::uint8_t to_i   = acct_indices[1];
        if (from_i >= ctx.accounts->size() || to_i >= ctx.accounts->size()) return TxError::AccountNotFound;

        auto& from = (*ctx.accounts)[from_i];
        auto& to   = (*ctx.accounts)[to_i];
        if (!from.is_signer)   return TxError::MissingRequiredSignature;
        if (!from.is_writable || !to.is_writable) return TxError::ReadonlyAccountModified;

        Lamports amount = load_le64(ix_data.data() + 4);
        if (from.acc.lamports < amount) return TxError::InsufficientFunds;

        if (from_i != to_i) {
            from.acc.lamports -= amount;
            to.acc.lamports   += amount;
            from.modified = true;
            to.modified   = true;
        }
        return TxError::Ok;
    }

    if (tag == 0) { // SystemInstruction::CreateAccount { lamports: u64, space: u64, owner: Pubkey }
        if (ix_data.size() < 4 + 8 + 8 + 32 || acct_indices.size() < 2) return TxError::InvalidInstructionData;
        auto& from = (*ctx.accounts)[acct_indices[0]];
        auto& to   = (*ctx.accounts)[acct_indices[1]];
        if (!from.is_signer || !to.is_signer) return TxError::MissingRequiredSignature;
        if (!from.is_writable || !to.is_writable) return TxError::ReadonlyAccountModified;

        Lamports lam   = load_le64(ix_data.data() + 4);
        std::uint64_t space = load_le64(ix_data.data() + 12);
        if (space > 10'485'760ULL || from.acc.lamports < lam) return TxError::InsufficientFunds;

        from.acc.lamports -= lam;
        to.acc.lamports   += lam;
        to.acc.data.assign(space, 0);
        std::memcpy(to.acc.owner.data(), ix_data.data() + 20, 32);
        from.modified = true;
        to.modified   = true;
        return TxError::Ok;
    }

    return TxError::InvalidInstructionData;
}

TxError ExecutionEngine::exec_spl_token_program(InvokeContext& ctx,
                                                std::span<const std::uint8_t> acct_indices,
                                                std::span<const std::uint8_t> ix_data) const {
    // SPL Token Account canonical layout (165 bytes):
    //   [0..32]  mint: Pubkey
    //   [32..64] owner/authority: Pubkey
    //   [64..72] amount: u64 (little-endian)
    constexpr ComputeUnits kTokenCost = 4500;
    if (ctx.cu_remaining < kTokenCost) return TxError::ComputeUnitsExceeded;
    ctx.cu_remaining -= kTokenCost;

    if (ix_data.empty()) return TxError::InvalidInstructionData;
    std::uint8_t tag = ix_data[0];

    if (tag == 3) { // SPL Token Transfer { amount: u64 }
        if (ix_data.size() < 9 || acct_indices.size() < 3) return TxError::InvalidInstructionData;
        auto& src  = (*ctx.accounts)[acct_indices[0]];
        auto& dst  = (*ctx.accounts)[acct_indices[1]];
        auto& auth = (*ctx.accounts)[acct_indices[2]];
        if (!auth.is_signer) return TxError::MissingRequiredSignature;
        if (!src.is_writable || !dst.is_writable) return TxError::ReadonlyAccountModified;
        if (src.acc.data.size() < 72 || dst.acc.data.size() < 72) return TxError::InvalidInstructionData;

        // Verify authority matches src token account owner [32..64]
        if (std::memcmp(src.acc.data.data() + 32, auth.key.data(), 32) != 0) {
            return TxError::MissingRequiredSignature;
        }
        // Verify mint matches [0..32]
        if (std::memcmp(src.acc.data.data(), dst.acc.data.data(), 32) != 0) {
            return TxError::InvalidInstructionData;
        }

        std::uint64_t amount  = load_le64(ix_data.data() + 1);
        std::uint64_t src_bal = load_le64(src.acc.data.data() + 64);
        std::uint64_t dst_bal = load_le64(dst.acc.data.data() + 64);
        if (src_bal < amount) return TxError::InsufficientFunds;

        store_le64(src.acc.data.data() + 64, src_bal - amount);
        store_le64(dst.acc.data.data() + 64, dst_bal + amount);
        src.modified = true;
        dst.modified = true;
        return TxError::Ok;
    }

    return TxError::InvalidInstructionData;
}

TxError ExecutionEngine::exec_sbpf_program(InvokeContext& ctx,
                                           const ProgramCache::Entry& prog,
                                           std::span<const std::uint8_t> acct_indices,
                                           std::span<const std::uint8_t> ix_data) const {
    auto& scratch = thread_vm_scratch();

    // Compact Solana-compatible input serialization into MM_INPUT_START:
    //   [8B: num_accts]
    //   for each account:
    //     [8B: lamports][8B: data_len][data_len bytes]
    //   [8B: ix_data_len][ix_data_len bytes]
    std::size_t off = 0;
    auto ensure_cap = [&](std::size_t need) {
        if (off + need > scratch.input.size()) scratch.input.resize((off + need) * 2);
    };
    ensure_cap(8);
    store_le64(scratch.input.data() + off, acct_indices.size());
    off += 8;

    std::vector<std::size_t> acct_offsets(acct_indices.size());
    for (std::size_t i = 0; i < acct_indices.size(); ++i) {
        const auto& la = (*ctx.accounts)[acct_indices[i]];
        acct_offsets[i] = off;
        ensure_cap(16 + la.acc.data.size());
        store_le64(scratch.input.data() + off,     la.acc.lamports);
        store_le64(scratch.input.data() + off + 8, la.acc.data.size());
        off += 16;
        if (!la.acc.data.empty()) {
            std::memcpy(scratch.input.data() + off, la.acc.data.data(), la.acc.data.size());
            off += la.acc.data.size();
        }
    }
    ensure_cap(8 + ix_data.size());
    store_le64(scratch.input.data() + off, ix_data.size());
    off += 8;
    if (!ix_data.empty()) {
        std::memcpy(scratch.input.data() + off, ix_data.data(), ix_data.size());
        off += ix_data.size();
    }

    sbpf::MemoryTable mem{};
    mem.regions[1] = {scratch.rodata.data(), scratch.rodata.size(), 0, 0};
    mem.regions[2] = {scratch.stack.data(),  scratch.stack.size(),  1, 0};
    mem.regions[3] = {scratch.heap.data(),   scratch.heap.size(),   1, 0};
    mem.regions[4] = {scratch.input.data(),  off,                   1, 0};

    sbpf::VmResult vres = cfg_.use_jit
                              ? prog.jit.execute(mem, syscalls_, ctx.cu_remaining, &ctx)
                              : sbpf::execute_interpreter(prog.verified, mem, syscalls_, ctx.cu_remaining, &ctx);

    ctx.cu_remaining = vres.cu_remaining;
    if (vres.error == sbpf::VmError::ComputeUnitsExceeded) return TxError::ComputeUnitsExceeded;
    if (vres.error != sbpf::VmError::Ok || vres.return_value != 0) return TxError::ProgramExecutionFailed;

    // Deserialize modified writable accounts back out of MM_INPUT_START
    for (std::size_t i = 0; i < acct_indices.size(); ++i) {
        auto& la = (*ctx.accounts)[acct_indices[i]];
        std::size_t aoff = acct_offsets[i];
        Lamports new_lam = load_le64(scratch.input.data() + aoff);
        std::size_t dlen = la.acc.data.size();
        bool changed = (new_lam != la.acc.lamports) ||
                       (dlen > 0 && std::memcmp(la.acc.data.data(), scratch.input.data() + aoff + 16, dlen) != 0);
        if (changed) {
            if (!la.is_writable) return TxError::ReadonlyAccountModified;
            la.acc.lamports = new_lam;
            if (dlen > 0) {
                std::memcpy(la.acc.data.data(), scratch.input.data() + aoff + 16, dlen);
            }
            la.modified = true;
        }
    }
    return TxError::Ok;
}

TxError ExecutionEngine::dispatch_instruction(InvokeContext& ctx,
                                              const Pubkey& program_id,
                                              std::span<const std::uint8_t> acct_indices,
                                              std::span<const std::uint8_t> ix_data) const {
    if (program_id == programs::COMPUTE_BUDGET_PROGRAM) {
        return TxError::Ok;
    }
    if (program_id == programs::SYSTEM_PROGRAM) {
        return exec_system_program(ctx, acct_indices, ix_data);
    }
    if (program_id == programs::SPL_TOKEN_PROGRAM) {
        return exec_spl_token_program(ctx, acct_indices, ix_data);
    }
    // Check mainnet native programs & signature precompiles (Vote, Stake, ALT,
    // BPF Upgradeable Loader, Ed25519, Secp256k1, Secp256r1)
    {
        NativeAccountRef refs[64];
        const std::size_t n = std::min<std::size_t>(acct_indices.size(), 64);
        for (std::size_t i = 0; i < n; ++i) {
            auto& la = (*ctx.accounts)[acct_indices[i]];
            refs[i] = NativeAccountRef{&la.key, &la.acc, la.is_signer, la.is_writable, &la.modified};
        }
        if (auto mres = try_dispatch_mainnet_program(
                program_id, std::span<NativeAccountRef>(refs, n), ix_data, ctx.cu_remaining, cache_)) {
            return *mres;
        }
    }
    auto prog = cache_.lookup(program_id);
    if (!prog) return TxError::ProgramNotFound;
    return exec_sbpf_program(ctx, *prog, acct_indices, ix_data);
}

TxExecutionResult ExecutionEngine::execute_transaction(ForkId fork,
                                                       const proto::Transaction& tx) const {
    TxExecutionResult res;
    if (tx.account_keys.empty() || tx.header.num_required_signatures == 0) {
        res.error = TxError::InvalidTransaction;
        return res;
    }

    // Optional Ed25519 signature verification
    if (cfg_.verify_signatures) {
        if (tx.signatures.size() != tx.header.num_required_signatures) {
            res.error = TxError::InvalidSignature;
            return res;
        }
        auto msg = tx.serialize_message();
        for (std::size_t i = 0; i < tx.signatures.size(); ++i) {
            if (!crypto::ed25519_verify(tx.account_keys[i], msg, tx.signatures[i])) {
                res.error = TxError::InvalidSignature;
                return res;
            }
        }
    }

    // Load all referenced accounts into a thread-local reusable staging buffer!
    // TEACHING NOTE (EXP-005):
    // Allocating a fresh `std::vector<LoadedAccount>` + per-account `std::vector<uint8_t>`
    // on every transaction triggers 4–8 `malloc`/`free` calls per tx, which causes
    // severe allocator lock contention across 18 threads. Reusing a thread-local
    // staging vector with `db_.read_with()` achieves ZERO heap allocations in steady state!
    thread_local std::vector<LoadedAccount> loaded;
    const std::size_t n_keys = tx.account_keys.size();
    if (loaded.size() < n_keys) loaded.resize(n_keys);
    __uint128_t total_lamports_before = 0;

    auto is_builtin_native = [](const Pubkey& pk) noexcept {
        return pk == programs::SYSTEM_PROGRAM ||
               pk == programs::COMPUTE_BUDGET_PROGRAM ||
               pk == programs::SPL_TOKEN_PROGRAM ||
               pk == programs::VOTE_PROGRAM;
    };

    for (std::size_t i = 0; i < n_keys; ++i) {
        auto& la       = loaded[i];
        la.key         = tx.account_keys[i];
        la.is_signer   = tx.is_signer(i);
        la.is_writable = tx.is_writable(i);
        la.modified    = false;
        // TEACHING NOTE (EXP-006):
        // Built-in native program IDs (System, SPL Token, ComputeBudget) are
        // read-only on EVERY transaction. Looking them up in AccountsDb forces
        // all 18 cores onto the SAME shard lock cache line! Short-circuiting
        // read-only native program IDs eliminates this false global hotspot!
        if (!la.is_writable && is_builtin_native(la.key)) {
            la.acc.lamports   = 1;
            la.acc.owner      = programs::BPF_LOADER_UPGRADEABLE;
            la.acc.executable = true;
            la.acc.rent_epoch = 0;
            la.acc.data.clear();
            total_lamports_before += 1;
            continue;
        }
        bool found = db_.read_with(fork, la.key, [&](const accounts::AccountView& v) {
            la.acc.lamports   = v.lamports;
            la.acc.owner      = v.owner;
            la.acc.executable = v.executable;
            la.acc.rent_epoch = v.rent_epoch;
            la.acc.data.assign(v.data.begin(), v.data.end()); // Reuses existing capacity!
        });
        if (!found) {
            la.acc.lamports   = 0;
            la.acc.owner      = Pubkey{};
            la.acc.executable = false;
            la.acc.rent_epoch = 0;
            la.acc.data.clear();
        }
        total_lamports_before += la.acc.lamports;
    }

    // Fee payer (account 0) MUST cover transaction fee up-front
    const std::uint64_t fee = tx.total_fee_lamports();
    if (!loaded[0].is_writable || loaded[0].acc.lamports < fee) {
        res.error = TxError::InsufficientFundsForFee;
        return res;
    }

    // Deduct fee from fee payer (persisted even if an instruction fails!)
    loaded[0].acc.lamports -= fee;
    loaded[0].modified = true;
    const Lamports fee_payer_after_fee = loaded[0].acc.lamports;
    const __uint128_t expected_lamports_after = total_lamports_before - fee;

    // Execute every instruction sequentially within this transaction
    InvokeContext ictx;
    ictx.engine       = this;
    ictx.accounts     = &loaded;
    ictx.cu_remaining = tx.compute_unit_limit;
    ictx.cpi_depth    = 0;

    TxError err = TxError::Ok;
    for (const auto& ix : tx.instructions) {
        if (ix.program_id_index >= n_keys) {
            err = TxError::InvalidTransaction;
            break;
        }
        err = dispatch_instruction(ictx, loaded[ix.program_id_index].key, ix.accounts, ix.data);
        if (err != TxError::Ok) break;
    }

    res.cu_consumed   = tx.compute_unit_limit - ictx.cu_remaining;
    res.fee_charged   = fee;
    res.fee_committed = true;

    // Verify global lamport conservation invariant before committing!
    if (err == TxError::Ok) {
        __uint128_t total_lamports_after = 0;
        for (std::size_t i = 0; i < n_keys; ++i) total_lamports_after += loaded[i].acc.lamports;
        if (total_lamports_after != expected_lamports_after) {
            err = TxError::LamportImbalance;
        }
    }

    res.error = err;
    if (err == TxError::Ok) {
        // Atomic commit: store every modified writable account!
        for (std::size_t i = 0; i < n_keys; ++i) {
            const auto& la = loaded[i];
            if (la.modified && la.is_writable) {
                db_.store(fork, la.key, la.acc);
                res.modified_accounts.push_back(la.key);
            }
        }
    } else {
        // Atomic rollback of instruction mutations: ONLY commit fee deduction on fee payer!
        auto orig_payer = db_.load(fork, loaded[0].key);
        if (orig_payer) {
            orig_payer->lamports = fee_payer_after_fee;
            db_.store(fork, loaded[0].key, *orig_payer);
            res.modified_accounts.push_back(loaded[0].key);
        }
    }
    return res;
}

std::vector<TxExecutionResult>
ExecutionEngine::execute_batch_parallel(ForkId fork,
                                        std::span<const proto::Transaction> txs,
                                        sched::ReplayScheduler& scheduler) const {
    const std::size_t n = txs.size();
    std::vector<TxExecutionResult> results(n);
    if (n == 0) return results;

    std::vector<sched::TxLockSet> locks;
    locks.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        locks.push_back(sched::TxLockSet::from_transaction(static_cast<std::uint32_t>(i), txs[i]));
    }

    scheduler.schedule_and_execute(locks, [&](std::uint32_t idx) {
        results[idx] = execute_transaction(fork, txs[idx]);
    });
    return results;
}

// ----------------------------------------------------------------------------
// Transaction Builders
// ----------------------------------------------------------------------------
proto::Transaction ExecutionEngine::make_system_transfer(const Pubkey& from, const Pubkey& to,
                                                         Lamports amount,
                                                         std::uint64_t prio_fee_micro,
                                                         ComputeUnits cu_limit) {
    proto::Transaction tx;
    tx.signatures.resize(1);
    tx.header = {1, 0, 1};
    tx.account_keys = {from, to, programs::SYSTEM_PROGRAM};
    tx.priority_fee_micro_lamports = prio_fee_micro;
    tx.compute_unit_limit = cu_limit;

    proto::CompiledInstruction ix;
    ix.program_id_index = 2;
    ix.accounts = {0, 1};
    ix.data.resize(12);
    store_le32(ix.data.data(), 2); // Transfer
    store_le64(ix.data.data() + 4, amount);
    tx.instructions.push_back(std::move(ix));
    return tx;
}

proto::Transaction ExecutionEngine::make_spl_token_transfer(const Pubkey& payer_authority,
                                                            const Pubkey& src_token_acc,
                                                            const Pubkey& dst_token_acc,
                                                            std::uint64_t amount,
                                                            std::uint64_t prio_fee_micro,
                                                            ComputeUnits cu_limit) {
    proto::Transaction tx;
    tx.signatures.resize(1);
    tx.header = {1, 0, 1};
    tx.account_keys = {payer_authority, src_token_acc, dst_token_acc, programs::SPL_TOKEN_PROGRAM};
    tx.priority_fee_micro_lamports = prio_fee_micro;
    tx.compute_unit_limit = cu_limit;

    proto::CompiledInstruction ix;
    ix.program_id_index = 3;
    ix.accounts = {1, 2, 0}; // src, dst, authority
    ix.data.resize(9);
    ix.data[0] = 3; // SPL Transfer
    store_le64(ix.data.data() + 1, amount);
    tx.instructions.push_back(std::move(ix));
    return tx;
}

proto::Transaction ExecutionEngine::make_sbpf_call(const Pubkey& payer, const Pubkey& program_id,
                                                   std::span<const Pubkey> writable_accounts,
                                                   std::span<const std::uint8_t> ix_data,
                                                   std::uint64_t prio_fee_micro,
                                                   ComputeUnits cu_limit) {
    proto::Transaction tx;
    tx.signatures.resize(1);
    tx.header = {1, 0, 1}; // payer = writable signer; writable_accounts = writable; program_id = readonly!
    tx.account_keys.push_back(payer);
    proto::CompiledInstruction ix;
    for (std::size_t i = 0; i < writable_accounts.size(); ++i) {
        tx.account_keys.push_back(writable_accounts[i]);
        ix.accounts.push_back(static_cast<std::uint8_t>(i + 1));
    }
    ix.program_id_index = static_cast<std::uint8_t>(tx.account_keys.size());
    tx.account_keys.push_back(program_id);
    ix.data.assign(ix_data.begin(), ix_data.end());
    tx.instructions.push_back(std::move(ix));
    tx.priority_fee_micro_lamports = prio_fee_micro;
    tx.compute_unit_limit = cu_limit;
    return tx;
}

} // namespace solana::exec
