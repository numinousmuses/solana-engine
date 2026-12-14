// ============================================================================
// engines/execution/test_execution.cpp — SVM Execution, Rollback & CPI Tests
// ============================================================================

#include "execution_engine.hpp"
#include "test_macros.hpp"

#include <cstdio>
#include <cstring>
#include <vector>

using namespace solana;
using namespace solana::accounts;
using namespace solana::exec;

namespace {

Account make_spl_account(const Pubkey& mint, const Pubkey& owner, std::uint64_t amount) {
    Account a;
    a.lamports = 2'039'280; // Rent-exempt minimum
    a.owner    = programs::SPL_TOKEN_PROGRAM;
    a.data.resize(165, 0);
    std::memcpy(a.data.data() + 0,  mint.data(),  32);
    std::memcpy(a.data.data() + 32, owner.data(), 32);
    store_le64(a.data.data() + 64, amount);
    return a;
}

void test_system_and_failed_rollback() {
    AccountsDb db(32);
    ProgramCache cache;
    ExecutionEngine eng(db, cache);
    ForkId f = db.root_fork();

    Pubkey alice = Pubkey::from_u64(1);
    Pubkey bob   = Pubkey::from_u64(2);
    db.store(f, alice, Account{1'000'000, programs::SYSTEM_PROGRAM, false, 0, {}});
    db.store(f, bob,   Account{  500'000, programs::SYSTEM_PROGRAM, false, 0, {}});

    // Valid transfer of 200,000 lamports (fee = 5,000)
    auto tx1 = ExecutionEngine::make_system_transfer(alice, bob, 200'000);
    auto r1 = eng.execute_transaction(f, tx1);
    CHECK(r1.error == TxError::Ok);
    CHECK(r1.fee_charged == 5'000);
    CHECK(db.load_lamports(f, alice).value() == 795'000);
    CHECK(db.load_lamports(f, bob).value()   == 700'000);

    // Failed transfer (insufficient funds: tries to send 999,999):
    // Fee (5,000) MUST still be deducted from alice, while bob MUST stay 700,000!
    auto tx2 = ExecutionEngine::make_system_transfer(alice, bob, 999'999);
    auto r2 = eng.execute_transaction(f, tx2);
    CHECK(r2.error == TxError::InsufficientFunds);
    CHECK(r2.fee_committed);
    CHECK(db.load_lamports(f, alice).value() == 790'000);
    CHECK(db.load_lamports(f, bob).value()   == 700'000);
    std::printf("[PASS] test_system_and_failed_rollback\n");
}

void test_spl_token_transfer() {
    AccountsDb db(32);
    ProgramCache cache;
    ExecutionEngine eng(db, cache);
    ForkId f = db.root_fork();

    Pubkey mint  = Pubkey::from_u64(100);
    Pubkey alice = Pubkey::from_u64(101);
    Pubkey bob   = Pubkey::from_u64(102);
    Pubkey a_tok = Pubkey::from_u64(201);
    Pubkey b_tok = Pubkey::from_u64(202);

    db.store(f, alice, Account{1'000'000, programs::SYSTEM_PROGRAM, false, 0, {}});
    db.store(f, a_tok, make_spl_account(mint, alice, 50'000));
    db.store(f, b_tok, make_spl_account(mint, bob,   10'000));

    auto tx = ExecutionEngine::make_spl_token_transfer(alice, a_tok, b_tok, 15'000);
    auto r = eng.execute_transaction(f, tx);
    CHECK(r.error == TxError::Ok);

    auto a_after = db.load(f, a_tok).value();
    auto b_after = db.load(f, b_tok).value();
    CHECK(load_le64(a_after.data.data() + 64) == 35'000);
    CHECK(load_le64(b_after.data.data() + 64) == 25'000);
    std::printf("[PASS] test_spl_token_transfer\n");
}

void test_sbpf_amm_and_cpi() {
    AccountsDb db(32);
    ProgramCache cache;
    ExecutionEngine eng(db, cache);
    ForkId f = db.root_fork();

    // Deploy an sBPF AMM Swap program operating on account[0]'s 16-byte reserve data!
    // Input layout:
    //   [0..8]   num_accts (=1)
    //   [8..16]  acct0.lamports
    //   [16..24] acct0.data_len (=16)
    //   [24..32] acct0.data[0..8] = reserve_x
    //   [32..40] acct0.data[8..16] = reserve_y
    //   [40..48] ix_data_len (=8)
    //   [48..56] ix_data[0..8] = dx
    sbpf::ProgramBuilder amm;
    amm.ldxdw(2, 1, 24)    // r2 = x
       .ldxdw(3, 1, 32)    // r3 = y
       .ldxdw(4, 1, 48)    // r4 = dx
       .mul64_imm(4, 997)  // dx_fee
       .mov64_reg(5, 2)
       .mul64_imm(5, 1000)
       .add64_reg(5, 4)    // denom = x*1000 + dx_fee
       .mov64_reg(6, 4)
       .mul64_reg(6, 3)
       .div64_reg(6, 5)    // dy = (dx_fee * y) / denom
       .ldxdw(4, 1, 48)
       .add64_reg(2, 4)    // x' = x + dx
       .sub64_reg(3, 6)    // y' = y - dy
       .stxdw(1, 2, 24)
       .stxdw(1, 3, 32)
       .mov64_imm(0, 0)    // return 0 = success!
       .exit();

    Pubkey amm_prog = Pubkey::from_u64(500);
    CHECK(cache.deploy_program(amm_prog, amm.build(), sbpf::JitOptLevel::Optimized));

    Pubkey payer = Pubkey::from_u64(501);
    Pubkey pool  = Pubkey::from_u64(502);
    db.store(f, payer, Account{10'000'000, programs::SYSTEM_PROGRAM, false, 0, {}});
    Account pool_acc{1'000'000, amm_prog, false, 0, std::vector<std::uint8_t>(16, 0)};
    store_le64(pool_acc.data.data() + 0, 1'000'000'000ULL);
    store_le64(pool_acc.data.data() + 8, 1'000'000'000ULL);
    db.store(f, pool, pool_acc);

    std::uint8_t ix_data[8];
    store_le64(ix_data, 1'000'000ULL);
    Pubkey waccts[1] = {pool};
    auto tx = ExecutionEngine::make_sbpf_call(payer, amm_prog, waccts, ix_data);
    auto r = eng.execute_transaction(f, tx);
    CHECK(r.error == TxError::Ok);

    auto pool_after = db.load(f, pool).value();
    std::uint64_t x_after = load_le64(pool_after.data.data() + 0);
    std::uint64_t y_after = load_le64(pool_after.data.data() + 8);
    CHECK(x_after == 1'001'000'000ULL);
    CHECK(y_after <  1'000'000'000ULL && y_after > 999'000'000ULL);

    // Test Cross-Program Invocation (CPI): an sBPF program invokes SystemProgram::Transfer!
    // Tx accounts: [0]=payer (writable signer), [1]=recipient (writable), [2]=SystemProgram, [3]=cpi_prog
    // Inside sBPF: write cpi_accts={0, 1} to heap[0..2], write Transfer(77777) to heap[16..28],
    // invoke SOL_CPI(r1=2 (SystemProgram idx), r2=HEAP+0, r3=2, r4=HEAP+16, r5=12)!
    sbpf::ProgramBuilder cpi;
    cpi.lddw(6, sbpf::MM_HEAP_START)
       .emit(sbpf::op::ST_B_IMM, 6, 0, 0, 0)     // acct 0 (payer)
       .emit(sbpf::op::ST_B_IMM, 6, 0, 1, 1)     // acct 1 (recipient)
       .emit(sbpf::op::ST_W_IMM, 6, 0, 16, 2)    // SystemInstruction::Transfer = 2
       .emit(sbpf::op::ST_DW_IMM, 6, 0, 20, 77777)
       .mov64_imm(1, 2)                          // program_idx = 2 (SystemProgram)
       .lddw(2, sbpf::MM_HEAP_START)             // acct_indices_va
       .mov64_imm(3, 2)                          // num_accts = 2
       .lddw(4, sbpf::MM_HEAP_START + 16)        // ix_data_va
       .mov64_imm(5, 12)                         // ix_data_len = 12
       .syscall(sbpf::syscalls::SOL_CPI)         // r0 = 0 on success
       .exit();

    Pubkey cpi_prog = Pubkey::from_u64(600);
    Pubkey recip    = Pubkey::from_u64(601);
    CHECK(cache.deploy_program(cpi_prog, cpi.build(), sbpf::JitOptLevel::Optimized));
    db.store(f, recip, Account{100'000, programs::SYSTEM_PROGRAM, false, 0, {}});

    proto::Transaction cpi_tx;
    cpi_tx.signatures.resize(1);
    cpi_tx.header = {1, 0, 2}; // [0]=payer (WS), [1]=recip (W), [2]=Sys (R), [3]=cpi_prog (R)
    cpi_tx.account_keys = {payer, recip, programs::SYSTEM_PROGRAM, cpi_prog};
    cpi_tx.instructions.push_back({3, {}, {}});

    Lamports payer_before = db.load_lamports(f, payer).value();
    auto r_cpi = eng.execute_transaction(f, cpi_tx);
    CHECK(r_cpi.error == TxError::Ok);
    CHECK(db.load_lamports(f, recip).value() == 177'777);
    CHECK(db.load_lamports(f, payer).value() == payer_before - 5'000 - 77'777);
    std::printf("[PASS] test_sbpf_amm_and_cpi (ARM64 JIT AMM swap + live SOL_CPI into SystemProgram)\n");
}

void test_parallel_batch_equivalence() {
    AccountsDb db_seq(64), db_par(64);
    ProgramCache cache;
    ExecutionEngine eng_seq(db_seq, cache);
    ExecutionEngine eng_par(db_par, cache);
    ForkId fs = db_seq.root_fork();
    ForkId fp = db_par.root_fork();

    constexpr std::size_t N_ACC = 512;
    std::vector<Pubkey> pks(N_ACC);
    for (std::size_t i = 0; i < N_ACC; ++i) {
        pks[i] = Pubkey::from_u64(i + 1);
        Account a{10'000'000'000ULL, programs::SYSTEM_PROGRAM, false, 0, {}};
        db_seq.store(fs, pks[i], a);
        db_par.store(fp, pks[i], a);
    }

    std::vector<proto::Transaction> txs;
    txs.reserve(2000);
    for (std::size_t i = 0; i < 2000; ++i) {
        std::size_t a = (i * 17) % N_ACC;
        std::size_t b = (i * 31 + 7) % N_ACC;
        if (a == b) b = (b + 1) % N_ACC;
        txs.push_back(ExecutionEngine::make_system_transfer(pks[a], pks[b], 1000 + i));
    }

    for (const auto& tx : txs) {
        auto r = eng_seq.execute_transaction(fs, tx);
        CHECK(r.error == TxError::Ok);
    }
    sched::ReplayScheduler scheduler;
    auto par_res = eng_par.execute_batch_parallel(fp, txs, scheduler);
    for (const auto& r : par_res) CHECK(r.error == TxError::Ok);

    // Exact accounts delta hash MUST match bit-for-bit!
    CHECK(db_seq.compute_delta_hash(fs, pks) == db_par.compute_delta_hash(fp, pks));
    std::printf("[PASS] test_parallel_batch_equivalence (2,000 contended txs: bit-exact delta hash)\n");
}

} // namespace

int main() {
    test_system_and_failed_rollback();
    test_spl_token_transfer();
    test_sbpf_amm_and_cpi();
    test_parallel_batch_equivalence();
    std::printf("ALL Execution Engine tests PASSED!\n");
    return 0;
}
