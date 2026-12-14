// ============================================================================
// engines/sbpf/test_sbpf.cpp — Differential Verification: Interp vs Baseline vs Opt JIT
// ============================================================================
// Every test executes the EXACT SAME bytecode program on:
//   1. Computed-goto Interpreter (oracle)
//   2. Baseline ARM64 JIT
//   3. Optimizing ARM64 JIT (basic-block CU coalescing + strength reduction + CBZ)
// and asserts BIT-EXACT equality of error code, return value, CU remaining
// (on non-trapping paths), and mutated guest memory!
// ============================================================================

#include "cryptography/sha256.hpp"
#include "sbpf_jit_arm64.hpp"
#include "sbpf_vm.hpp"
#include "test_macros.hpp"

#include <array>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace solana;
using namespace solana::sbpf;

namespace {

struct TestMem {
    std::vector<std::uint8_t> rodata;
    std::vector<std::uint8_t> stack;
    std::vector<std::uint8_t> heap;
    std::vector<std::uint8_t> input;
    MemoryTable table{};

    TestMem(std::size_t input_sz = 4096)
        : rodata(4096, 0xAB),
          stack(MAX_CALL_DEPTH * STACK_FRAME_SIZE, 0),
          heap(32768, 0),
          input(input_sz, 0) {
        table.regions[1] = {rodata.data(), rodata.size(), 0, 0}; // Read-only!
        table.regions[2] = {stack.data(),  stack.size(),  1, 0};
        table.regions[3] = {heap.data(),   heap.size(),   1, 0};
        table.regions[4] = {input.data(),  input.size(),  1, 0};
    }
};

void run_differential(const std::vector<Insn>& code,
                      std::span<const std::uint8_t> initial_input,
                      std::uint64_t cu_budget,
                      VmError expected_err = VmError::Ok,
                      std::uint64_t expected_ret = 0,
                      bool check_exact_ret = false) {
    auto vr = verify_program(code);
    CHECK(vr.ok());
    const VerifiedProgram& vp = *vr.program;

    SyscallRegistry sc;
    JitProgram jit_base = JitProgram::compile(vp, JitOptLevel::Baseline);
    JitProgram jit_opt  = JitProgram::compile(vp, JitOptLevel::Optimized);
    CHECK(jit_base.valid());
    CHECK(jit_opt.valid());

    TestMem m_interp(std::max<std::size_t>(initial_input.size(), 4096));
    TestMem m_base(std::max<std::size_t>(initial_input.size(), 4096));
    TestMem m_opt(std::max<std::size_t>(initial_input.size(), 4096));
    if (!initial_input.empty()) {
        std::memcpy(m_interp.input.data(), initial_input.data(), initial_input.size());
        std::memcpy(m_base.input.data(),   initial_input.data(), initial_input.size());
        std::memcpy(m_opt.input.data(),    initial_input.data(), initial_input.size());
    }

    VmResult r_interp = execute_interpreter(vp, m_interp.table, sc, cu_budget);
    VmResult r_base   = jit_base.execute(m_base.table, sc, cu_budget);
    VmResult r_opt    = jit_opt.execute(m_opt.table, sc, cu_budget);

    CHECK(r_interp.error == expected_err);
    CHECK(r_base.error   == r_interp.error);
    CHECK(r_opt.error    == r_interp.error);

    if (expected_err == VmError::Ok) {
        CHECK(r_base.return_value == r_interp.return_value);
        CHECK(r_opt.return_value  == r_interp.return_value);
        CHECK(r_base.cu_remaining == r_interp.cu_remaining);
        CHECK(r_opt.cu_remaining  == r_interp.cu_remaining);
        if (check_exact_ret) {
            CHECK(r_interp.return_value == expected_ret);
        }
        CHECK(m_interp.input == m_base.input);
        CHECK(m_interp.input == m_opt.input);
        CHECK(m_interp.heap  == m_base.heap);
        CHECK(m_interp.heap  == m_opt.heap);
    }
}

void test_verifier_rejections() {
    // Empty program
    CHECK(verify_program({}).error == VerifyError::EmptyProgram);

    // Write to frame pointer r10
    {
        ProgramBuilder pb;
        pb.mov64_imm(10, 42).exit();
        CHECK(verify_program(pb.build()).error == VerifyError::WriteToFramePointer);
    }
    // Division by immediate 0
    {
        ProgramBuilder pb;
        pb.div64_imm(0, 0).exit();
        CHECK(verify_program(pb.build()).error == VerifyError::DivisionByZeroImmediate);
    }
    // Jump into 2nd slot of LDDW
    {
        ProgramBuilder pb;
        pb.ja(1);                    // pc 0 -> jumps to pc 2 (2nd slot of LDDW!)
        pb.lddw(0, 0x112233445566ULL); // pc 1..2
        pb.exit();
        CHECK(verify_program(pb.build()).error == VerifyError::JumpIntoLddwSecondSlot);
    }
    // Jump out of bounds
    {
        ProgramBuilder pb;
        pb.ja(50).exit();
        CHECK(verify_program(pb.build()).error == VerifyError::JumpOutOfBounds);
    }
    // Missing final EXIT/JA
    {
        ProgramBuilder pb;
        pb.mov64_imm(0, 1);
        CHECK(verify_program(pb.build()).error == VerifyError::NoFinalExitOrJump);
    }
    std::printf("[PASS] test_verifier_rejections\n");
}

void test_alu_and_strength_reduction() {
    ProgramBuilder pb;
    pb.mov64_imm(0, 17)
      .add64_imm(0, 0)         // NOP in Opt JIT
      .add64_imm(0, 25)        // 42
      .mul64_imm(0, 8)         // strength-reduced to LSL #3 -> 336
      .div64_imm(0, 4)         // strength-reduced to LSR #2 -> 84
      .mod64_imm(0, 16)        // strength-reduced to AND #15 -> 4
      .mov64_imm(2, 100)
      .sub64_reg(2, 0)         // 96
      .mul64_imm(2, 3)         // 288
      .div64_imm(2, 7)         // 41
      .mov64_imm(3, 5)
      .xor64_reg(2, 3)         // 41 ^ 5 = 44
      .lddw(4, 0x0102030405060708ULL)
      .emit(op::BE, 4, 0, 0, 64) // bswap64 -> 0x0807060504030201
      .emit(op::ADD32_IMM, 4, 0, 0, 1) // 32-bit zero-extending add! -> 0x04030202
      .add64_reg(4, 2)         // + 44
      .mov64_reg(0, 4)
      .exit();

    run_differential(pb.build(), {}, 1000, VmError::Ok, 0x04030202ULL + 44ULL, true);
    std::printf("[PASS] test_alu_and_strength_reduction\n");
}

void test_loops_and_branches() {
    // Iterative Fibonacci(30) = 832040
    ProgramBuilder pb;
    pb.mov64_imm(0, 0)  // a = 0
      .mov64_imm(2, 1)  // b = 1
      .mov64_imm(3, 30); // n = 30
    std::size_t loop = pb.pc();
    std::size_t j_done = pb.pc();
    pb.jeq_imm(3, 0, 0) // CBZ in Opt JIT!
      .mov64_reg(4, 0)
      .add64_reg(4, 2)
      .mov64_reg(0, 2)
      .mov64_reg(2, 4)
      .sub64_imm(3, 1);
    std::size_t j_back = pb.pc();
    pb.ja(0);
    std::size_t done = pb.pc();
    pb.exit();

    pb.patch_off(j_done, done);
    pb.patch_off(j_back, loop);

    run_differential(pb.build(), {}, 10'000, VmError::Ok, 832040ULL, true);

    // Also test exact CU exhaustion!
    run_differential(pb.build(), {}, 50, VmError::ComputeUnitsExceeded);
    std::printf("[PASS] test_loops_and_branches (Fibonacci + CU exhaustion)\n");
}

void test_memory_and_spl_transfer() {
    // Simulated SPL Token Transfer program operating on MM_INPUT_START:
    //   input[0..8]   = source balance (u64)
    //   input[8..16]  = dest balance   (u64)
    //   input[16..24] = transfer amount (u64)
    // Checks source >= amount; debits source, credits dest, returns new dest balance!
    ProgramBuilder pb;
    pb.ldxdw(2, 1, 0)   // r2 = src_bal
      .ldxdw(3, 1, 8)   // r3 = dst_bal
      .ldxdw(4, 1, 16); // r4 = amount
    std::size_t j_insuff = pb.pc();
    pb.jlt_reg(2, 4, 0) // if src_bal < amount -> fail (return 1)
      .sub64_reg(2, 4)
      .add64_reg(3, 4)
      .stxdw(1, 2, 0)
      .stxdw(1, 3, 8)
      .mov64_reg(0, 3)
      .exit();
    std::size_t fail = pb.pc();
    pb.mov64_imm(0, 1).exit();
    pb.patch_off(j_insuff, fail);

    std::vector<std::uint8_t> inp(24, 0);
    store_le64(inp.data() + 0,  1'000'000ULL);
    store_le64(inp.data() + 8,    250'000ULL);
    store_le64(inp.data() + 16,   400'000ULL);

    run_differential(pb.build(), inp, 1000, VmError::Ok, 650'000ULL, true);

    // Test out-of-bounds memory trap + read-only region write trap!
    {
        ProgramBuilder oob;
        oob.lddw(2, MM_RODATA_START + MM_REGION_SIZE) // region 1 = rodata (read-only!)
           .stxdw(2, 0, 0)                            // write to rodata -> AccessViolation!
           .exit();
        run_differential(oob.build(), {}, 1000, VmError::AccessViolation);
    }
    {
        ProgramBuilder div0;
        div0.mov64_imm(0, 100).mov64_imm(2, 0).div64_reg(0, 2).exit();
        run_differential(div0.build(), {}, 1000, VmError::DivideByZero);
    }
    std::printf("[PASS] test_memory_and_spl_transfer (+ OOB/RO/Div0 traps)\n");
}

void test_recursive_internal_calls_and_syscalls() {
    // Recursive Fibonacci(12) = 144 testing callee-saved r6..r9 + stack frames!
    // main: r1 = 12; call fib; exit
    // fib(r1): if r1 <= 1 return r1; save r6 = r1; r1 = r6-1; call fib; r7 = r0;
    //          r1 = r6-2; call fib; r0 += r7; exit
    ProgramBuilder pb;
    pb.mov64_imm(1, 12)
      .call_internal(1) // pc 1 -> pc 3 (fib)
      .exit();          // pc 2

    // pc 3: fib(r1)
    std::size_t fib_pc = pb.pc();
    CHECK(fib_pc == 3);
    std::size_t j_base = pb.pc();
    pb.jgt_imm(1, 1, 0) // if r1 > 1 -> recurse
      .mov64_reg(0, 1)
      .exit();
    std::size_t recurse = pb.pc();
    pb.mov64_reg(6, 1)  // callee-saved r6 = n
      .sub64_imm(1, 1);
    std::size_t c1 = pb.pc();
    pb.call_internal(static_cast<std::int32_t>(fib_pc) - static_cast<std::int32_t>(c1) - 1)
      .mov64_reg(7, 0)  // callee-saved r7 = fib(n-1)
      .mov64_reg(1, 6)
      .sub64_imm(1, 2);
    std::size_t c2 = pb.pc();
    pb.call_internal(static_cast<std::int32_t>(fib_pc) - static_cast<std::int32_t>(c2) - 1)
      .add64_reg(0, 7)
      .exit();
    pb.patch_off(j_base, recurse);

    run_differential(pb.build(), {}, 100'000, VmError::Ok, 144ULL, true);

    // Test SOL_SHA256 syscall from inside sBPF (hashes input[0..32] -> heap[0..32], returns first u64!)
    {
        ProgramBuilder sp;
        sp.mov64_imm(2, 32)              // r2 = len = 32 (r1 is already MM_INPUT_START)
          .lddw(3, MM_HEAP_START)        // r3 = dst = MM_HEAP_START
          .syscall(syscalls::SOL_SHA256) // r0 = 0
          .lddw(4, MM_HEAP_START)
          .ldxdw(0, 4, 0)                // return first 8 bytes of SHA256 digest!
          .exit();

        std::vector<std::uint8_t> msg(32, 0x42);
        Hash expected_h = crypto::Sha256::hash(msg.data(), 32);
        std::uint64_t expected_w0 = load_le64(expected_h.data());
        run_differential(sp.build(), msg, 1000, VmError::Ok, expected_w0, true);
    }
    std::printf("[PASS] test_recursive_internal_calls_and_syscalls\n");
}

} // namespace

int main() {
    test_verifier_rejections();
    test_alu_and_strength_reduction();
    test_loops_and_branches();
    test_memory_and_spl_transfer();
    test_recursive_internal_calls_and_syscalls();
    std::printf("ALL sBPF VM & ARM64 JIT differential tests PASSED!\n");
    return 0;
}
