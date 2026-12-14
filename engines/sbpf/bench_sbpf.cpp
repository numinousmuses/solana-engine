// ============================================================================
// engines/sbpf/bench_sbpf.cpp — sBPF VM & ARM64 Optimizing JIT Benchmarks
// ============================================================================
// Measures 4 realistic Solana smart-contract workloads across:
//   1. Computed-goto Interpreter (Firedancer-style C++ interpreter baseline)
//   2. Baseline ARM64 JIT (per-insn CU check, template lowering)
//   3. Optimizing ARM64 JIT (basic-block CU coalescing + strength reduction + CBZ)
// Plus JIT compilation latency (µs) and machine-code density!
// ============================================================================

#include "bench_harness.hpp"
#include "sbpf_jit_arm64.hpp"
#include "sbpf_vm.hpp"

#include <cstdio>
#include <cstring>
#include <vector>

using namespace solana;
using namespace solana::sbpf;

namespace {

// Workload 1: Compute-intensive ALU loop (10,000 iterations = 80,004 sBPF insns)
// Mirrors `baselines/sbpf/benches/vm_execution.rs` tight loop benchmark!
std::vector<Insn> make_alu_loop(std::int32_t iters) {
    ProgramBuilder pb;
    pb.mov64_imm(0, 1)
      .mov64_imm(2, 3)
      .mov64_imm(3, iters);
    std::size_t loop = pb.pc();
    std::size_t j_done = pb.pc();
    pb.jeq_imm(3, 0, 0)
      .add64_reg(0, 2)
      .mul64_imm(2, 4)    // power-of-2 mul -> LSL in Opt JIT!
      .xor64_reg(2, 0)
      .rsh64_imm(2, 1)
      .add64_imm(2, 7)
      .sub64_imm(3, 1);
    std::size_t j_back = pb.pc();
    pb.ja(0);
    std::size_t done = pb.pc();
    pb.exit();
    pb.patch_off(j_done, done);
    pb.patch_off(j_back, loop);
    return pb.build();
}

// Workload 2: Constant-Product AMM Swap loop (1,000 swaps inside guest memory!)
// Models realistic Solana DeFi (Raydium/Orca) integer math + account reads/writes.
std::vector<Insn> make_amm_swap_batch(std::int32_t swaps) {
    ProgramBuilder pb;
    // input[0]=reserve_x, input[8]=reserve_y, input[16]=amount_in
    pb.mov64_imm(7, swaps);
    std::size_t loop = pb.pc();
    std::size_t j_done = pb.pc();
    pb.jeq_imm(7, 0, 0)
      .ldxdw(2, 1, 0)     // x = reserve_x
      .ldxdw(3, 1, 8)     // y = reserve_y
      .ldxdw(4, 1, 16)    // dx = amount_in
      .mul64_imm(4, 997)  // dx_fee = dx * 997
      .mul64_imm(5, 1000) // (recomputed below)
      .mov64_reg(5, 2)
      .mul64_imm(5, 1000) // x * 1000
      .add64_reg(5, 4)    // denom = x*1000 + dx_fee
      .mov64_reg(6, 4)
      .mul64_reg(6, 3)    // num = dx_fee * y
      .div64_reg(6, 5)    // dy = num / denom
      .ldxdw(4, 1, 16)
      .add64_reg(2, 4)    // x' = x + dx
      .sub64_reg(3, 6)    // y' = y - dy
      .stxdw(1, 2, 0)
      .stxdw(1, 3, 8)
      .add64_reg(0, 6)    // accumulate total dy
      .sub64_imm(7, 1);
    std::size_t j_back = pb.pc();
    pb.ja(0);
    std::size_t done = pb.pc();
    pb.exit();
    pb.patch_off(j_done, done);
    pb.patch_off(j_back, loop);
    return pb.build();
}

// Workload 3: Memory-intensive Bubble/Insertion Scan over 256 u64 elements on Heap
std::vector<Insn> make_heap_checksum(std::int32_t passes) {
    ProgramBuilder pb;
    pb.mov64_imm(0, 0)
      .mov64_imm(6, passes);
    std::size_t outer = pb.pc();
    std::size_t j_outer_done = pb.pc();
    pb.jeq_imm(6, 0, 0)
      .lddw(2, MM_HEAP_START)
      .mov64_imm(3, 256);
    std::size_t inner = pb.pc();
    std::size_t j_inner_done = pb.pc();
    pb.jeq_imm(3, 0, 0)
      .ldxdw(4, 2, 0)
      .add64_reg(0, 4)
      .add64_imm(4, 1)
      .stxdw(2, 4, 0)
      .add64_imm(2, 8)
      .sub64_imm(3, 1);
    std::size_t j_inner_back = pb.pc();
    pb.ja(0);
    std::size_t inner_done = pb.pc();
    pb.sub64_imm(6, 1);
    std::size_t j_outer_back = pb.pc();
    pb.ja(0);
    std::size_t outer_done = pb.pc();
    pb.exit();

    pb.patch_off(j_outer_done, outer_done);
    pb.patch_off(j_inner_done, inner_done);
    pb.patch_off(j_inner_back, inner);
    pb.patch_off(j_outer_back, outer);
    return pb.build();
}

// Workload 4: VM + Syscall (100 × SOL_SHA256 over 64-byte guest buffer)
std::vector<Insn> make_syscall_sha256_loop(std::int32_t iters) {
    ProgramBuilder pb;
    pb.mov64_imm(6, iters);
    std::size_t loop = pb.pc();
    std::size_t j_done = pb.pc();
    pb.jeq_imm(6, 0, 0)
      .lddw(1, MM_INPUT_START)
      .mov64_imm(2, 64)
      .lddw(3, MM_HEAP_START)
      .syscall(syscalls::SOL_SHA256)
      .sub64_imm(6, 1);
    std::size_t j_back = pb.pc();
    pb.ja(0);
    std::size_t done = pb.pc();
    pb.lddw(4, MM_HEAP_START)
      .ldxdw(0, 4, 0)
      .exit();
    pb.patch_off(j_done, done);
    pb.patch_off(j_back, loop);
    return pb.build();
}

} // namespace

int main() {
    std::vector<bench::BenchStats> results;
    SyscallRegistry sc;

    std::vector<std::uint8_t> rodata(4096, 0);
    std::vector<std::uint8_t> stack(MAX_CALL_DEPTH * STACK_FRAME_SIZE, 0);
    std::vector<std::uint8_t> heap(32768, 0);
    std::vector<std::uint8_t> input(4096, 0);
    MemoryTable mem{};
    mem.regions[1] = {rodata.data(), rodata.size(), 0, 0};
    mem.regions[2] = {stack.data(),  stack.size(),  1, 0};
    mem.regions[3] = {heap.data(),   heap.size(),   1, 0};
    mem.regions[4] = {input.data(),  input.size(),  1, 0};

    std::printf("=== solana-engine: sBPF VM & Native ARM64 Optimizing JIT Benchmarks ===\n");

    auto bench_workload = [&](const std::string& label,
                              const std::vector<Insn>& code,
                              bool init_amm) {
        auto vr = verify_program(code);
        const auto& vp = *vr.program;
        auto jit_base = JitProgram::compile(vp, JitOptLevel::Baseline);
        auto jit_opt  = JitProgram::compile(vp, JitOptLevel::Optimized);

        auto prep = [&]() {
            if (init_amm) {
                store_le64(input.data() + 0,  100'000'000'000ULL);
                store_le64(input.data() + 8,  100'000'000'000ULL);
                store_le64(input.data() + 16,      10'000'000ULL);
            }
        };

        prep();
        auto probe = execute_interpreter(vp, mem, sc, 10'000'000);
        const double insns = static_cast<double>(probe.instructions_executed);

        auto st_interp = bench::run_bench(
            label + " [Interp]", 2, 11, insns,
            [&] { prep(); auto r = execute_interpreter(vp, mem, sc, 10'000'000); bench::do_not_optimize(r.return_value); },
            0.0, "insns/s");
        bench::print_stats(st_interp);
        results.push_back(st_interp);

        auto st_base = bench::run_bench(
            label + " [JIT-Base]", 2, 11, insns,
            [&] { prep(); auto r = jit_base.execute(mem, sc, 10'000'000); bench::do_not_optimize(r.return_value); },
            0.0, "insns/s");
        bench::print_stats(st_base);
        results.push_back(st_base);

        auto st_opt = bench::run_bench(
            label + " [JIT-Opt]", 2, 11, insns,
            [&] { prep(); auto r = jit_opt.execute(mem, sc, 10'000'000); bench::do_not_optimize(r.return_value); },
            0.0, "insns/s");
        bench::print_stats(st_opt);
        results.push_back(st_opt);

        std::printf("  -> Speedup (Opt vs Interp): %.2fx | (Opt vs Base JIT): %.2fx | code=%zu B (vs %zu B base)\n",
                    st_interp.median_ns / st_opt.median_ns,
                    st_base.median_ns   / st_opt.median_ns,
                    jit_opt.machine_code_bytes(), jit_base.machine_code_bytes());
    };

    bench_workload("ALU-Loop-10k",  make_alu_loop(10'000),          false);
    bench_workload("AMM-Swap-1k",   make_amm_swap_batch(1'000),     true);
    bench_workload("Heap-Scan-256", make_heap_checksum(20),         false);
    bench_workload("Syscall-SHA256",make_syscall_sha256_loop(100),  false);

    // Also measure JIT compilation latency on a 1,000-instruction program!
    {
        ProgramBuilder big;
        big.mov64_imm(0, 1);
        for (int i = 0; i < 998; ++i) big.add64_imm(0, (i & 15) + 1);
        big.exit();
        auto vr = verify_program(big.build());
        auto st_comp = bench::run_bench(
            "JIT-Opt compile (1000 sBPF insns)", 2, 11, 1000.0,
            [&] {
                auto jp = JitProgram::compile(*vr.program, JitOptLevel::Optimized);
                bench::do_not_optimize(jp.machine_code_bytes());
            },
            0.0, "insns/s");
        bench::print_stats(st_comp);
        results.push_back(st_comp);
    }

    bench::write_json("results/bench_sbpf.json", results);
    return 0;
}
