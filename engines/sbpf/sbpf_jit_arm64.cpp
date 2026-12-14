// ============================================================================
// engines/sbpf/sbpf_jit_arm64.cpp — Native ARM64 Optimizing sBPF JIT Compiler
// ============================================================================
// TEACHING NOTE (How a Real JIT Compiler Works From Scratch):
//   1. We allocate an executable memory region (`mmap(..., MAP_JIT)` on Apple
//      Silicon, toggling `pthread_jit_write_protect_np(0)` while emitting code
//      and `pthread_jit_write_protect_np(1)` + `sys_icache_invalidate` before
//      executing).
//   2. We translate verified sBPF instructions into raw 32-bit AArch64 words
//      with a two-phase patcher:
//        Phase A: Emit prologue + every basic block, recording `pc_to_offset[pc]`
//                 and queuing forward branches in `Fixup` records.
//        Phase B: Emit shared epilogue & trap stubs (out-of-CU, div0, OOB,
//                 call-depth, syscall trampoline), then resolve every `Fixup`
//                 with exact signed PC-relative displacements.
//   3. Register allocation is 100% SPILL-FREE:
//        sBPF r0..r9  -> ARM64 x19..x28 (callee-saved across C++ syscalls!)
//        sBPF r10     -> ARM64 x15      (stack frame pointer)
//        cu_remaining -> ARM64 x14      (live hardware register!)
//        JitContext*  -> ARM64 x13      (pointer to MemoryTable & syscall ABI)
//        Scratch regs -> ARM64 x9..x12
// ============================================================================

#include "sbpf_jit_arm64.hpp"
#include "sbpf_ssa_opt.hpp"

#include <bit>
#include <cassert>
#include <cstring>
#include <sys/mman.h>
#include <vector>

#if defined(__APPLE__)
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#endif

namespace solana::sbpf {

#if defined(__aarch64__) || defined(__arm64__)

namespace {

// ----------------------------------------------------------------------------
// Shared C++ <-> ARM64 JIT Execution Context (exact byte offsets pinned!)
// ----------------------------------------------------------------------------
struct JitCallFrame {
    std::uint64_t r6, r7, r8, r9;
    std::uint64_t r10;
    std::uint64_t lr; // Native ARM64 return address (X30)!
};
static_assert(sizeof(JitCallFrame) == 48);

struct JitContext {
    MemoryTable*           mem;            // offset 0
    const SyscallRegistry* syscalls;       // offset 8
    void*                  user_data;      // offset 16
    void*                  syscall_helper; // offset 24 (C++ trampoline fn ptr)
    std::uint64_t          cu_remaining;   // offset 32
    std::uint64_t          error;          // offset 40 (VmError as u64)
    std::uint64_t          return_value;   // offset 48
    JitCallFrame*          frames;         // offset 56
    std::uint64_t          call_depth;     // offset 64
};

static_assert(offsetof(JitContext, mem) == 0);
static_assert(offsetof(JitContext, syscall_helper) == 24);
static_assert(offsetof(JitContext, cu_remaining) == 32);
static_assert(offsetof(JitContext, error) == 40);
static_assert(offsetof(JitContext, return_value) == 48);
static_assert(offsetof(JitContext, frames) == 56);
static_assert(offsetof(JitContext, call_depth) == 64);

// C++ syscall dispatcher invoked by the JIT's syscall trampoline.
// Returns r0 in x0; updates ctx->cu_remaining and ctx->error.
extern "C" std::uint64_t jit_dispatch_syscall(JitContext* ctx,
                                              std::uint32_t syscall_id,
                                              std::uint64_t r1, std::uint64_t r2,
                                              std::uint64_t r3, std::uint64_t r4,
                                              std::uint64_t r5) noexcept {
    auto fn = ctx->syscalls->lookup(syscall_id);
    if (!fn) [[unlikely]] {
        ctx->error = static_cast<std::uint64_t>(VmError::UnknownSyscall);
        return 0;
    }
    SyscallContext sctx{ctx->mem, ctx->cu_remaining, ctx->user_data};
    VmError err = VmError::Ok;
    std::uint64_t ret = fn(sctx, r1, r2, r3, r4, r5, err);
    ctx->cu_remaining = sctx.cu_remaining;
    ctx->error = static_cast<std::uint64_t>(err);
    return ret;
}

// ----------------------------------------------------------------------------
// Minimal, Crystal-Clear AArch64 Machine Code Assembler
// ----------------------------------------------------------------------------
enum Cond : std::uint32_t {
    EQ = 0x0, NE = 0x1, CS = 0x2, CC = 0x3, // CS = HS (unsigned >=), CC = LO (unsigned <)
    MI = 0x4, PL = 0x5, HI = 0x8, LS = 0x9, // HI = unsigned >, LS = unsigned <=
    GE = 0xA, LT = 0xB, GT = 0xC, LE = 0xD, // Signed comparisons
};

constexpr std::uint32_t X0  = 0,  X1  = 1,  X2  = 2,  X3  = 3;
constexpr std::uint32_t X4  = 4,  X5  = 5,  X6  = 6;
constexpr std::uint32_t X9  = 9,  X10 = 10, X11 = 11, X12 = 12;
constexpr std::uint32_t X13 = 13; // JitContext*
constexpr std::uint32_t X14 = 14; // cu_remaining
constexpr std::uint32_t X15 = 15; // sBPF r10 (frame pointer)
constexpr std::uint32_t X16 = 16; // SSA cached validated host base pointer!
constexpr std::uint32_t X29 = 29, X30 = 30, XZR = 31, SP = 31;

// Map sBPF guest register [0..10] -> dedicated ARM64 register (0 spills!)
constexpr std::uint32_t sbpf_reg(std::uint8_t r) noexcept {
    return (r == 10) ? X15 : static_cast<std::uint32_t>(19 + r);
}

class Arm64Asm {
public:
    std::vector<std::uint32_t> code;

    std::size_t pos() const noexcept { return code.size(); }
    void emit(std::uint32_t insn) { code.push_back(insn); }

    // Materialize any 64-bit constant cleanly in 1..4 instructions (MOVZ/MOVN + MOVK).
    void mov_imm64(std::uint32_t rd, std::uint64_t val) {
        if (val == 0) {
            emit(0xD2800000U | rd); // MOVZ Xd, #0
            return;
        }
        // Check if MOVN is shorter (common for small negative 64-bit immediates like -1!)
        std::uint64_t inv = ~val;
        int z_chunks = 0, n_chunks = 0;
        for (int i = 0; i < 4; ++i) {
            if (((val >> (16 * i)) & 0xFFFFU) != 0) ++z_chunks;
            if (((inv >> (16 * i)) & 0xFFFFU) != 0) ++n_chunks;
        }
        if (n_chunks < z_chunks) {
            bool first = true;
            for (std::uint32_t hw = 0; hw < 4; ++hw) {
                std::uint32_t chunk = static_cast<std::uint32_t>((val >> (16 * hw)) & 0xFFFFU);
                if (chunk != 0xFFFFU || (hw == 3 && first)) {
                    if (first) {
                        std::uint32_t nchunk = (~chunk) & 0xFFFFU;
                        emit(0x92800000U | (hw << 21) | (nchunk << 5) | rd); // MOVN
                        first = false;
                    } else {
                        emit(0xF2800000U | (hw << 21) | (chunk << 5) | rd);  // MOVK
                    }
                }
            }
            return;
        }
        bool first = true;
        for (std::uint32_t hw = 0; hw < 4; ++hw) {
            std::uint32_t chunk = static_cast<std::uint32_t>((val >> (16 * hw)) & 0xFFFFU);
            if (chunk != 0) {
                if (first) {
                    emit(0xD2800000U | (hw << 21) | (chunk << 5) | rd); // MOVZ
                    first = false;
                } else {
                    emit(0xF2800000U | (hw << 21) | (chunk << 5) | rd); // MOVK
                }
            }
        }
    }

    // Moves
    void mov64(std::uint32_t rd, std::uint32_t rm) { emit(0xAA0003E0U | (rm << 16) | rd); }
    void mov32(std::uint32_t rd, std::uint32_t rm) { emit(0x2A0003E0U | (rm << 16) | rd); } // zero-extends!

    // Arithmetic (64-bit & 32-bit)
    void add64_imm(std::uint32_t rd, std::uint32_t rn, std::uint32_t imm12) { emit(0x91000000U | ((imm12 & 0xFFFU) << 10) | (rn << 5) | rd); }
    void sub64_imm(std::uint32_t rd, std::uint32_t rn, std::uint32_t imm12) { emit(0xD1000000U | ((imm12 & 0xFFFU) << 10) | (rn << 5) | rd); }
    void subs64_imm(std::uint32_t rd, std::uint32_t rn, std::uint32_t imm12){ emit(0xF1000000U | ((imm12 & 0xFFFU) << 10) | (rn << 5) | rd); }
    void add64(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) { emit(0x8B000000U | (rm << 16) | (rn << 5) | rd); }
    void sub64(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) { emit(0xCB000000U | (rm << 16) | (rn << 5) | rd); }
    void subs64(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm){ emit(0xEB000000U | (rm << 16) | (rn << 5) | rd); }
    void mul64(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) { emit(0x9B007C00U | (rm << 16) | (rn << 5) | rd); }
    void msub64(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm, std::uint32_t ra) {
        emit(0x9B008000U | (rm << 16) | (ra << 10) | (rn << 5) | rd);
    }
    void udiv64(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm){ emit(0x9AC00800U | (rm << 16) | (rn << 5) | rd); }
    void sdiv64(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm){ emit(0x9AC00C00U | (rm << 16) | (rn << 5) | rd); }
    void and64(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) { emit(0x8A000000U | (rm << 16) | (rn << 5) | rd); }
    void orr64(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) { emit(0xAA000000U | (rm << 16) | (rn << 5) | rd); }
    void eor64(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) { emit(0xCA000000U | (rm << 16) | (rn << 5) | rd); }
    void lslv64(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm){ emit(0x9AC02000U | (rm << 16) | (rn << 5) | rd); }
    void lsrv64(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm){ emit(0x9AC02400U | (rm << 16) | (rn << 5) | rd); }
    void asrv64(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm){ emit(0x9AC02800U | (rm << 16) | (rn << 5) | rd); }
    void lsl64_imm(std::uint32_t rd, std::uint32_t rn, std::uint32_t sh) {
        sh &= 63U;
        if (sh == 0) { if (rd != rn) mov64(rd, rn); return; }
        std::uint32_t immr = (64U - sh) & 63U;
        std::uint32_t imms = 63U - sh;
        emit(0xD3400000U | (immr << 16) | (imms << 10) | (rn << 5) | rd);
    }
    void lsr64_imm(std::uint32_t rd, std::uint32_t rn, std::uint32_t sh) {
        sh &= 63U;
        if (sh == 0) { if (rd != rn) mov64(rd, rn); return; }
        emit(0xD340FC00U | (sh << 16) | (rn << 5) | rd);
    }
    void asr64_imm(std::uint32_t rd, std::uint32_t rn, std::uint32_t sh) {
        sh &= 63U;
        if (sh == 0) { if (rd != rn) mov64(rd, rn); return; }
        emit(0x9340FC00U | (sh << 16) | (rn << 5) | rd);
    }

    // 32-bit ALU (ARM64 automatically zero-extends Wd into upper 32 bits of Xd!)
    void add32(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) { emit(0x0B000000U | (rm << 16) | (rn << 5) | rd); }
    void sub32(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) { emit(0x4B000000U | (rm << 16) | (rn << 5) | rd); }
    void mul32(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) { emit(0x1B007C00U | (rm << 16) | (rn << 5) | rd); }
    void msub32(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm, std::uint32_t ra) {
        emit(0x1B008000U | (rm << 16) | (ra << 10) | (rn << 5) | rd);
    }
    void udiv32(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm){ emit(0x1AC00800U | (rm << 16) | (rn << 5) | rd); }
    void and32(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) { emit(0x0A000000U | (rm << 16) | (rn << 5) | rd); }
    void orr32(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) { emit(0x2A000000U | (rm << 16) | (rn << 5) | rd); }
    void eor32(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm) { emit(0x4A000000U | (rm << 16) | (rn << 5) | rd); }
    void lslv32(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm){ emit(0x1AC02000U | (rm << 16) | (rn << 5) | rd); }
    void lsrv32(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm){ emit(0x1AC02400U | (rm << 16) | (rn << 5) | rd); }
    void asrv32(std::uint32_t rd, std::uint32_t rn, std::uint32_t rm){ emit(0x1AC02800U | (rm << 16) | (rn << 5) | rd); }

    // Byte swaps
    void rev16_w(std::uint32_t rd, std::uint32_t rn) { emit(0x5AC00400U | (rn << 5) | rd); }
    void rev32_w(std::uint32_t rd, std::uint32_t rn) { emit(0x5AC00800U | (rn << 5) | rd); }
    void rev64(std::uint32_t rd, std::uint32_t rn)   { emit(0xDAC00C00U | (rn << 5) | rd); }

    // Comparisons
    void cmp64(std::uint32_t rn, std::uint32_t rm)           { subs64(XZR, rn, rm); }
    void cmp64_imm(std::uint32_t rn, std::uint32_t imm12)    { subs64_imm(XZR, rn, imm12); }
    void tst64(std::uint32_t rn, std::uint32_t rm)           { emit(0xEA00001FU | (rm << 16) | (rn << 5)); }

    // Loads / Stores
    void ldr64_uoff(std::uint32_t rt, std::uint32_t rn, std::uint32_t bytes) {
        assert((bytes & 7U) == 0 && (bytes >> 3) < 4096);
        emit(0xF9400000U | ((bytes >> 3) << 10) | (rn << 5) | rt);
    }
    void str64_uoff(std::uint32_t rt, std::uint32_t rn, std::uint32_t bytes) {
        assert((bytes & 7U) == 0 && (bytes >> 3) < 4096);
        emit(0xF9000000U | ((bytes >> 3) << 10) | (rn << 5) | rt);
    }
    void ldrb(std::uint32_t rt, std::uint32_t rn) { emit(0x39400000U | (rn << 5) | rt); }
    void ldrh(std::uint32_t rt, std::uint32_t rn) { emit(0x79400000U | (rn << 5) | rt); }
    void ldrw(std::uint32_t rt, std::uint32_t rn) { emit(0xB9400000U | (rn << 5) | rt); }
    void strb(std::uint32_t rt, std::uint32_t rn) { emit(0x39000000U | (rn << 5) | rt); }
    void strh(std::uint32_t rt, std::uint32_t rn) { emit(0x79000000U | (rn << 5) | rt); }
    void strw(std::uint32_t rt, std::uint32_t rn) { emit(0xB9000000U | (rn << 5) | rt); }

    void stp_pre(std::uint32_t r1, std::uint32_t r2, std::int32_t bytes) {
        std::uint32_t imm7 = static_cast<std::uint32_t>(bytes / 8) & 0x7FU;
        emit(0xA9800000U | (imm7 << 15) | (r2 << 10) | (SP << 5) | r1);
    }
    void stp_off(std::uint32_t r1, std::uint32_t r2, std::int32_t bytes) {
        std::uint32_t imm7 = static_cast<std::uint32_t>(bytes / 8) & 0x7FU;
        emit(0xA9000000U | (imm7 << 15) | (r2 << 10) | (SP << 5) | r1);
    }
    void ldp_off(std::uint32_t r1, std::uint32_t r2, std::int32_t bytes) {
        std::uint32_t imm7 = static_cast<std::uint32_t>(bytes / 8) & 0x7FU;
        emit(0xA9400000U | (imm7 << 15) | (r2 << 10) | (SP << 5) | r1);
    }
    void ldp_post(std::uint32_t r1, std::uint32_t r2, std::int32_t bytes) {
        std::uint32_t imm7 = static_cast<std::uint32_t>(bytes / 8) & 0x7FU;
        emit(0xA8C00000U | (imm7 << 15) | (r2 << 10) | (SP << 5) | r1);
    }

    // Branches & Calls (emit placeholder and patch later via Fixup!)
    void blr(std::uint32_t rn) { emit(0xD63F0000U | (rn << 5)); }
    void ret()                 { emit(0xD65F03C0U); }

    static void patch_b(std::uint32_t& slot, std::int32_t delta_insns, bool link) {
        std::uint32_t base = link ? 0x94000000U : 0x14000000U;
        slot = base | (static_cast<std::uint32_t>(delta_insns) & 0x03FFFFFFU);
    }
    static void patch_bcond(std::uint32_t& slot, std::int32_t delta_insns, Cond c) {
        slot = 0x54000000U | ((static_cast<std::uint32_t>(delta_insns) & 0x7FFFFU) << 5) | static_cast<std::uint32_t>(c);
    }
    static void patch_cbz(std::uint32_t& slot, std::int32_t delta_insns, std::uint32_t rt, bool nz, bool is32 = false) {
        std::uint32_t op = is32 ? (nz ? 0x35000000U : 0x34000000U)
                                : (nz ? 0xB5000000U : 0xB4000000U);
        slot = op | ((static_cast<std::uint32_t>(delta_insns) & 0x7FFFFU) << 5) | rt;
    }
};

enum class FixupKind : std::uint8_t { B, BL, BCond, CBZ, CBNZ, CBZ32 };

struct Fixup {
    std::size_t   emit_idx;
    FixupKind     kind;
    Cond          cond{Cond::EQ};
    std::uint32_t reg{0};
    // Target is either a guest PC (>= 0) or a negative special stub ID:
    //  -1 = epilogue_ok, -2 = trap_cu, -3 = trap_div0, -4 = trap_oob,
    //  -5 = trap_depth,  -6 = exit_dispatch
    std::int64_t  target;
};

constexpr std::int64_t STUB_EPILOGUE_OK = -1;
constexpr std::int64_t STUB_TRAP_CU     = -2;
constexpr std::int64_t STUB_TRAP_DIV0   = -3;
constexpr std::int64_t STUB_TRAP_OOB    = -4;
constexpr std::int64_t STUB_TRAP_DEPTH  = -5;
constexpr std::int64_t STUB_EXIT_DISP   = -6;

} // namespace

JitProgram::~JitProgram() {
    if (code_mem_) {
        ::munmap(code_mem_, alloc_size_);
        code_mem_ = nullptr;
    }
}

JitProgram::JitProgram(JitProgram&& o) noexcept
    : code_mem_(o.code_mem_), alloc_size_(o.alloc_size_), code_size_(o.code_size_) {
    o.code_mem_ = nullptr;
    o.alloc_size_ = 0;
    o.code_size_ = 0;
}

JitProgram& JitProgram::operator=(JitProgram&& o) noexcept {
    if (this != &o) {
        if (code_mem_) ::munmap(code_mem_, alloc_size_);
        code_mem_   = o.code_mem_;
        alloc_size_ = o.alloc_size_;
        code_size_  = o.code_size_;
        o.code_mem_ = nullptr;
        o.alloc_size_ = 0;
        o.code_size_ = 0;
    }
    return *this;
}

JitProgram JitProgram::compile(const VerifiedProgram& prog, JitOptLevel opt) {
    Arm64Asm a;
    a.code.reserve(prog.insns.size() * 8 + 128);
    std::vector<Fixup> fixups;
    std::vector<std::size_t> pc_offset(prog.insns.size(), 0);

    auto add_fixup = [&](FixupKind k, std::int64_t target, Cond c = Cond::EQ, std::uint32_t reg = 0) {
        fixups.push_back({a.pos(), k, c, reg, target});
        a.emit(0xD503201FU); // NOP placeholder
    };

    // Build pc -> BasicBlock cost lookup for Optimized CU coalescing
    std::vector<std::uint32_t> bb_cost_at(prog.insns.size(), 0);
    for (const auto& bb : prog.blocks) {
        bb_cost_at[bb.start_pc] = bb.insn_cost;
    }

    // ------------------------------------------------------------------------
    // Prologue: C ABI entry `void jit_entry(JitContext* x0)`
    // Save x29, x30 and callee-saved x19..x28 (12 regs = 96 bytes on stack).
    // ------------------------------------------------------------------------
    a.stp_pre(X29, X30, -96);
    a.stp_off(19, 20, 16);
    a.stp_off(21, 22, 32);
    a.stp_off(23, 24, 48);
    a.stp_off(25, 26, 64);
    a.stp_off(27, 28, 80);

    // Initialize VM registers:
    a.mov64(X13, X0);                          // X13 = JitContext*
    a.ldr64_uoff(X14, X13, offsetof(JitContext, cu_remaining)); // X14 = cu_remaining
    // Zero guest registers r0, r2..r9; set r1 = MM_INPUT_START, r10 = MM_STACK_START + 4096
    for (std::uint8_t r = 0; r < 10; ++r) {
        if (r == 1) a.mov_imm64(sbpf_reg(1), MM_INPUT_START);
        else        a.mov_imm64(sbpf_reg(r), 0);
    }
    a.mov_imm64(X15, MM_STACK_START + STACK_FRAME_SIZE);

    // Helper: emit inline bounds-checked memory translation!
    // Input:  X9 = guest virtual address
    // Output: X9 = validated host pointer (or branches to STUB_TRAP_OOB!)
    // Clobbers: X10, X11, X12
    auto emit_translate = [&](std::uint32_t access_len, bool is_write) {
        // region_idx = X9 >> 32
        a.lsr64_imm(X10, X9, 32);
        a.cmp64_imm(X10, 5);
        add_fixup(FixupKind::BCond, STUB_TRAP_OOB, Cond::CS); // unsigned >= 5 -> OOB

        // X11 = &ctx->mem->regions[region_idx]  (entry size = 32 bytes = << 5!)
        a.ldr64_uoff(X11, X13, offsetof(JitContext, mem));
        a.lsl64_imm(X10, X10, 5);
        a.add64(X11, X11, X10);

        if (is_write) {
            a.ldr64_uoff(X12, X11, 16); // entry.writable
            add_fixup(FixupKind::CBZ, STUB_TRAP_OOB, Cond::EQ, X12);
        }

        // offset = low 32 bits of X9 (MOV W10, W9 zero-extends cleanly in 1 insn!)
        a.mov32(X10, X9);
        a.add64_imm(X12, X10, access_len); // end = offset + access_len
        a.ldr64_uoff(X9, X11, 8);          // X9 = entry.len
        a.cmp64(X12, X9);
        add_fixup(FixupKind::BCond, STUB_TRAP_OOB, Cond::HI); // end > len -> OOB

        a.ldr64_uoff(X12, X11, 0);         // X12 = entry.base
        a.add64(X9, X12, X10);             // X9  = entry.base + offset
    };

    // Helper: charge `cost` compute units from X14; trap if insufficient!
    auto emit_charge_cu = [&](std::uint32_t cost) {
        if (cost <= 4095U) {
            a.subs64_imm(X14, X14, cost);
        } else {
            a.mov_imm64(X9, cost);
            a.subs64(X14, X14, X9);
        }
        add_fixup(FixupKind::BCond, STUB_TRAP_CU, Cond::CC); // unsigned borrow (old_cu < cost) -> trap!
    };

    const bool optimize = (opt == JitOptLevel::Optimized);
    const std::size_t n = prog.insns.size();
    const SsaOptPlan ssa = optimize ? analyze_ssa_opts(prog) : SsaOptPlan{};

    // ------------------------------------------------------------------------
    // Main Instruction Lowering Loop
    // ------------------------------------------------------------------------
    for (std::size_t pc = 0; pc < n; ++pc) {
        if (prog.is_lddw_hi[pc]) continue;
        pc_offset[pc] = a.pos();

        // Compute-unit metering:
        //   Optimized: ONCE at basic-block start (bb_cost_at[pc] > 0)
        //   Baseline:  ONCE on every single instruction (cost = 1)
        if (optimize) {
            if (bb_cost_at[pc] > 0) {
                emit_charge_cu(bb_cost_at[pc]);
            }
        } else {
            emit_charge_cu(1);
        }

        const Insn& in = prog.insns[pc];
        const std::uint32_t rd = sbpf_reg(in.dst());
        const std::uint32_t rs = sbpf_reg(in.src());
        const std::int64_t  imm64 = static_cast<std::int64_t>(in.imm);
        const std::uint64_t uimm64 = static_cast<std::uint64_t>(imm64);
        const std::uint32_t uimm32 = static_cast<std::uint32_t>(in.imm);

        auto load_addr = [&](std::uint32_t base_reg, std::int32_t off) {
            if (off == 0) {
                a.mov64(X9, base_reg);
            } else if (off > 0 && off <= 4095) {
                a.add64_imm(X9, base_reg, static_cast<std::uint32_t>(off));
            } else if (off < 0 && -off <= 4095) {
                a.sub64_imm(X9, base_reg, static_cast<std::uint32_t>(-off));
            } else {
                a.mov_imm64(X9, static_cast<std::uint64_t>(static_cast<std::int64_t>(off)));
                a.add64(X9, base_reg, X9);
            }
        };

        // SSA-optimized memory address resolver -> leaves exact host pointer in X9!
        auto resolve_mem_ptr = [&](std::uint32_t base_reg, std::int16_t off,
                                   std::uint32_t access_len, bool is_write) {
            if (optimize && pc < ssa.mem_plan.size()) {
                const auto& mp = ssa.mem_plan[pc];
                if (mp.is_group_leader) {
                    load_addr(base_reg, mp.min_off);
                    emit_translate(static_cast<std::uint32_t>(mp.span_len), mp.need_write);
                    a.mov64(X16, X9); // Cache validated host base in X16!
                    if (mp.rel_off != 0) a.add64_imm(X9, X16, static_cast<std::uint32_t>(mp.rel_off));
                    return;
                }
                if (mp.uses_cached_base) {
                    if (mp.rel_off == 0) a.mov64(X9, X16);
                    else                 a.add64_imm(X9, X16, static_cast<std::uint32_t>(mp.rel_off));
                    return;
                }
            }
            load_addr(base_reg, off);
            emit_translate(access_len, is_write);
        };

        switch (in.opc) {
            case op::LD_DW_IMM: {
                std::uint64_t lo = static_cast<std::uint32_t>(in.imm);
                std::uint64_t hi = static_cast<std::uint32_t>(prog.insns[pc + 1].imm);
                a.mov_imm64(rd, lo | (hi << 32));
                break;
            }

            // ---- Memory Loads ----
            case op::LD_B_REG:
                resolve_mem_ptr(rs, in.off, 1, false); a.ldrb(rd, X9); break;
            case op::LD_H_REG:
                resolve_mem_ptr(rs, in.off, 2, false); a.ldrh(rd, X9); break;
            case op::LD_W_REG:
                resolve_mem_ptr(rs, in.off, 4, false); a.ldrw(rd, X9); break;
            case op::LD_DW_REG:
                resolve_mem_ptr(rs, in.off, 8, false); a.ldr64_uoff(rd, X9, 0); break;

            // ---- Memory Stores (imm) ----
            case op::ST_B_IMM:
                resolve_mem_ptr(rd, in.off, 1, true); a.mov_imm64(X10, uimm32 & 0xFFU); a.strb(X10, X9); break;
            case op::ST_H_IMM:
                resolve_mem_ptr(rd, in.off, 2, true); a.mov_imm64(X10, uimm32 & 0xFFFFU); a.strh(X10, X9); break;
            case op::ST_W_IMM:
                resolve_mem_ptr(rd, in.off, 4, true); a.mov_imm64(X10, uimm32); a.strw(X10, X9); break;
            case op::ST_DW_IMM:
                resolve_mem_ptr(rd, in.off, 8, true); a.mov_imm64(X10, uimm64); a.str64_uoff(X10, X9, 0); break;

            // ---- Memory Stores (reg) ----
            case op::ST_B_REG:
                resolve_mem_ptr(rd, in.off, 1, true); a.strb(rs, X9); break;
            case op::ST_H_REG:
                resolve_mem_ptr(rd, in.off, 2, true); a.strh(rs, X9); break;
            case op::ST_W_REG:
                resolve_mem_ptr(rd, in.off, 4, true); a.strw(rs, X9); break;
            case op::ST_DW_REG:
                resolve_mem_ptr(rd, in.off, 8, true); a.str64_uoff(rs, X9, 0); break;

            // ---- 64-bit ALU (with strength reduction & peephole folding!) ----
            case op::ADD64_IMM:
                if (optimize && imm64 == 0) break;
                if (optimize && imm64 > 0 && imm64 <= 4095) { a.add64_imm(rd, rd, static_cast<std::uint32_t>(imm64)); break; }
                if (optimize && imm64 < 0 && -imm64 <= 4095){ a.sub64_imm(rd, rd, static_cast<std::uint32_t>(-imm64)); break; }
                a.mov_imm64(X9, uimm64); a.add64(rd, rd, X9); break;
            case op::ADD64_REG: a.add64(rd, rd, rs); break;

            case op::SUB64_IMM:
                if (optimize && imm64 == 0) break;
                if (optimize && imm64 > 0 && imm64 <= 4095) { a.sub64_imm(rd, rd, static_cast<std::uint32_t>(imm64)); break; }
                if (optimize && imm64 < 0 && -imm64 <= 4095){ a.add64_imm(rd, rd, static_cast<std::uint32_t>(-imm64)); break; }
                a.mov_imm64(X9, uimm64); a.sub64(rd, rd, X9); break;
            case op::SUB64_REG:
                if (optimize && rd == rs) { a.mov_imm64(rd, 0); break; }
                a.sub64(rd, rd, rs); break;

            case op::MUL64_IMM:
                if (optimize && uimm64 == 1) break;
                if (optimize && uimm64 == 0) { a.mov_imm64(rd, 0); break; }
                if (optimize && std::has_single_bit(uimm64)) {
                    a.lsl64_imm(rd, rd, static_cast<std::uint32_t>(std::countr_zero(uimm64)));
                    break;
                }
                a.mov_imm64(X9, uimm64); a.mul64(rd, rd, X9); break;
            case op::MUL64_REG: a.mul64(rd, rd, rs); break;

            case op::DIV64_IMM:
                if (optimize && uimm64 == 1) break;
                if (optimize && std::has_single_bit(uimm64)) {
                    a.lsr64_imm(rd, rd, static_cast<std::uint32_t>(std::countr_zero(uimm64)));
                    break;
                }
                a.mov_imm64(X9, uimm64); a.udiv64(rd, rd, X9); break;
            case op::DIV64_REG:
                add_fixup(FixupKind::CBZ, STUB_TRAP_DIV0, Cond::EQ, rs);
                a.udiv64(rd, rd, rs); break;

            case op::SDIV64_IMM:
                // Check INT64_MIN / -1 overflow trap if imm == -1
                if (imm64 == -1) {
                    a.mov_imm64(X9, 0x8000000000000000ULL);
                    a.cmp64(rd, X9);
                    add_fixup(FixupKind::BCond, STUB_TRAP_DIV0, Cond::EQ);
                }
                a.mov_imm64(X9, uimm64); a.sdiv64(rd, rd, X9); break;
            case op::SDIV64_REG:
                add_fixup(FixupKind::CBZ, STUB_TRAP_DIV0, Cond::EQ, rs);
                a.sdiv64(rd, rd, rs); break;

            case op::MOD64_IMM:
                if (optimize && uimm64 == 1) { a.mov_imm64(rd, 0); break; }
                if (optimize && std::has_single_bit(uimm64)) {
                    a.mov_imm64(X9, uimm64 - 1); a.and64(rd, rd, X9); break;
                }
                a.mov_imm64(X9, uimm64); a.udiv64(X10, rd, X9); a.msub64(rd, X10, X9, rd); break;
            case op::MOD64_REG:
                add_fixup(FixupKind::CBZ, STUB_TRAP_DIV0, Cond::EQ, rs);
                a.udiv64(X10, rd, rs); a.msub64(rd, X10, rs, rd); break;

            case op::OR64_IMM:
                if (optimize && uimm64 == 0) break;
                a.mov_imm64(X9, uimm64); a.orr64(rd, rd, X9); break;
            case op::OR64_REG:  a.orr64(rd, rd, rs); break;

            case op::AND64_IMM:
                a.mov_imm64(X9, uimm64); a.and64(rd, rd, X9); break;
            case op::AND64_REG: a.and64(rd, rd, rs); break;

            case op::XOR64_IMM:
                if (optimize && uimm64 == 0) break;
                a.mov_imm64(X9, uimm64); a.eor64(rd, rd, X9); break;
            case op::XOR64_REG:
                if (optimize && rd == rs) { a.mov_imm64(rd, 0); break; }
                a.eor64(rd, rd, rs); break;

            case op::LSH64_IMM:  a.lsl64_imm(rd, rd, uimm32); break;
            case op::LSH64_REG:  a.lslv64(rd, rd, rs); break;
            case op::RSH64_IMM:  a.lsr64_imm(rd, rd, uimm32); break;
            case op::RSH64_REG:  a.lsrv64(rd, rd, rs); break;
            case op::ARSH64_IMM: a.asr64_imm(rd, rd, uimm32); break;
            case op::ARSH64_REG: a.asrv64(rd, rd, rs); break;
            case op::NEG64:      a.sub64(rd, XZR, rd); break;

            case op::MOV64_IMM:  a.mov_imm64(rd, uimm64); break;
            case op::MOV64_REG:
                if (optimize && rd == rs) break;
                a.mov64(rd, rs); break;

            // ---- 32-bit ALU (ARM64 W-register instructions auto-zero-extend to 64b!) ----
            case op::ADD32_IMM:  a.mov_imm64(X9, uimm32); a.add32(rd, rd, X9); break;
            case op::ADD32_REG:  a.add32(rd, rd, rs); break;
            case op::SUB32_IMM:  a.mov_imm64(X9, uimm32); a.sub32(rd, rd, X9); break;
            case op::SUB32_REG:  a.sub32(rd, rd, rs); break;
            case op::MUL32_IMM:  a.mov_imm64(X9, uimm32); a.mul32(rd, rd, X9); break;
            case op::MUL32_REG:  a.mul32(rd, rd, rs); break;
            case op::DIV32_IMM:  a.mov_imm64(X9, uimm32); a.udiv32(rd, rd, X9); break;
            case op::DIV32_REG:
                add_fixup(FixupKind::CBZ32, STUB_TRAP_DIV0, Cond::EQ, rs);
                a.udiv32(rd, rd, rs); break;
            case op::MOD32_IMM:
                a.mov_imm64(X9, uimm32); a.udiv32(X10, rd, X9); a.msub32(rd, X10, X9, rd); break;
            case op::MOD32_REG:
                add_fixup(FixupKind::CBZ32, STUB_TRAP_DIV0, Cond::EQ, rs);
                a.udiv32(X10, rd, rs); a.msub32(rd, X10, rs, rd); break;
            case op::OR32_IMM:   a.mov_imm64(X9, uimm32); a.orr32(rd, rd, X9); break;
            case op::OR32_REG:   a.orr32(rd, rd, rs); break;
            case op::AND32_IMM:  a.mov_imm64(X9, uimm32); a.and32(rd, rd, X9); break;
            case op::AND32_REG:  a.and32(rd, rd, rs); break;
            case op::XOR32_IMM:  a.mov_imm64(X9, uimm32); a.eor32(rd, rd, X9); break;
            case op::XOR32_REG:  a.eor32(rd, rd, rs); break;
            case op::LSH32_IMM:  a.mov_imm64(X9, uimm32 & 31U); a.lslv32(rd, rd, X9); break;
            case op::LSH32_REG:  a.lslv32(rd, rd, rs); break;
            case op::RSH32_IMM:  a.mov_imm64(X9, uimm32 & 31U); a.lsrv32(rd, rd, X9); break;
            case op::RSH32_REG:  a.lsrv32(rd, rd, rs); break;
            case op::ARSH32_IMM: a.mov_imm64(X9, uimm32 & 31U); a.asrv32(rd, rd, X9); break;
            case op::ARSH32_REG: a.asrv32(rd, rd, rs); break;
            case op::NEG32:      a.sub32(rd, XZR, rd); break;
            case op::MOV32_IMM:  a.mov_imm64(rd, uimm32); break;
            case op::MOV32_REG:  a.mov32(rd, rs); break;

            case op::LE:
                if (in.imm == 16) { a.mov_imm64(X9, 0xFFFFU); a.and64(rd, rd, X9); }
                else if (in.imm == 32) { a.mov32(rd, rd); }
                break;
            case op::BE:
                if (in.imm == 16) { a.rev16_w(rd, rd); a.mov_imm64(X9, 0xFFFFU); a.and64(rd, rd, X9); }
                else if (in.imm == 32) { a.rev32_w(rd, rd); }
                else if (in.imm == 64) { a.rev64(rd, rd); }
                break;

            // ---- Branches (with CBZ/CBNZ fusion & 12-bit CMP immediate folding!) ----
            case op::JA: {
                std::int64_t target = static_cast<std::int64_t>(pc) + 1 + in.off;
                add_fixup(FixupKind::B, target);
                break;
            }

            case op::JEQ_IMM: case op::JNE_IMM:
            case op::JGT_IMM: case op::JGE_IMM: case op::JLT_IMM: case op::JLE_IMM:
            case op::JSGT_IMM: case op::JSGE_IMM: case op::JSLT_IMM: case op::JSLE_IMM: {
                std::int64_t target = static_cast<std::int64_t>(pc) + 1 + in.off;
                if (optimize && imm64 == 0 && in.opc == op::JEQ_IMM) {
                    add_fixup(FixupKind::CBZ, target, Cond::EQ, rd);
                    break;
                }
                if (optimize && imm64 == 0 && in.opc == op::JNE_IMM) {
                    add_fixup(FixupKind::CBNZ, target, Cond::NE, rd);
                    break;
                }
                if (optimize && imm64 >= 0 && imm64 <= 4095) {
                    a.cmp64_imm(rd, static_cast<std::uint32_t>(imm64));
                } else {
                    a.mov_imm64(X9, uimm64);
                    a.cmp64(rd, X9);
                }
                Cond cc = Cond::EQ;
                switch (in.opc) {
                    case op::JEQ_IMM:  cc = Cond::EQ; break;
                    case op::JNE_IMM:  cc = Cond::NE; break;
                    case op::JGT_IMM:  cc = Cond::HI; break;
                    case op::JGE_IMM:  cc = Cond::CS; break;
                    case op::JLT_IMM:  cc = Cond::CC; break;
                    case op::JLE_IMM:  cc = Cond::LS; break;
                    case op::JSGT_IMM: cc = Cond::GT; break;
                    case op::JSGE_IMM: cc = Cond::GE; break;
                    case op::JSLT_IMM: cc = Cond::LT; break;
                    case op::JSLE_IMM: cc = Cond::LE; break;
                    default: break;
                }
                add_fixup(FixupKind::BCond, target, cc);
                break;
            }

            case op::JEQ_REG: case op::JNE_REG:
            case op::JGT_REG: case op::JGE_REG: case op::JLT_REG: case op::JLE_REG:
            case op::JSGT_REG: case op::JSGE_REG: case op::JSLT_REG: case op::JSLE_REG: {
                std::int64_t target = static_cast<std::int64_t>(pc) + 1 + in.off;
                a.cmp64(rd, rs);
                Cond cc = Cond::EQ;
                switch (in.opc) {
                    case op::JEQ_REG:  cc = Cond::EQ; break;
                    case op::JNE_REG:  cc = Cond::NE; break;
                    case op::JGT_REG:  cc = Cond::HI; break;
                    case op::JGE_REG:  cc = Cond::CS; break;
                    case op::JLT_REG:  cc = Cond::CC; break;
                    case op::JLE_REG:  cc = Cond::LS; break;
                    case op::JSGT_REG: cc = Cond::GT; break;
                    case op::JSGE_REG: cc = Cond::GE; break;
                    case op::JSLT_REG: cc = Cond::LT; break;
                    case op::JSLE_REG: cc = Cond::LE; break;
                    default: break;
                }
                add_fixup(FixupKind::BCond, target, cc);
                break;
            }

            case op::JSET_IMM: {
                std::int64_t target = static_cast<std::int64_t>(pc) + 1 + in.off;
                a.mov_imm64(X9, uimm64);
                a.tst64(rd, X9);
                add_fixup(FixupKind::BCond, target, Cond::NE);
                break;
            }
            case op::JSET_REG: {
                std::int64_t target = static_cast<std::int64_t>(pc) + 1 + in.off;
                a.tst64(rd, rs);
                add_fixup(FixupKind::BCond, target, Cond::NE);
                break;
            }

            // ---- Calls (Internal native BL + C++ Syscall Trampoline!) ----
            case op::CALL: {
                if (in.src() == 1) {
                    // Internal call: push {r6..r9, r10, LR} onto JitContext::frames[depth++]
                    a.ldr64_uoff(X9, X13, offsetof(JitContext, call_depth));
                    a.cmp64_imm(X9, MAX_CALL_DEPTH);
                    add_fixup(FixupKind::BCond, STUB_TRAP_DEPTH, Cond::CS);

                    // X10 = &frames[depth] (sizeof(JitCallFrame) == 48 == depth*48 = (depth*3)<<4)
                    a.ldr64_uoff(X11, X13, offsetof(JitContext, frames));
                    a.mov_imm64(X12, sizeof(JitCallFrame));
                    a.mul64(X10, X9, X12);
                    a.add64(X10, X11, X10);

                    a.str64_uoff(sbpf_reg(6), X10, 0);
                    a.str64_uoff(sbpf_reg(7), X10, 8);
                    a.str64_uoff(sbpf_reg(8), X10, 16);
                    a.str64_uoff(sbpf_reg(9), X10, 24);
                    a.str64_uoff(X15,         X10, 32); // r10
                    a.str64_uoff(X30,         X10, 40); // outer LR

                    a.add64_imm(X9, X9, 1);
                    a.str64_uoff(X9, X13, offsetof(JitContext, call_depth));

                    // Advance stack frame pointer r10 += STACK_FRAME_SIZE (4096)
                    a.mov_imm64(X9, STACK_FRAME_SIZE);
                    a.add64(X15, X15, X9);

                    std::int64_t target = static_cast<std::int64_t>(pc) + 1 + in.imm;
                    add_fixup(FixupKind::BL, target);
                    // On return from `BL`, `STUB_EXIT_DISP` already restored r6..r10 and depth!
                } else {
                    // Syscall: save caller-saved VM regs (X13, X14, X15, X30) on native stack,
                    // invoke `jit_dispatch_syscall(ctx, id, r1, r2, r3, r4, r5)`, restore!
                    // Note: r0..r9 live in callee-saved x19..x28 so the C++ callee preserves them!
                    a.str64_uoff(X14, X13, offsetof(JitContext, cu_remaining));
                    a.stp_pre(X13, X15, -32);
                    a.stp_off(X14, X30, 16);

                    a.mov64(X0, X13);
                    a.mov_imm64(X1, uimm32);
                    a.mov64(X2, sbpf_reg(1));
                    a.mov64(X3, sbpf_reg(2));
                    a.mov64(X4, sbpf_reg(3));
                    a.mov64(X5, sbpf_reg(4));
                    a.mov64(X6, sbpf_reg(5));
                    a.ldr64_uoff(X9, X13, offsetof(JitContext, syscall_helper));
                    a.blr(X9);

                    a.mov64(sbpf_reg(0), X0); // r0 = syscall return value
                    a.ldp_off(X14, X30, 16);
                    a.ldp_post(X13, X15, 32);
                    a.ldr64_uoff(X14, X13, offsetof(JitContext, cu_remaining));

                    // Check if syscall set ctx->error != 0
                    a.ldr64_uoff(X9, X13, offsetof(JitContext, error));
                    add_fixup(FixupKind::CBNZ, STUB_EPILOGUE_OK, Cond::NE, X9);
                }
                break;
            }

            case op::EXIT: {
                add_fixup(FixupKind::B, STUB_EXIT_DISP);
                break;
            }

            default:
                break;
        }
    }

    // ------------------------------------------------------------------------
    // Shared Exit Dispatcher & Trap Stubs
    // ------------------------------------------------------------------------
    std::size_t stub_exit_disp = a.pos();
    {
        // If call_depth == 0 -> top-level return (epilogue_ok)!
        a.ldr64_uoff(X9, X13, offsetof(JitContext, call_depth));
        add_fixup(FixupKind::CBZ, STUB_EPILOGUE_OK, Cond::EQ, X9);

        // Pop internal call frame & return via native ARM64 `RET`!
        a.sub64_imm(X9, X9, 1);
        a.str64_uoff(X9, X13, offsetof(JitContext, call_depth));

        a.ldr64_uoff(X11, X13, offsetof(JitContext, frames));
        a.mov_imm64(X12, sizeof(JitCallFrame));
        a.mul64(X10, X9, X12);
        a.add64(X10, X11, X10);

        a.ldr64_uoff(sbpf_reg(6), X10, 0);
        a.ldr64_uoff(sbpf_reg(7), X10, 8);
        a.ldr64_uoff(sbpf_reg(8), X10, 16);
        a.ldr64_uoff(sbpf_reg(9), X10, 24);
        a.ldr64_uoff(X15,         X10, 32);
        // Save return target LR in X9, restore outer LR into X30, then BR X9?
        // Even simpler: X30 currently holds the return address from `BL target`!
        // We saved outer LR at offset 40, so move current X30 -> X9, load outer X30, BR X9!
        a.mov64(X9, X30);
        a.ldr64_uoff(X30, X10, 40);
        // BR X9: 0xD61F0000 | (X9 << 5)
        a.emit(0xD61F0000U | (X9 << 5));
    }

    auto emit_trap = [&](VmError err, bool zero_cu) -> std::size_t {
        std::size_t off = a.pos();
        a.mov_imm64(X9, static_cast<std::uint64_t>(err));
        a.str64_uoff(X9, X13, offsetof(JitContext, error));
        if (zero_cu) a.mov_imm64(X14, 0);
        // If trapping from inside an internal call, restore top-level LR from frames[0].lr!
        a.ldr64_uoff(X9, X13, offsetof(JitContext, call_depth));
        add_fixup(FixupKind::CBZ, STUB_EPILOGUE_OK, Cond::EQ, X9);
        a.ldr64_uoff(X10, X13, offsetof(JitContext, frames));
        a.ldr64_uoff(X30, X10, 40); // frames[0].lr = original C++ caller LR!
        add_fixup(FixupKind::B, STUB_EPILOGUE_OK);
        return off;
    };

    std::size_t stub_trap_cu    = emit_trap(VmError::ComputeUnitsExceeded, true);
    std::size_t stub_trap_div0  = emit_trap(VmError::DivideByZero, false);
    std::size_t stub_trap_oob   = emit_trap(VmError::AccessViolation, false);
    std::size_t stub_trap_depth = emit_trap(VmError::CallDepthExceeded, false);

    // Shared Epilogue (returns cleanly to C++)
    std::size_t stub_epilogue_ok = a.pos();
    {
        a.str64_uoff(sbpf_reg(0), X13, offsetof(JitContext, return_value));
        a.str64_uoff(X14,         X13, offsetof(JitContext, cu_remaining));

        a.ldp_off(27, 28, 80);
        a.ldp_off(25, 26, 64);
        a.ldp_off(23, 24, 48);
        a.ldp_off(21, 22, 32);
        a.ldp_off(19, 20, 16);
        a.ldp_post(X29, X30, 96);
        a.ret();
    }

    // ------------------------------------------------------------------------
    // Phase B: Patch all forward & backward branches
    // ------------------------------------------------------------------------
    for (const auto& fx : fixups) {
        std::size_t dst_idx = 0;
        if (fx.target >= 0) {
            dst_idx = pc_offset[static_cast<std::size_t>(fx.target)];
        } else {
            switch (fx.target) {
                case STUB_EPILOGUE_OK: dst_idx = stub_epilogue_ok; break;
                case STUB_TRAP_CU:     dst_idx = stub_trap_cu;     break;
                case STUB_TRAP_DIV0:   dst_idx = stub_trap_div0;   break;
                case STUB_TRAP_OOB:    dst_idx = stub_trap_oob;    break;
                case STUB_TRAP_DEPTH:  dst_idx = stub_trap_depth;  break;
                case STUB_EXIT_DISP:   dst_idx = stub_exit_disp;   break;
                default: assert(false);
            }
        }
        std::int32_t delta = static_cast<std::int32_t>(
            static_cast<std::int64_t>(dst_idx) - static_cast<std::int64_t>(fx.emit_idx));
        auto& slot = a.code[fx.emit_idx];
        switch (fx.kind) {
            case FixupKind::B:     Arm64Asm::patch_b(slot, delta, false); break;
            case FixupKind::BL:    Arm64Asm::patch_b(slot, delta, true);  break;
            case FixupKind::BCond: Arm64Asm::patch_bcond(slot, delta, fx.cond); break;
            case FixupKind::CBZ:   Arm64Asm::patch_cbz(slot, delta, fx.reg, false, false); break;
            case FixupKind::CBNZ:  Arm64Asm::patch_cbz(slot, delta, fx.reg, true,  false); break;
            case FixupKind::CBZ32: Arm64Asm::patch_cbz(slot, delta, fx.reg, false, true);  break;
        }
    }

    // ------------------------------------------------------------------------
    // Copy machine code into executable JIT memory (W^X safe!)
    // ------------------------------------------------------------------------
    JitProgram out;
    out.code_size_ = a.code.size() * sizeof(std::uint32_t);
    constexpr std::size_t kPage = 16384;
    out.alloc_size_ = (out.code_size_ + kPage - 1) & ~(kPage - 1);

#if defined(__APPLE__)
    out.code_mem_ = ::mmap(nullptr, out.alloc_size_,
                           PROT_READ | PROT_WRITE | PROT_EXEC,
                           MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0);
    if (out.code_mem_ == MAP_FAILED) { out.code_mem_ = nullptr; return out; }
    ::pthread_jit_write_protect_np(0); // Enable write mode on this thread
    std::memcpy(out.code_mem_, a.code.data(), out.code_size_);
    ::pthread_jit_write_protect_np(1); // Restore execute mode (Apple W^X!)
    ::sys_icache_invalidate(out.code_mem_, out.code_size_);
#else
    out.code_mem_ = ::mmap(nullptr, out.alloc_size_,
                           PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANON, -1, 0);
    if (out.code_mem_ == MAP_FAILED) { out.code_mem_ = nullptr; return out; }
    std::memcpy(out.code_mem_, a.code.data(), out.code_size_);
    ::mprotect(out.code_mem_, out.alloc_size_, PROT_READ | PROT_EXEC);
    __builtin___clear_cache(static_cast<char*>(out.code_mem_),
                            static_cast<char*>(out.code_mem_) + out.code_size_);
#endif
    return out;
}

VmResult JitProgram::execute(MemoryTable& mem,
                             const SyscallRegistry& syscalls,
                             std::uint64_t cu_budget,
                             void* user_data) const noexcept {
    if (!code_mem_) return {VmError::InvalidProgram, 0, 0, cu_budget};

    JitCallFrame frames[MAX_CALL_DEPTH];
    JitContext ctx{};
    ctx.mem            = &mem;
    ctx.syscalls       = &syscalls;
    ctx.user_data      = user_data;
    ctx.syscall_helper = reinterpret_cast<void*>(&jit_dispatch_syscall);
    ctx.cu_remaining   = cu_budget;
    ctx.error          = 0;
    ctx.return_value   = 0;
    ctx.frames         = frames;
    ctx.call_depth     = 0;

    using EntryFn = void (*)(JitContext*);
    auto entry = reinterpret_cast<EntryFn>(code_mem_);
    entry(&ctx);

    VmError err = static_cast<VmError>(ctx.error);
    std::uint64_t consumed = (ctx.cu_remaining <= cu_budget) ? (cu_budget - ctx.cu_remaining) : cu_budget;
    return {err, (err == VmError::Ok) ? ctx.return_value : 0ULL, consumed, ctx.cu_remaining};
}

#elif !defined(__x86_64__) && !defined(_M_X64)
// Fallback stub for architectures other than ARM64 and x86_64
JitProgram::~JitProgram() = default;
JitProgram::JitProgram(JitProgram&&) noexcept = default;
JitProgram& JitProgram::operator=(JitProgram&&) noexcept = default;
JitProgram JitProgram::compile(const VerifiedProgram&, JitOptLevel) { return {}; }
VmResult JitProgram::execute(MemoryTable&, const SyscallRegistry&, std::uint64_t cu, void*) const noexcept {
    return {VmError::InvalidProgram, 0, 0, cu};
}
#endif

} // namespace solana::sbpf
