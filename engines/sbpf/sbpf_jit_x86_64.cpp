// ============================================================================
// engines/sbpf/sbpf_jit_x86_64.cpp — Native x86_64 Optimizing sBPF JIT Compiler
// ============================================================================
// TEACHING NOTE (Zero-Spill System V AMD64 Optimizing JIT from Scratch):
//   x86_64 has 15 general-purpose registers (excluding RSP). Solana sBPF has
//   11 guest registers (r0..r10). We pin EVERY guest register AND the live
//   compute-unit counter in hardware registers with ZERO register spills:
//     sBPF r0  -> RAX (0)      sBPF r6  -> RBX (3)   [callee-saved]
//     sBPF r1  -> RDI (7)      sBPF r7  -> R12 (12)  [callee-saved]
//     sBPF r2  -> RSI (6)      sBPF r8  -> R13 (13)  [callee-saved]
//     sBPF r3  -> R8  (8)      sBPF r9  -> R14 (14)  [callee-saved]
//     sBPF r4  -> R9  (9)      sBPF r10 -> R15 (15)  [callee-saved frame ptr]
//     sBPF r5  -> R10 (10)     cu_rem   -> RBP (5)   [callee-saved live CU!]
//     Scratch  -> RCX (1, native shift CL), RDX (2, native div hi), R11 (11)
//
//   Stack frame invariant (RSP never moves across internal sBPF calls!):
//     [rsp + 0] = JitContext* ctx
//     [rsp + 8] = MemoryTable* mem (cached -> 1-load inline VM addr translate!)
//
//   Optimizations (`OptLevel::Optimized`):
//     1. Basic-block CU coalescing (1 `sub rbp, bb_cost; jb trap_cu` per BB).
//     2. Algebraic strength reduction (MUL/DIV/MOD by power-of-2 -> SHL/SHR/AND).
//     3. Zero-compare fusion (`JEQ/JNE r, 0` -> `test r, r; jz/jnz`).
//     4. 32-bit sign-extended immediate folding (`add/sub/cmp/and/or/xor r, imm32`).
//     5. Dead NOP elimination (`add/sub/or/xor r, 0`, `mov r, r`).
//     6. Inline bounds-checked `MemoryTable` address translation (~9 x86_64 insns).
// ============================================================================

#include "sbpf_jit_arm64.hpp"
#include "sbpf_ssa_opt.hpp"

#include <bit>
#include <cassert>
#include <cstddef>
#include <cstring>
#include <sys/mman.h>
#include <vector>

namespace solana::sbpf {

#if defined(__x86_64__) || defined(_M_X64)

namespace {

struct JitCallFrame {
    std::uint64_t r6, r7, r8, r9;
    std::uint64_t r10;
    std::uint64_t ret_addr; // Native x86_64 return RIP!
};
static_assert(sizeof(JitCallFrame) == 48);

struct JitContext {
    MemoryTable*           mem;            // offset 0
    const SyscallRegistry* syscalls;       // offset 8
    void*                  user_data;      // offset 16
    void*                  syscall_helper; // offset 24
    std::uint64_t          cu_remaining;   // offset 32
    std::uint64_t          error;          // offset 40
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

extern "C" std::uint64_t jit_x64_dispatch_syscall(JitContext* ctx,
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
// Minimal, Exact x86_64 Machine Code Assembler
// ----------------------------------------------------------------------------
constexpr std::uint8_t RAX = 0, RCX = 1, RDX = 2, RBX = 3;
constexpr std::uint8_t RSP = 4, RBP = 5, RSI = 6, RDI = 7;
constexpr std::uint8_t R8  = 8, R9  = 9, R10 = 10, R11 = 11;
constexpr std::uint8_t R12 = 12, R13 = 13, R14 = 14, R15 = 15;

constexpr std::uint8_t CU_REG = RBP;
constexpr std::uint8_t SCR0   = RCX;
constexpr std::uint8_t SCR1   = RDX;
constexpr std::uint8_t SCR2   = R11;

constexpr std::uint8_t sbpf_reg(std::uint8_t r) noexcept {
    constexpr std::uint8_t kMap[11] = {
        RAX, RDI, RSI, R8, R9, R10, RBX, R12, R13, R14, R15
    };
    return kMap[r < 11 ? r : 0];
}

enum X64Cond : std::uint8_t {
    CC_B  = 0x82, // unsigned <  (CF=1)
    CC_AE = 0x83, // unsigned >= (CF=0)
    CC_E  = 0x84, // ==          (ZF=1)
    CC_NE = 0x85, // !=          (ZF=0)
    CC_BE = 0x86, // unsigned <= (CF=1 || ZF=1)
    CC_A  = 0x87, // unsigned >  (CF=0 && ZF=0)
    CC_L  = 0x8C, // signed <
    CC_GE = 0x8D, // signed >=
    CC_LE = 0x8E, // signed <=
    CC_G  = 0x8F, // signed >
};

class X64Asm {
public:
    std::vector<std::uint8_t> code;

    std::size_t pos() const noexcept { return code.size(); }

    void b(std::uint8_t v) { code.push_back(v); }
    void u16(std::uint16_t v) {
        b(static_cast<std::uint8_t>(v & 0xFF));
        b(static_cast<std::uint8_t>(v >> 8));
    }
    void u32(std::uint32_t v) {
        b(static_cast<std::uint8_t>(v & 0xFF));
        b(static_cast<std::uint8_t>((v >> 8) & 0xFF));
        b(static_cast<std::uint8_t>((v >> 16) & 0xFF));
        b(static_cast<std::uint8_t>((v >> 24) & 0xFF));
    }
    void u64(std::uint64_t v) {
        u32(static_cast<std::uint32_t>(v & 0xFFFFFFFFULL));
        u32(static_cast<std::uint32_t>(v >> 32));
    }

    void rex(bool w, std::uint8_t reg, std::uint8_t rm, std::uint8_t idx = 0) {
        std::uint8_t v = 0x40U |
                         (w ? 0x08U : 0U) |
                         ((reg & 8U) ? 0x04U : 0U) |
                         ((idx & 8U) ? 0x02U : 0U) |
                         ((rm  & 8U) ? 0x01U : 0U);
        if (v != 0x40U) b(v);
    }
    void rex_byte(std::uint8_t reg, std::uint8_t rm) {
        // Force REX when accessing SPL/BPL/SIL/DIL or R8B..R15B
        std::uint8_t v = 0x40U | ((reg & 8U) ? 0x04U : 0U) | ((rm & 8U) ? 0x01U : 0U);
        if (v != 0x40U || (reg >= 4 && reg <= 7) || (rm >= 4 && rm <= 7)) b(v);
    }

    void modrm_rr(std::uint8_t reg, std::uint8_t rm) {
        b(static_cast<std::uint8_t>(0xC0U | ((reg & 7U) << 3) | (rm & 7U)));
    }

    // Emit ModRM (+SIB if base is RSP/R12) + disp for [base + disp32]
    void modrm_mem(std::uint8_t reg, std::uint8_t base, std::int32_t disp) {
        const std::uint8_t r3 = reg & 7U;
        const std::uint8_t b3 = base & 7U;
        const bool need_sib = (b3 == 4); // RSP or R12
        if (disp == 0 && b3 != 5) {      // RBP/R13 require disp8
            b(static_cast<std::uint8_t>((r3 << 3) | b3));
            if (need_sib) b(0x24);
        } else if (disp >= -128 && disp <= 127) {
            b(static_cast<std::uint8_t>(0x40U | (r3 << 3) | b3));
            if (need_sib) b(0x24);
            b(static_cast<std::uint8_t>(static_cast<std::int8_t>(disp)));
        } else {
            b(static_cast<std::uint8_t>(0x80U | (r3 << 3) | b3));
            if (need_sib) b(0x24);
            u32(static_cast<std::uint32_t>(disp));
        }
    }

    // Stack ops
    void push(std::uint8_t r) { if (r >= 8) b(0x41); b(static_cast<std::uint8_t>(0x50 + (r & 7))); }
    void pop(std::uint8_t r)  { if (r >= 8) b(0x41); b(static_cast<std::uint8_t>(0x58 + (r & 7))); }
    void ret()                { b(0xC3); }

    // Moves & Immediates
    void mov64_rr(std::uint8_t dst, std::uint8_t src) {
        if (dst == src) return;
        rex(true, src, dst); b(0x89); modrm_rr(src, dst);
    }
    void mov32_rr(std::uint8_t dst, std::uint8_t src) {
        // 32-bit mov ALWAYS zero-extends into upper 32 bits of 64-bit reg!
        rex(false, src, dst); b(0x89); modrm_rr(src, dst);
    }
    void xor32_rr(std::uint8_t dst, std::uint8_t src) {
        rex(false, src, dst); b(0x31); modrm_rr(src, dst);
    }
    void mov_imm64(std::uint8_t dst, std::uint64_t val) {
        if (val == 0) { xor32_rr(dst, dst); return; }
        if (val <= 0xFFFFFFFFULL) {
            // `mov r32, imm32` zero-extends to 64-bit in 5-6 bytes!
            rex(false, 0, dst); b(static_cast<std::uint8_t>(0xB8 + (dst & 7)));
            u32(static_cast<std::uint32_t>(val));
            return;
        }
        std::int64_t sval = static_cast<std::int64_t>(val);
        if (sval >= -2147483648LL && sval <= 2147483647LL) {
            // `mov r64, sign-ext imm32` (7 bytes)
            rex(true, 0, dst); b(0xC7); modrm_rr(0, dst);
            u32(static_cast<std::uint32_t>(static_cast<std::int32_t>(sval)));
            return;
        }
        // Full 10-byte `movabs r64, imm64`
        rex(true, 0, dst); b(static_cast<std::uint8_t>(0xB8 + (dst & 7)));
        u64(val);
    }

    // Loads / Stores: [base + disp]
    void mov64_rm(std::uint8_t dst, std::uint8_t base, std::int32_t disp = 0) {
        rex(true, dst, base); b(0x8B); modrm_mem(dst, base, disp);
    }
    void mov64_mr(std::uint8_t base, std::int32_t disp, std::uint8_t src) {
        rex(true, src, base); b(0x89); modrm_mem(src, base, disp);
    }
    void mov32_rm(std::uint8_t dst, std::uint8_t base, std::int32_t disp = 0) {
        rex(false, dst, base); b(0x8B); modrm_mem(dst, base, disp);
    }
    void mov32_mr(std::uint8_t base, std::int32_t disp, std::uint8_t src) {
        rex(false, src, base); b(0x89); modrm_mem(src, base, disp);
    }
    void movzx16_rm(std::uint8_t dst, std::uint8_t base, std::int32_t disp = 0) {
        rex(false, dst, base); b(0x0F); b(0xB7); modrm_mem(dst, base, disp);
    }
    void mov16_mr(std::uint8_t base, std::int32_t disp, std::uint8_t src) {
        b(0x66); rex(false, src, base); b(0x89); modrm_mem(src, base, disp);
    }
    void movzx8_rm(std::uint8_t dst, std::uint8_t base, std::int32_t disp = 0) {
        rex(false, dst, base); b(0x0F); b(0xB6); modrm_mem(dst, base, disp);
    }
    void mov8_mr(std::uint8_t base, std::int32_t disp, std::uint8_t src) {
        rex_byte(src, base); b(0x88); modrm_mem(src, base, disp);
    }

    // 64-bit ALU reg, reg
    void alu64_rr(std::uint8_t op, std::uint8_t dst, std::uint8_t src) {
        rex(true, src, dst); b(op); modrm_rr(src, dst);
    }
    void add64_rr(std::uint8_t d, std::uint8_t s) { alu64_rr(0x01, d, s); }
    void or64_rr(std::uint8_t d, std::uint8_t s)  { alu64_rr(0x09, d, s); }
    void and64_rr(std::uint8_t d, std::uint8_t s) { alu64_rr(0x21, d, s); }
    void sub64_rr(std::uint8_t d, std::uint8_t s) { alu64_rr(0x29, d, s); }
    void xor64_rr(std::uint8_t d, std::uint8_t s) { alu64_rr(0x31, d, s); }
    void cmp64_rr(std::uint8_t d, std::uint8_t s) { alu64_rr(0x39, d, s); }
    void test64_rr(std::uint8_t d, std::uint8_t s){ alu64_rr(0x85, d, s); }
    void imul64_rr(std::uint8_t d, std::uint8_t s){ rex(true, d, s); b(0x0F); b(0xAF); modrm_rr(d, s); }

    // 64-bit ALU reg, sign-ext imm32 (or imm8 when in [-128, 127])
    void alu64_ri(std::uint8_t subop, std::uint8_t dst, std::int32_t imm) {
        rex(true, 0, dst);
        if (imm >= -128 && imm <= 127) {
            b(0x83); modrm_rr(subop, dst); b(static_cast<std::uint8_t>(static_cast<std::int8_t>(imm)));
        } else {
            b(0x81); modrm_rr(subop, dst); u32(static_cast<std::uint32_t>(imm));
        }
    }
    void add64_ri(std::uint8_t d, std::int32_t i) { alu64_ri(0, d, i); }
    void or64_ri(std::uint8_t d, std::int32_t i)  { alu64_ri(1, d, i); }
    void and64_ri(std::uint8_t d, std::int32_t i) { alu64_ri(4, d, i); }
    void sub64_ri(std::uint8_t d, std::int32_t i) { alu64_ri(5, d, i); }
    void xor64_ri(std::uint8_t d, std::int32_t i) { alu64_ri(6, d, i); }
    void cmp64_ri(std::uint8_t d, std::int32_t i) { alu64_ri(7, d, i); }
    void test64_ri(std::uint8_t d, std::int32_t i){ rex(true, 0, d); b(0xF7); modrm_rr(0, d); u32(static_cast<std::uint32_t>(i)); }
    void imul64_ri(std::uint8_t d, std::int32_t i){ rex(true, d, d); b(0x69); modrm_rr(d, d); u32(static_cast<std::uint32_t>(i)); }

    void neg64(std::uint8_t d) { rex(true, 0, d); b(0xF7); modrm_rr(3, d); }
    void neg32(std::uint8_t d) { rex(false, 0, d); b(0xF7); modrm_rr(3, d); }

    // 32-bit ALU reg, reg (auto zero-extends to 64b!)
    void alu32_rr(std::uint8_t op, std::uint8_t dst, std::uint8_t src) {
        rex(false, src, dst); b(op); modrm_rr(src, dst);
    }
    void add32_rr(std::uint8_t d, std::uint8_t s) { alu32_rr(0x01, d, s); }
    void or32_rr(std::uint8_t d, std::uint8_t s)  { alu32_rr(0x09, d, s); }
    void and32_rr(std::uint8_t d, std::uint8_t s) { alu32_rr(0x21, d, s); }
    void sub32_rr(std::uint8_t d, std::uint8_t s) { alu32_rr(0x29, d, s); }
    void test32_rr(std::uint8_t d, std::uint8_t s){ alu32_rr(0x85, d, s); }
    void imul32_rr(std::uint8_t d, std::uint8_t s){ rex(false, d, s); b(0x0F); b(0xAF); modrm_rr(d, s); }

    void alu32_ri(std::uint8_t subop, std::uint8_t dst, std::uint32_t imm) {
        rex(false, 0, dst);
        std::int32_t si = static_cast<std::int32_t>(imm);
        if (si >= -128 && si <= 127) {
            b(0x83); modrm_rr(subop, dst); b(static_cast<std::uint8_t>(static_cast<std::int8_t>(si)));
        } else {
            b(0x81); modrm_rr(subop, dst); u32(imm);
        }
    }
    void add32_ri(std::uint8_t d, std::uint32_t i) { alu32_ri(0, d, i); }
    void or32_ri(std::uint8_t d, std::uint32_t i)  { alu32_ri(1, d, i); }
    void and32_ri(std::uint8_t d, std::uint32_t i) { alu32_ri(4, d, i); }
    void sub32_ri(std::uint8_t d, std::uint32_t i) { alu32_ri(5, d, i); }
    void xor32_ri(std::uint8_t d, std::uint32_t i) { alu32_ri(6, d, i); }
    void imul32_ri(std::uint8_t d, std::uint32_t i){ rex(false, d, d); b(0x69); modrm_rr(d, d); u32(i); }

    // Shifts
    void sh64_imm(std::uint8_t subop, std::uint8_t d, std::uint8_t imm) {
        imm &= 63U;
        if (imm == 0) return;
        rex(true, 0, d); b(0xC1); modrm_rr(subop, d); b(imm);
    }
    void sh64_cl(std::uint8_t subop, std::uint8_t d) {
        rex(true, 0, d); b(0xD3); modrm_rr(subop, d);
    }
    void sh32_imm(std::uint8_t subop, std::uint8_t d, std::uint8_t imm) {
        imm &= 31U;
        if (imm == 0) { mov32_rr(d, d); return; } // Still zero-extend upper 32 bits!
        rex(false, 0, d); b(0xC1); modrm_rr(subop, d); b(imm);
    }
    void sh32_cl(std::uint8_t subop, std::uint8_t d) {
        rex(false, 0, d); b(0xD3); modrm_rr(subop, d);
    }

    // Division helpers (uses RDX:RAX / rm)
    void cqo()               { b(0x48); b(0x99); }
    void div64(std::uint8_t rm)  { rex(true, 0, rm);  b(0xF7); modrm_rr(6, rm); }
    void idiv64(std::uint8_t rm) { rex(true, 0, rm);  b(0xF7); modrm_rr(7, rm); }
    void div32(std::uint8_t rm)  { rex(false, 0, rm); b(0xF7); modrm_rr(6, rm); }

    // Byte swaps
    void rol16_8(std::uint8_t d) { b(0x66); rex(false, 0, d); b(0xC1); modrm_rr(0, d); b(8); }
    void bswap32(std::uint8_t d) { rex(false, 0, d); b(0x0F); b(static_cast<std::uint8_t>(0xC8 + (d & 7))); }
    void bswap64(std::uint8_t d) { rex(true, 0, d);  b(0x0F); b(static_cast<std::uint8_t>(0xC8 + (d & 7))); }

    // Indirect call/jmp
    void call_r(std::uint8_t r) { rex(false, 0, r); b(0xFF); modrm_rr(2, r); }
    void jmp_r(std::uint8_t r)  { rex(false, 0, r); b(0xFF); modrm_rr(4, r); }

    // RIP-relative LEA: `lea dst, [rip + rel32]` -> returns offset of rel32 to patch
    std::size_t lea_rip_placeholder(std::uint8_t dst) {
        rex(true, dst, 0); b(0x8D);
        b(static_cast<std::uint8_t>(((dst & 7U) << 3) | 5U));
        std::size_t off = pos();
        u32(0);
        return off;
    }

    // Direct JMP rel32 / Jcc rel32 -> returns offset of rel32 to patch
    std::size_t jmp_rel32_placeholder() {
        b(0xE9);
        std::size_t off = pos();
        u32(0);
        return off;
    }
    std::size_t jcc_rel32_placeholder(X64Cond cc) {
        b(0x0F); b(static_cast<std::uint8_t>(cc));
        std::size_t off = pos();
        u32(0);
        return off;
    }

    void patch_rel32(std::size_t disp_off, std::size_t target_byte_off) {
        std::int64_t rel = static_cast<std::int64_t>(target_byte_off) -
                           static_cast<std::int64_t>(disp_off + 4);
        std::int32_t r32 = static_cast<std::int32_t>(rel);
        std::memcpy(code.data() + disp_off, &r32, 4);
    }
};

constexpr std::int64_t STUB_EPILOGUE_OK = -1;
constexpr std::int64_t STUB_TRAP_CU     = -2;
constexpr std::int64_t STUB_TRAP_DIV0   = -3;
constexpr std::int64_t STUB_TRAP_OOB    = -4;
constexpr std::int64_t STUB_TRAP_DEPTH  = -5;
constexpr std::int64_t STUB_EXIT_DISP   = -6;

struct Fixup {
    std::size_t  disp_off;
    std::int64_t target; // >= 0: guest PC, < 0: STUB_*
};

} // namespace

JitProgram::~JitProgram() {
    if (code_mem_) {
        ::munmap(code_mem_, alloc_size_);
        code_mem_ = nullptr;
    }
}

JitProgram::JitProgram(JitProgram&& other) noexcept
    : code_mem_(other.code_mem_), alloc_size_(other.alloc_size_), code_size_(other.code_size_) {
    other.code_mem_ = nullptr;
    other.alloc_size_ = 0;
    other.code_size_ = 0;
}

JitProgram& JitProgram::operator=(JitProgram&& other) noexcept {
    if (this != &other) {
        if (code_mem_) ::munmap(code_mem_, alloc_size_);
        code_mem_   = other.code_mem_;
        alloc_size_ = other.alloc_size_;
        code_size_  = other.code_size_;
        other.code_mem_ = nullptr;
        other.alloc_size_ = 0;
        other.code_size_ = 0;
    }
    return *this;
}

JitProgram JitProgram::compile(const VerifiedProgram& prog, JitOptLevel opt) {
    JitProgram out;
    if (prog.insns.empty()) return out;

    X64Asm a;
    a.code.reserve(prog.insns.size() * 24 + 512);

    std::vector<std::size_t> pc_offset(prog.insns.size() + 1, 0);
    std::vector<Fixup>       fixups;
    fixups.reserve(prog.insns.size());

    std::vector<std::uint32_t> bb_cost_at(prog.insns.size(), 0);
    for (const auto& bb : prog.blocks) {
        bb_cost_at[bb.start_pc] = bb.insn_cost;
    }

    auto emit_jmp = [&](std::int64_t target) {
        fixups.push_back(Fixup{a.jmp_rel32_placeholder(), target});
    };
    auto emit_jcc = [&](X64Cond cc, std::int64_t target) {
        fixups.push_back(Fixup{a.jcc_rel32_placeholder(cc), target});
    };

    // ------------------------------------------------------------------------
    // Prologue: entry(JitContext* rdi)
    // ------------------------------------------------------------------------
    a.push(RBX);
    a.push(RBP);
    a.push(R12);
    a.push(R13);
    a.push(R14);
    a.push(R15);
    a.sub64_ri(RSP, 24); // 6*8 + 24 + 8(ret) = 80 -> 16-byte aligned!

    a.mov64_mr(RSP, 0, RDI);                            // [rsp + 0] = ctx
    a.mov64_rm(SCR2, RDI, offsetof(JitContext, mem));   // r11 = ctx->mem
    a.mov64_mr(RSP, 8, SCR2);                           // [rsp + 8] = mem
    a.mov64_rm(CU_REG, RDI, offsetof(JitContext, cu_remaining));

    // Initialize sBPF registers: r0=0, r1=MM_INPUT_START, r2..r9=0, r10=stack top
    a.xor32_rr(sbpf_reg(0), sbpf_reg(0));
    a.mov_imm64(sbpf_reg(1), MM_INPUT_START);
    for (std::uint8_t r = 2; r <= 9; ++r) {
        a.xor32_rr(sbpf_reg(r), sbpf_reg(r));
    }
    a.mov_imm64(sbpf_reg(10), MM_STACK_START + STACK_FRAME_SIZE);

    // Inline bounds-checked VM address translation:
    //   Input:  SCR0 (RCX) = guest virtual address
    //   Output: SCR0 (RCX) = validated host pointer (clobbers SCR1=RDX, SCR2=R11)
    auto emit_translate_clean = [&](std::uint32_t access_len, bool write) {
        a.mov64_rr(SCR1, SCR0);
        a.sh64_imm(5, SCR1, 32); // shr rdx, 32
        a.cmp64_ri(SCR1, 5);
        emit_jcc(CC_AE, STUB_TRAP_OOB);

        a.sh64_imm(4, SCR1, 5);   // rdx = region_idx * 32
        a.mov64_rm(SCR2, RSP, 8); // r11 = MemoryTable*
        a.add64_rr(SCR2, SCR1);   // r11 = &regions[region_idx]

        if (write) {
            a.mov64_rm(SCR1, SCR2, 16); // rdx = entry.writable
            a.test64_rr(SCR1, SCR1);
            emit_jcc(CC_E, STUB_TRAP_OOB);
        }

        // SCR0 = offset (vaddr & 0xFFFFFFFF), SCR1 = offset + access_len
        a.mov32_rr(SCR0, SCR0);
        a.mov64_rr(SCR1, SCR0);
        a.add64_ri(SCR1, static_cast<std::int32_t>(access_len));
        // Compare SCR1 > entry.len (load entry.len -> check via cmp [r11+8], rdx -> jb OOB)
        // `cmp rdx, [r11 + 8]` = 49 3B 53 08 -> `ja OOB`!
        a.rex(true, SCR1, SCR2);
        a.b(0x3B);
        a.modrm_mem(SCR1, SCR2, 8);
        emit_jcc(CC_A, STUB_TRAP_OOB);

        // SCR0 = entry.base + offset
        a.mov64_rm(SCR1, SCR2, 0); // rdx = entry.base
        a.add64_rr(SCR0, SCR1);    // rcx = host_ptr
    };

    auto emit_charge_cu = [&](std::uint32_t cost) {
        a.sub64_ri(CU_REG, static_cast<std::int32_t>(cost));
        emit_jcc(CC_B, STUB_TRAP_CU); // unsigned borrow (old_cu < cost) -> trap!
    };

    // Helper for 64-bit unsigned/signed div & mod:
    //   dividend in `rd`, divisor already in `SCR0` (RCX), `is_mod`, `is_signed`
    auto emit_divmod64 = [&](std::uint8_t rd, bool is_mod, bool is_signed) {
        if (rd != RAX) a.mov64_rr(SCR2, RAX); // save r0 (RAX) in R11
        if (rd != RAX) a.mov64_rr(RAX, rd);
        if (is_signed) {
            a.cqo();
            a.idiv64(SCR0);
        } else {
            a.xor32_rr(SCR1, SCR1); // zero RDX
            a.div64(SCR0);
        }
        if (rd == RAX) {
            if (is_mod) a.mov64_rr(RAX, SCR1);
        } else {
            a.mov64_rr(rd, is_mod ? SCR1 : RAX);
            a.mov64_rr(RAX, SCR2); // restore r0 (RAX)
        }
    };

    auto emit_divmod32 = [&](std::uint8_t rd, bool is_mod) {
        if (rd != RAX) a.mov64_rr(SCR2, RAX);
        if (rd != RAX) a.mov32_rr(RAX, rd);
        a.xor32_rr(SCR1, SCR1);
        a.div32(SCR0); // 32-bit div zero-extends EAX & EDX to 64 bits!
        if (rd == RAX) {
            if (is_mod) a.mov32_rr(RAX, SCR1);
        } else {
            a.mov32_rr(rd, is_mod ? SCR1 : RAX);
            a.mov64_rr(RAX, SCR2);
        }
    };

    const bool optimize = (opt == JitOptLevel::Optimized);
    const std::size_t n = prog.insns.size();
    const SsaOptPlan ssa = optimize ? analyze_ssa_opts(prog) : SsaOptPlan{};

    // ------------------------------------------------------------------------
    // Main Instruction Lowering Loop
    // ------------------------------------------------------------------------
    for (std::size_t pc = 0; pc < n; ++pc) {
        if (prog.is_lddw_hi[pc]) continue;
        // Align hot loop headers to 16-byte boundaries (Intel LSD/DSB optimization!)
        if (optimize && ssa.is_loop_header[pc]) {
            while ((a.pos() & 15U) != 0) a.b(0x90);
        }
        pc_offset[pc] = a.pos();

        if (optimize) {
            if (bb_cost_at[pc] > 0) emit_charge_cu(bb_cost_at[pc]);
        } else {
            emit_charge_cu(1);
        }

        const Insn& in = prog.insns[pc];
        const std::uint8_t  rd     = sbpf_reg(in.dst());
        const std::uint8_t  rs     = sbpf_reg(in.src());
        const std::int32_t  imm32  = in.imm;
        const std::int64_t  imm64  = static_cast<std::int64_t>(in.imm);
        const std::uint64_t uimm64 = static_cast<std::uint64_t>(imm64);
        const std::uint32_t uimm32 = static_cast<std::uint32_t>(in.imm);

        auto load_addr = [&](std::uint8_t base_reg, std::int32_t off) {
            a.mov64_rr(SCR0, base_reg);
            if (off != 0) a.add64_ri(SCR0, off);
        };

        // SSA-optimized memory address resolver -> leaves host base in SCR0 + disp!
        auto resolve_mem_x64 = [&](std::uint8_t base_reg, std::int16_t off,
                                   std::uint32_t access_len, bool is_write) -> std::int32_t {
            if (optimize && pc < ssa.mem_plan.size()) {
                const auto& mp = ssa.mem_plan[pc];
                if (mp.is_group_leader) {
                    load_addr(base_reg, mp.min_off);
                    emit_translate_clean(static_cast<std::uint32_t>(mp.span_len), mp.need_write);
                    a.mov64_mr(RSP, 16, SCR0); // Cache validated host base at [rsp + 16]!
                    return mp.rel_off;
                }
                if (mp.uses_cached_base) {
                    a.mov64_rm(SCR0, RSP, 16); // Single L1 load — ZERO bounds checks!
                    return mp.rel_off;
                }
            }
            load_addr(base_reg, off);
            emit_translate_clean(access_len, is_write);
            return 0;
        };

        switch (in.opc) {
            case op::LD_DW_IMM: {
                std::uint64_t lo = static_cast<std::uint32_t>(in.imm);
                std::uint64_t hi = static_cast<std::uint32_t>(prog.insns[pc + 1].imm);
                a.mov_imm64(rd, lo | (hi << 32));
                break;
            }

            // ---- Memory Loads ----
            case op::LD_B_REG: {
                std::int32_t d = resolve_mem_x64(rs, in.off, 1, false); a.movzx8_rm(rd, SCR0, d); break;
            }
            case op::LD_H_REG: {
                std::int32_t d = resolve_mem_x64(rs, in.off, 2, false); a.movzx16_rm(rd, SCR0, d); break;
            }
            case op::LD_W_REG: {
                std::int32_t d = resolve_mem_x64(rs, in.off, 4, false); a.mov32_rm(rd, SCR0, d); break;
            }
            case op::LD_DW_REG: {
                std::int32_t d = resolve_mem_x64(rs, in.off, 8, false); a.mov64_rm(rd, SCR0, d); break;
            }

            // ---- Memory Stores (imm) ----
            case op::ST_B_IMM: {
                std::int32_t d = resolve_mem_x64(rd, in.off, 1, true);
                a.mov_imm64(SCR1, uimm32 & 0xFFU); a.mov8_mr(SCR0, d, SCR1); break;
            }
            case op::ST_H_IMM: {
                std::int32_t d = resolve_mem_x64(rd, in.off, 2, true);
                a.mov_imm64(SCR1, uimm32 & 0xFFFFU); a.mov16_mr(SCR0, d, SCR1); break;
            }
            case op::ST_W_IMM: {
                std::int32_t d = resolve_mem_x64(rd, in.off, 4, true);
                a.mov_imm64(SCR1, uimm32); a.mov32_mr(SCR0, d, SCR1); break;
            }
            case op::ST_DW_IMM: {
                std::int32_t d = resolve_mem_x64(rd, in.off, 8, true);
                a.mov_imm64(SCR1, uimm64); a.mov64_mr(SCR0, d, SCR1); break;
            }

            // ---- Memory Stores (reg) ----
            case op::ST_B_REG: {
                std::int32_t d = resolve_mem_x64(rd, in.off, 1, true); a.mov8_mr(SCR0, d, rs); break;
            }
            case op::ST_H_REG: {
                std::int32_t d = resolve_mem_x64(rd, in.off, 2, true); a.mov16_mr(SCR0, d, rs); break;
            }
            case op::ST_W_REG: {
                std::int32_t d = resolve_mem_x64(rd, in.off, 4, true); a.mov32_mr(SCR0, d, rs); break;
            }
            case op::ST_DW_REG: {
                std::int32_t d = resolve_mem_x64(rd, in.off, 8, true); a.mov64_mr(SCR0, d, rs); break;
            }

            // ---- 64-bit ALU ----
            case op::ADD64_IMM:
                if (optimize && imm32 == 0) break;
                a.add64_ri(rd, imm32); break;
            case op::ADD64_REG:
                a.add64_rr(rd, rs); break;

            case op::SUB64_IMM:
                if (optimize && imm32 == 0) break;
                a.sub64_ri(rd, imm32); break;
            case op::SUB64_REG:
                if (optimize && rd == rs) { a.xor32_rr(rd, rd); break; }
                a.sub64_rr(rd, rs); break;

            case op::MUL64_IMM:
                if (optimize && uimm64 == 1) break;
                if (optimize && uimm64 == 0) { a.xor32_rr(rd, rd); break; }
                if (optimize && std::has_single_bit(uimm64)) {
                    a.sh64_imm(4, rd, static_cast<std::uint8_t>(std::countr_zero(uimm64)));
                    break;
                }
                a.imul64_ri(rd, imm32); break;
            case op::MUL64_REG:
                a.imul64_rr(rd, rs); break;

            case op::DIV64_IMM:
                if (optimize && uimm64 == 1) break;
                if (optimize && std::has_single_bit(uimm64)) {
                    a.sh64_imm(5, rd, static_cast<std::uint8_t>(std::countr_zero(uimm64)));
                    break;
                }
                a.mov_imm64(SCR0, uimm64);
                emit_divmod64(rd, false, false); break;
            case op::DIV64_REG:
                a.test64_rr(rs, rs);
                emit_jcc(CC_E, STUB_TRAP_DIV0);
                a.mov64_rr(SCR0, rs);
                emit_divmod64(rd, false, false); break;

            case op::SDIV64_IMM:
                if (imm64 == -1) {
                    a.mov_imm64(SCR0, 0x8000000000000000ULL);
                    a.cmp64_rr(rd, SCR0);
                    emit_jcc(CC_E, STUB_TRAP_DIV0);
                }
                a.mov_imm64(SCR0, uimm64);
                emit_divmod64(rd, false, true); break;
            case op::SDIV64_REG: {
                a.test64_rr(rs, rs);
                emit_jcc(CC_E, STUB_TRAP_DIV0);
                // Also guard INT64_MIN / -1 against x86_64 #DE SIGFPE!
                a.cmp64_ri(rs, -1);
                std::size_t skip_ovf = a.jcc_rel32_placeholder(CC_NE);
                a.mov_imm64(SCR0, 0x8000000000000000ULL);
                a.cmp64_rr(rd, SCR0);
                emit_jcc(CC_E, STUB_TRAP_DIV0);
                a.patch_rel32(skip_ovf, a.pos());
                a.mov64_rr(SCR0, rs);
                emit_divmod64(rd, false, true); break;
            }

            case op::MOD64_IMM:
                if (optimize && uimm64 == 1) { a.xor32_rr(rd, rd); break; }
                if (optimize && std::has_single_bit(uimm64) && uimm64 <= 0x80000000ULL) {
                    a.and64_ri(rd, static_cast<std::int32_t>(uimm64 - 1));
                    break;
                }
                a.mov_imm64(SCR0, uimm64);
                emit_divmod64(rd, true, false); break;
            case op::MOD64_REG:
                a.test64_rr(rs, rs);
                emit_jcc(CC_E, STUB_TRAP_DIV0);
                a.mov64_rr(SCR0, rs);
                emit_divmod64(rd, true, false); break;

            case op::OR64_IMM:
                if (optimize && imm32 == 0) break;
                a.or64_ri(rd, imm32); break;
            case op::OR64_REG:  a.or64_rr(rd, rs); break;

            case op::AND64_IMM: a.and64_ri(rd, imm32); break;
            case op::AND64_REG: a.and64_rr(rd, rs); break;

            case op::XOR64_IMM:
                if (optimize && imm32 == 0) break;
                a.xor64_ri(rd, imm32); break;
            case op::XOR64_REG:
                if (optimize && rd == rs) { a.xor32_rr(rd, rd); break; }
                a.xor64_rr(rd, rs); break;

            case op::LSH64_IMM:  a.sh64_imm(4, rd, static_cast<std::uint8_t>(uimm32)); break;
            case op::LSH64_REG:  a.mov64_rr(SCR0, rs); a.sh64_cl(4, rd); break;
            case op::RSH64_IMM:  a.sh64_imm(5, rd, static_cast<std::uint8_t>(uimm32)); break;
            case op::RSH64_REG:  a.mov64_rr(SCR0, rs); a.sh64_cl(5, rd); break;
            case op::ARSH64_IMM: a.sh64_imm(7, rd, static_cast<std::uint8_t>(uimm32)); break;
            case op::ARSH64_REG: a.mov64_rr(SCR0, rs); a.sh64_cl(7, rd); break;
            case op::NEG64:      a.neg64(rd); break;

            case op::MOV64_IMM:  a.mov_imm64(rd, uimm64); break;
            case op::MOV64_REG:  a.mov64_rr(rd, rs); break;

            // ---- 32-bit ALU (x86_64 32-bit ops auto-zero-extend to 64 bits!) ----
            case op::ADD32_IMM:  a.add32_ri(rd, uimm32); break;
            case op::ADD32_REG:  a.add32_rr(rd, rs); break;
            case op::SUB32_IMM:  a.sub32_ri(rd, uimm32); break;
            case op::SUB32_REG:  a.sub32_rr(rd, rs); break;
            case op::MUL32_IMM:  a.imul32_ri(rd, uimm32); break;
            case op::MUL32_REG:  a.imul32_rr(rd, rs); break;
            case op::DIV32_IMM:  a.mov_imm64(SCR0, uimm32); emit_divmod32(rd, false); break;
            case op::DIV32_REG:
                a.test32_rr(rs, rs); emit_jcc(CC_E, STUB_TRAP_DIV0);
                a.mov32_rr(SCR0, rs); emit_divmod32(rd, false); break;
            case op::MOD32_IMM:  a.mov_imm64(SCR0, uimm32); emit_divmod32(rd, true); break;
            case op::MOD32_REG:
                a.test32_rr(rs, rs); emit_jcc(CC_E, STUB_TRAP_DIV0);
                a.mov32_rr(SCR0, rs); emit_divmod32(rd, true); break;
            case op::OR32_IMM:   a.or32_ri(rd, uimm32); break;
            case op::OR32_REG:   a.or32_rr(rd, rs); break;
            case op::AND32_IMM:  a.and32_ri(rd, uimm32); break;
            case op::AND32_REG:  a.and32_rr(rd, rs); break;
            case op::XOR32_IMM:  a.xor32_ri(rd, uimm32); break;
            case op::XOR32_REG:  a.xor32_rr(rd, rs); break;
            case op::LSH32_IMM:  a.sh32_imm(4, rd, static_cast<std::uint8_t>(uimm32)); break;
            case op::LSH32_REG:  a.mov32_rr(SCR0, rs); a.sh32_cl(4, rd); break;
            case op::RSH32_IMM:  a.sh32_imm(5, rd, static_cast<std::uint8_t>(uimm32)); break;
            case op::RSH32_REG:  a.mov32_rr(SCR0, rs); a.sh32_cl(5, rd); break;
            case op::ARSH32_IMM: a.sh32_imm(7, rd, static_cast<std::uint8_t>(uimm32)); break;
            case op::ARSH32_REG: a.mov32_rr(SCR0, rs); a.sh32_cl(7, rd); break;
            case op::NEG32:      a.neg32(rd); break;
            case op::MOV32_IMM:  a.mov_imm64(rd, uimm32); break;
            case op::MOV32_REG:  a.mov32_rr(rd, rs); break;

            case op::LE:
                if (in.imm == 16) a.and32_ri(rd, 0xFFFFU);
                else if (in.imm == 32) a.mov32_rr(rd, rd);
                break;
            case op::BE:
                if (in.imm == 16) { a.rol16_8(rd); a.and32_ri(rd, 0xFFFFU); }
                else if (in.imm == 32) { a.bswap32(rd); }
                else if (in.imm == 64) { a.bswap64(rd); }
                break;

            // ---- Branches ----
            case op::JA: {
                emit_jmp(static_cast<std::int64_t>(pc) + 1 + in.off);
                break;
            }

            case op::JEQ_IMM: case op::JNE_IMM:
            case op::JGT_IMM: case op::JGE_IMM: case op::JLT_IMM: case op::JLE_IMM:
            case op::JSGT_IMM: case op::JSGE_IMM: case op::JSLT_IMM: case op::JSLE_IMM: {
                std::int64_t target = static_cast<std::int64_t>(pc) + 1 + in.off;
                if (optimize && imm32 == 0 && (in.opc == op::JEQ_IMM || in.opc == op::JNE_IMM)) {
                    if (!ssa.skip_zero_test[pc]) a.test64_rr(rd, rd);
                } else {
                    a.cmp64_ri(rd, imm32);
                }
                X64Cond cc = CC_E;
                switch (in.opc) {
                    case op::JEQ_IMM:  cc = CC_E;  break;
                    case op::JNE_IMM:  cc = CC_NE; break;
                    case op::JGT_IMM:  cc = CC_A;  break;
                    case op::JGE_IMM:  cc = CC_AE; break;
                    case op::JLT_IMM:  cc = CC_B;  break;
                    case op::JLE_IMM:  cc = CC_BE; break;
                    case op::JSGT_IMM: cc = CC_G;  break;
                    case op::JSGE_IMM: cc = CC_GE; break;
                    case op::JSLT_IMM: cc = CC_L;  break;
                    case op::JSLE_IMM: cc = CC_LE; break;
                    default: break;
                }
                emit_jcc(cc, target);
                break;
            }

            case op::JEQ_REG: case op::JNE_REG:
            case op::JGT_REG: case op::JGE_REG: case op::JLT_REG: case op::JLE_REG:
            case op::JSGT_REG: case op::JSGE_REG: case op::JSLT_REG: case op::JSLE_REG: {
                std::int64_t target = static_cast<std::int64_t>(pc) + 1 + in.off;
                a.cmp64_rr(rd, rs);
                X64Cond cc = CC_E;
                switch (in.opc) {
                    case op::JEQ_REG:  cc = CC_E;  break;
                    case op::JNE_REG:  cc = CC_NE; break;
                    case op::JGT_REG:  cc = CC_A;  break;
                    case op::JGE_REG:  cc = CC_AE; break;
                    case op::JLT_REG:  cc = CC_B;  break;
                    case op::JLE_REG:  cc = CC_BE; break;
                    case op::JSGT_REG: cc = CC_G;  break;
                    case op::JSGE_REG: cc = CC_GE; break;
                    case op::JSLT_REG: cc = CC_L;  break;
                    case op::JSLE_REG: cc = CC_LE; break;
                    default: break;
                }
                emit_jcc(cc, target);
                break;
            }

            case op::JSET_IMM: {
                std::int64_t target = static_cast<std::int64_t>(pc) + 1 + in.off;
                a.test64_ri(rd, imm32);
                emit_jcc(CC_NE, target);
                break;
            }
            case op::JSET_REG: {
                std::int64_t target = static_cast<std::int64_t>(pc) + 1 + in.off;
                a.test64_rr(rd, rs);
                emit_jcc(CC_NE, target);
                break;
            }

            // ---- Calls (Internal zero-RSP-shift frame push + C++ Syscall Trampoline) ----
            case op::CALL: {
                if (in.src() == 1) {
                    a.mov64_rm(SCR2, RSP, 0); // r11 = ctx
                    a.mov64_rm(SCR0, SCR2, offsetof(JitContext, call_depth));
                    a.cmp64_ri(SCR0, static_cast<std::int32_t>(MAX_CALL_DEPTH));
                    emit_jcc(CC_AE, STUB_TRAP_DEPTH);

                    // SCR1 = &frames[depth] (depth * 48)
                    a.mov64_rr(SCR1, SCR0);
                    a.imul64_ri(SCR1, static_cast<std::int32_t>(sizeof(JitCallFrame)));
                    a.add64_ri(SCR0, 1);
                    a.mov64_mr(SCR2, offsetof(JitContext, call_depth), SCR0);
                    a.mov64_rm(SCR2, SCR2, offsetof(JitContext, frames));
                    a.add64_rr(SCR1, SCR2); // SCR1 = &frames[old_depth]

                    a.mov64_mr(SCR1, 0,  sbpf_reg(6));
                    a.mov64_mr(SCR1, 8,  sbpf_reg(7));
                    a.mov64_mr(SCR1, 16, sbpf_reg(8));
                    a.mov64_mr(SCR1, 24, sbpf_reg(9));
                    a.mov64_mr(SCR1, 32, sbpf_reg(10));

                    std::size_t ret_lea = a.lea_rip_placeholder(SCR0);
                    a.mov64_mr(SCR1, 40, SCR0);

                    a.add64_ri(sbpf_reg(10), static_cast<std::int32_t>(STACK_FRAME_SIZE));
                    emit_jmp(static_cast<std::int64_t>(pc) + 1 + in.imm);
                    a.patch_rel32(ret_lea, a.pos());
                } else {
                    // Syscall: save caller-saved sBPF regs (r1..r5) on native stack (6*8=48B, +16B for 7th arg = 64B, 16B-aligned!)
                    // Wait: before call, RSP%16 == 0. Push 6 regs (48B) + sub 16 -> 64B -> RSP%16 == 0!
                    a.mov64_rm(SCR2, RSP, 0); // r11 = ctx
                    a.mov64_mr(SCR2, offsetof(JitContext, cu_remaining), CU_REG);

                    a.push(RDI); // r1
                    a.push(RSI); // r2
                    a.push(R8);  // r3
                    a.push(R9);  // r4
                    a.push(R10); // r5
                    a.push(SCR2);// ctx (6th push -> RSP%16 == 0!)

                    a.sub64_ri(RSP, 16); // [rsp + 0] = 7th arg (r5)
                    a.mov64_mr(RSP, 0, R10); // arg7 = r5

                    // Load System V AMD64 args 1..6:
                    //   rdi = ctx (SCR2)
                    //   rsi = syscall_id (uimm32)
                    //   rdx = r1 (currently in RDI)
                    //   rcx = r2 (currently in RSI)
                    //   r8  = r3 (already in R8!)
                    //   r9  = r4 (already in R9!)
                    a.mov64_rr(RDX, RDI);
                    a.mov64_rr(RCX, RSI);
                    a.mov64_rr(RDI, SCR2);
                    a.mov_imm64(RSI, uimm32);

                    a.mov64_rm(RAX, SCR2, offsetof(JitContext, syscall_helper));
                    a.call_r(RAX); // Returns r0 directly in RAX!

                    a.add64_ri(RSP, 16);
                    a.pop(SCR2); // ctx
                    a.pop(R10);  // r5
                    a.pop(R9);   // r4
                    a.pop(R8);   // r3
                    a.pop(RSI);  // r2
                    a.pop(RDI);  // r1

                    a.mov64_rm(CU_REG, SCR2, offsetof(JitContext, cu_remaining));
                    a.mov64_rm(SCR0, SCR2, offsetof(JitContext, error));
                    a.test64_rr(SCR0, SCR0);
                    emit_jcc(CC_NE, STUB_EPILOGUE_OK);
                }
                break;
            }

            case op::EXIT:
                emit_jmp(STUB_EXIT_DISP);
                break;

            default:
                break;
        }
    }

    // ------------------------------------------------------------------------
    // Shared Exit Dispatcher & Trap Stubs
    // ------------------------------------------------------------------------
    std::size_t stub_exit_disp = a.pos();
    {
        a.mov64_rm(SCR2, RSP, 0); // ctx
        a.mov64_rm(SCR0, SCR2, offsetof(JitContext, call_depth));
        a.test64_rr(SCR0, SCR0);
        emit_jcc(CC_E, STUB_EPILOGUE_OK);

        a.sub64_ri(SCR0, 1);
        a.mov64_mr(SCR2, offsetof(JitContext, call_depth), SCR0);

        a.mov64_rr(SCR1, SCR0);
        a.imul64_ri(SCR1, static_cast<std::int32_t>(sizeof(JitCallFrame)));
        a.mov64_rm(SCR2, SCR2, offsetof(JitContext, frames));
        a.add64_rr(SCR1, SCR2);

        a.mov64_rm(sbpf_reg(6),  SCR1, 0);
        a.mov64_rm(sbpf_reg(7),  SCR1, 8);
        a.mov64_rm(sbpf_reg(8),  SCR1, 16);
        a.mov64_rm(sbpf_reg(9),  SCR1, 24);
        a.mov64_rm(sbpf_reg(10), SCR1, 32);
        a.mov64_rm(SCR0,         SCR1, 40); // native return RIP
        a.jmp_r(SCR0);
    }

    auto emit_trap = [&](VmError err, bool zero_cu) -> std::size_t {
        std::size_t off = a.pos();
        a.mov64_rm(SCR2, RSP, 0);
        a.mov_imm64(SCR0, static_cast<std::uint64_t>(err));
        a.mov64_mr(SCR2, offsetof(JitContext, error), SCR0);
        if (zero_cu) a.xor32_rr(CU_REG, CU_REG);
        emit_jmp(STUB_EPILOGUE_OK);
        return off;
    };

    std::size_t stub_trap_cu    = emit_trap(VmError::ComputeUnitsExceeded, true);
    std::size_t stub_trap_div0  = emit_trap(VmError::DivideByZero, false);
    std::size_t stub_trap_oob   = emit_trap(VmError::AccessViolation, false);
    std::size_t stub_trap_depth = emit_trap(VmError::CallDepthExceeded, false);

    // Epilogue (restores callee-saved regs and returns cleanly to C++)
    std::size_t stub_epilogue_ok = a.pos();
    {
        a.mov64_rm(SCR2, RSP, 0); // ctx
        a.mov64_mr(SCR2, offsetof(JitContext, cu_remaining), CU_REG);
        a.mov64_mr(SCR2, offsetof(JitContext, return_value), sbpf_reg(0));
        a.add64_ri(RSP, 24);
        a.pop(R15);
        a.pop(R14);
        a.pop(R13);
        a.pop(R12);
        a.pop(RBP);
        a.pop(RBX);
        a.ret();
    }

    // Patch all branch & jump rel32 fixups
    for (const auto& fx : fixups) {
        std::size_t target_off = 0;
        if (fx.target >= 0) {
            target_off = pc_offset[static_cast<std::size_t>(fx.target)];
        } else {
            switch (fx.target) {
                case STUB_EPILOGUE_OK: target_off = stub_epilogue_ok; break;
                case STUB_TRAP_CU:     target_off = stub_trap_cu;     break;
                case STUB_TRAP_DIV0:   target_off = stub_trap_div0;   break;
                case STUB_TRAP_OOB:    target_off = stub_trap_oob;    break;
                case STUB_TRAP_DEPTH:  target_off = stub_trap_depth;  break;
                case STUB_EXIT_DISP:   target_off = stub_exit_disp;   break;
                default: break;
            }
        }
        a.patch_rel32(fx.disp_off, target_off);
    }

    // Allocate W^X RW -> RX executable page via mmap/mprotect
    out.code_size_  = a.code.size();
    const std::size_t page = 4096;
    out.alloc_size_ = (out.code_size_ + page - 1) & ~(page - 1);
    out.code_mem_   = ::mmap(nullptr, out.alloc_size_,
                             PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANON, -1, 0);
    if (out.code_mem_ == MAP_FAILED) {
        out.code_mem_ = nullptr;
        return out;
    }
    std::memcpy(out.code_mem_, a.code.data(), out.code_size_);
    ::mprotect(out.code_mem_, out.alloc_size_, PROT_READ | PROT_EXEC);
    return out;
}

#if defined(__clang__)
__attribute__((no_sanitize("function")))
#endif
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
    ctx.syscall_helper = reinterpret_cast<void*>(&jit_x64_dispatch_syscall);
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

#endif // defined(__x86_64__) || defined(_M_X64)

} // namespace solana::sbpf
