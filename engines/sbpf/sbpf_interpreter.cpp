// ============================================================================
// engines/sbpf/sbpf_interpreter.cpp — Direct-Threaded sBPF Interpreter & Syscalls
// ============================================================================
// TEACHING NOTE:
// Instead of a giant `switch (insn.opc)` inside a `while` loop (which compiles
// to a single indirect branch that the CPU branch predictor constantly misses),
// we use GNU/Clang **computed goto** (`static const void* dispatch[256]`) with
// `goto *dispatch[insns[pc].opc]` at the end of each opcode handler!
// This is the exact technique Firedancer uses in `fd_vm_interp_core.c` because
// each opcode gets its own indirect-branch predictor slot in the CPU BTB.
//
// This interpreter also acts as our **bit-exact correctness oracle** for
// differential testing against the native ARM64 optimizing JIT!
// ============================================================================

#include "cryptography/sha256.hpp"
#include "sbpf_vm.hpp"

#include <bit>
#include <cstring>

namespace solana::sbpf {

namespace {

// Built-in Syscalls
std::uint64_t syscall_log_u64(SyscallContext& ctx,
                              std::uint64_t, std::uint64_t, std::uint64_t,
                              std::uint64_t, std::uint64_t, VmError& err) {
    constexpr std::uint64_t kCost = 100;
    if (ctx.cu_remaining < kCost) { err = VmError::ComputeUnitsExceeded; return 0; }
    ctx.cu_remaining -= kCost;
    return 0;
}

std::uint64_t syscall_memcpy(SyscallContext& ctx,
                             std::uint64_t dst_va, std::uint64_t src_va,
                             std::uint64_t len, std::uint64_t, std::uint64_t,
                             VmError& err) {
    std::uint64_t cost = 10 + (len / 8);
    if (ctx.cu_remaining < cost) { err = VmError::ComputeUnitsExceeded; return 0; }
    ctx.cu_remaining -= cost;
    if (len == 0) return 0;
    auto* dst = ctx.mem->translate(dst_va, len, true);
    auto* src = ctx.mem->translate(src_va, len, false);
    if (!dst || !src) { err = VmError::AccessViolation; return 0; }
    std::memmove(dst, src, len);
    return 0;
}

std::uint64_t syscall_memset(SyscallContext& ctx,
                             std::uint64_t dst_va, std::uint64_t val,
                             std::uint64_t len, std::uint64_t, std::uint64_t,
                             VmError& err) {
    std::uint64_t cost = 10 + (len / 8);
    if (ctx.cu_remaining < cost) { err = VmError::ComputeUnitsExceeded; return 0; }
    ctx.cu_remaining -= cost;
    if (len == 0) return 0;
    auto* dst = ctx.mem->translate(dst_va, len, true);
    if (!dst) { err = VmError::AccessViolation; return 0; }
    std::memset(dst, static_cast<int>(val & 0xFFU), len);
    return 0;
}

// sol_sha256(src_va, len, dst_va): hashes `len` bytes from guest memory into `dst_va[0..32]`
std::uint64_t syscall_sha256(SyscallContext& ctx,
                             std::uint64_t src_va, std::uint64_t len,
                             std::uint64_t dst_va, std::uint64_t, std::uint64_t,
                             VmError& err) {
    std::uint64_t cost = 85 + (len / 2);
    if (ctx.cu_remaining < cost) { err = VmError::ComputeUnitsExceeded; return 0; }
    ctx.cu_remaining -= cost;
    auto* src = ctx.mem->translate(src_va, len, false);
    auto* dst = ctx.mem->translate(dst_va, 32, true);
    if ((!src && len > 0) || !dst) { err = VmError::AccessViolation; return 0; }
    Hash h = crypto::Sha256::hash(src, len);
    std::memcpy(dst, h.data(), 32);
    return 0;
}

struct CallFrame {
    std::uint64_t saved_r[4]; // r6..r9
    std::uint64_t saved_r10;
    std::size_t   return_pc;
};

} // namespace

SyscallRegistry::SyscallRegistry() {
    register_syscall(syscalls::SOL_LOG_U64, &syscall_log_u64);
    register_syscall(syscalls::SOL_MEMCPY,  &syscall_memcpy);
    register_syscall(syscalls::SOL_MEMSET,  &syscall_memset);
    register_syscall(syscalls::SOL_SHA256,  &syscall_sha256);
}

VmResult execute_interpreter(const VerifiedProgram& prog,
                             MemoryTable& mem,
                             const SyscallRegistry& syscalls,
                             std::uint64_t cu_budget,
                             void* user_data) noexcept {
    const Insn* code = prog.insns.data();
    std::uint64_t r[11]{};
    // Solana ABI: r1 = MM_INPUT_START, r10 = top of first stack frame
    r[1]  = MM_INPUT_START;
    r[10] = MM_STACK_START + STACK_FRAME_SIZE;

    CallFrame frames[MAX_CALL_DEPTH];
    std::size_t depth = 0;

    std::size_t   pc = 0;
    std::uint64_t cu = cu_budget;
    std::uint64_t ic = 0;

    // Build 256-entry direct-threaded dispatch table
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wgnu-label-as-value"
#endif

    static const void* dispatch[256] = {
        /* 0x00 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_add32_imm, &&op_ja,      &&op_bad, &&op_add64_imm,
        /* 0x08 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_add32_reg, &&op_bad,     &&op_bad, &&op_add64_reg,
        /* 0x10 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_sub32_imm, &&op_jeq_imm, &&op_bad, &&op_sub64_imm,
        /* 0x18 */ &&op_lddw,&&op_bad, &&op_bad, &&op_bad, &&op_sub32_reg, &&op_jeq_reg, &&op_bad, &&op_sub64_reg,
        /* 0x20 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_mul32_imm, &&op_jgt_imm, &&op_bad, &&op_mul64_imm,
        /* 0x28 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_mul32_reg, &&op_jgt_reg, &&op_bad, &&op_mul64_reg,
        /* 0x30 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_div32_imm, &&op_jge_imm, &&op_bad, &&op_div64_imm,
        /* 0x38 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_div32_reg, &&op_jge_reg, &&op_bad, &&op_div64_reg,
        /* 0x40 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_or32_imm,  &&op_jset_imm,&&op_bad, &&op_or64_imm,
        /* 0x48 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_or32_reg,  &&op_jset_reg,&&op_bad, &&op_or64_reg,
        /* 0x50 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_and32_imm, &&op_jne_imm, &&op_bad, &&op_and64_imm,
        /* 0x58 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_and32_reg, &&op_jne_reg, &&op_bad, &&op_and64_reg,
        /* 0x60 */ &&op_bad, &&op_ldw, &&op_stw_imm, &&op_stw_reg, &&op_lsh32_imm, &&op_jsgt_imm, &&op_bad, &&op_lsh64_imm,
        /* 0x68 */ &&op_bad, &&op_ldh, &&op_sth_imm, &&op_sth_reg, &&op_lsh32_reg, &&op_jsgt_reg, &&op_bad, &&op_lsh64_reg,
        /* 0x70 */ &&op_bad, &&op_ldb, &&op_stb_imm, &&op_stb_reg, &&op_rsh32_imm, &&op_jsge_imm, &&op_bad, &&op_rsh64_imm,
        /* 0x78 */ &&op_bad, &&op_lddw_reg, &&op_stdw_imm, &&op_stdw_reg, &&op_rsh32_reg, &&op_jsge_reg, &&op_bad, &&op_rsh64_reg,
        /* 0x80 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_neg32,     &&op_call,    &&op_bad, &&op_neg64,
        /* 0x88 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_bad,       &&op_bad,     &&op_bad, &&op_bad,
        /* 0x90 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_mod32_imm, &&op_exit,    &&op_bad, &&op_mod64_imm,
        /* 0x98 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_mod32_reg, &&op_bad,     &&op_bad, &&op_mod64_reg,
        /* 0xA0 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_xor32_imm, &&op_jlt_imm, &&op_bad, &&op_xor64_imm,
        /* 0xA8 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_xor32_reg, &&op_jlt_reg, &&op_bad, &&op_xor64_reg,
        /* 0xB0 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_mov32_imm, &&op_jle_imm, &&op_bad, &&op_mov64_imm,
        /* 0xB8 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_mov32_reg, &&op_jle_reg, &&op_bad, &&op_mov64_reg,
        /* 0xC0 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_arsh32_imm,&&op_jslt_imm,&&op_bad, &&op_arsh64_imm,
        /* 0xC8 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_arsh32_reg,&&op_jslt_reg,&&op_bad, &&op_arsh64_reg,
        /* 0xD0 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_le,        &&op_jsle_imm,&&op_bad, &&op_sdiv64_imm,
        /* 0xD8 */ &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_be,        &&op_jsle_reg,&&op_bad, &&op_sdiv64_reg,
        /* 0xE0..0xFF */
        &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_bad,
        &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_bad,
        &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_bad,
        &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_bad, &&op_bad,
    };

    Insn insn;
    std::uint8_t d, s;

#define DISPATCH() do {                                                 \
    if (cu == 0) [[unlikely]] {                                         \
        return {VmError::ComputeUnitsExceeded, 0, ic, 0};               \
    }                                                                   \
    --cu; ++ic;                                                         \
    insn = code[pc++];                                                  \
    d = insn.dst(); s = insn.src();                                     \
    goto *dispatch[insn.opc];                                           \
} while (0)

    DISPATCH();

op_lddw: {
    std::uint64_t lo = static_cast<std::uint32_t>(insn.imm);
    std::uint64_t hi = static_cast<std::uint32_t>(code[pc++].imm);
    r[d] = lo | (hi << 32);
    DISPATCH();
}

// Memory Loads
op_ldb: {
    auto* p = mem.translate(r[s] + static_cast<std::int64_t>(insn.off), 1, false);
    if (!p) [[unlikely]] return {VmError::AccessViolation, 0, ic, cu};
    r[d] = *p;
    DISPATCH();
}
op_ldh: {
    auto* p = mem.translate(r[s] + static_cast<std::int64_t>(insn.off), 2, false);
    if (!p) [[unlikely]] return {VmError::AccessViolation, 0, ic, cu};
    std::uint16_t v; std::memcpy(&v, p, 2); r[d] = v;
    DISPATCH();
}
op_ldw: {
    auto* p = mem.translate(r[s] + static_cast<std::int64_t>(insn.off), 4, false);
    if (!p) [[unlikely]] return {VmError::AccessViolation, 0, ic, cu};
    std::uint32_t v; std::memcpy(&v, p, 4); r[d] = v;
    DISPATCH();
}
op_lddw_reg: {
    auto* p = mem.translate(r[s] + static_cast<std::int64_t>(insn.off), 8, false);
    if (!p) [[unlikely]] return {VmError::AccessViolation, 0, ic, cu};
    std::uint64_t v; std::memcpy(&v, p, 8); r[d] = v;
    DISPATCH();
}

// Memory Stores (imm)
op_stb_imm: {
    auto* p = mem.translate(r[d] + static_cast<std::int64_t>(insn.off), 1, true);
    if (!p) [[unlikely]] return {VmError::AccessViolation, 0, ic, cu};
    *p = static_cast<std::uint8_t>(insn.imm);
    DISPATCH();
}
op_sth_imm: {
    auto* p = mem.translate(r[d] + static_cast<std::int64_t>(insn.off), 2, true);
    if (!p) [[unlikely]] return {VmError::AccessViolation, 0, ic, cu};
    std::uint16_t v = static_cast<std::uint16_t>(insn.imm); std::memcpy(p, &v, 2);
    DISPATCH();
}
op_stw_imm: {
    auto* p = mem.translate(r[d] + static_cast<std::int64_t>(insn.off), 4, true);
    if (!p) [[unlikely]] return {VmError::AccessViolation, 0, ic, cu};
    std::uint32_t v = static_cast<std::uint32_t>(insn.imm); std::memcpy(p, &v, 4);
    DISPATCH();
}
op_stdw_imm: {
    auto* p = mem.translate(r[d] + static_cast<std::int64_t>(insn.off), 8, true);
    if (!p) [[unlikely]] return {VmError::AccessViolation, 0, ic, cu};
    std::uint64_t v = static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm));
    std::memcpy(p, &v, 8);
    DISPATCH();
}

// Memory Stores (reg)
op_stb_reg: {
    auto* p = mem.translate(r[d] + static_cast<std::int64_t>(insn.off), 1, true);
    if (!p) [[unlikely]] return {VmError::AccessViolation, 0, ic, cu};
    *p = static_cast<std::uint8_t>(r[s]);
    DISPATCH();
}
op_sth_reg: {
    auto* p = mem.translate(r[d] + static_cast<std::int64_t>(insn.off), 2, true);
    if (!p) [[unlikely]] return {VmError::AccessViolation, 0, ic, cu};
    std::uint16_t v = static_cast<std::uint16_t>(r[s]); std::memcpy(p, &v, 2);
    DISPATCH();
}
op_stw_reg: {
    auto* p = mem.translate(r[d] + static_cast<std::int64_t>(insn.off), 4, true);
    if (!p) [[unlikely]] return {VmError::AccessViolation, 0, ic, cu};
    std::uint32_t v = static_cast<std::uint32_t>(r[s]); std::memcpy(p, &v, 4);
    DISPATCH();
}
op_stdw_reg: {
    auto* p = mem.translate(r[d] + static_cast<std::int64_t>(insn.off), 8, true);
    if (!p) [[unlikely]] return {VmError::AccessViolation, 0, ic, cu};
    std::uint64_t v = r[s]; std::memcpy(p, &v, 8);
    DISPATCH();
}

// 32-bit ALU (zero-extends to 64-bit)
op_add32_imm:  r[d] = static_cast<std::uint32_t>(r[d]) + static_cast<std::uint32_t>(insn.imm); DISPATCH();
op_add32_reg:  r[d] = static_cast<std::uint32_t>(r[d]) + static_cast<std::uint32_t>(r[s]);     DISPATCH();
op_sub32_imm:  r[d] = static_cast<std::uint32_t>(r[d]) - static_cast<std::uint32_t>(insn.imm); DISPATCH();
op_sub32_reg:  r[d] = static_cast<std::uint32_t>(r[d]) - static_cast<std::uint32_t>(r[s]);     DISPATCH();
op_mul32_imm:  r[d] = static_cast<std::uint32_t>(r[d]) * static_cast<std::uint32_t>(insn.imm); DISPATCH();
op_mul32_reg:  r[d] = static_cast<std::uint32_t>(r[d]) * static_cast<std::uint32_t>(r[s]);     DISPATCH();
op_div32_imm:  r[d] = static_cast<std::uint32_t>(r[d]) / static_cast<std::uint32_t>(insn.imm); DISPATCH();
op_div32_reg: {
    std::uint32_t denom = static_cast<std::uint32_t>(r[s]);
    if (denom == 0) [[unlikely]] return {VmError::DivideByZero, 0, ic, cu};
    r[d] = static_cast<std::uint32_t>(r[d]) / denom;
    DISPATCH();
}
op_or32_imm:   r[d] = static_cast<std::uint32_t>(r[d]) | static_cast<std::uint32_t>(insn.imm); DISPATCH();
op_or32_reg:   r[d] = static_cast<std::uint32_t>(r[d]) | static_cast<std::uint32_t>(r[s]);     DISPATCH();
op_and32_imm:  r[d] = static_cast<std::uint32_t>(r[d]) & static_cast<std::uint32_t>(insn.imm); DISPATCH();
op_and32_reg:  r[d] = static_cast<std::uint32_t>(r[d]) & static_cast<std::uint32_t>(r[s]);     DISPATCH();
op_lsh32_imm:  r[d] = static_cast<std::uint32_t>(r[d]) << (insn.imm & 31);                     DISPATCH();
op_lsh32_reg:  r[d] = static_cast<std::uint32_t>(r[d]) << (r[s] & 31);                         DISPATCH();
op_rsh32_imm:  r[d] = static_cast<std::uint32_t>(r[d]) >> (insn.imm & 31);                     DISPATCH();
op_rsh32_reg:  r[d] = static_cast<std::uint32_t>(r[d]) >> (r[s] & 31);                         DISPATCH();
op_neg32:      r[d] = static_cast<std::uint32_t>(-static_cast<std::int32_t>(r[d]));            DISPATCH();
op_mod32_imm:  r[d] = static_cast<std::uint32_t>(r[d]) % static_cast<std::uint32_t>(insn.imm); DISPATCH();
op_mod32_reg: {
    std::uint32_t denom = static_cast<std::uint32_t>(r[s]);
    if (denom == 0) [[unlikely]] return {VmError::DivideByZero, 0, ic, cu};
    r[d] = static_cast<std::uint32_t>(r[d]) % denom;
    DISPATCH();
}
op_xor32_imm:  r[d] = static_cast<std::uint32_t>(r[d]) ^ static_cast<std::uint32_t>(insn.imm); DISPATCH();
op_xor32_reg:  r[d] = static_cast<std::uint32_t>(r[d]) ^ static_cast<std::uint32_t>(r[s]);     DISPATCH();
op_mov32_imm:  r[d] = static_cast<std::uint32_t>(insn.imm);                                    DISPATCH();
op_mov32_reg:  r[d] = static_cast<std::uint32_t>(r[s]);                                        DISPATCH();
op_arsh32_imm: r[d] = static_cast<std::uint32_t>(static_cast<std::int32_t>(r[d]) >> (insn.imm & 31)); DISPATCH();
op_arsh32_reg: r[d] = static_cast<std::uint32_t>(static_cast<std::int32_t>(r[d]) >> (r[s] & 31));     DISPATCH();

op_le:
    if (insn.imm == 16)      r[d] = static_cast<std::uint16_t>(r[d]);
    else if (insn.imm == 32) r[d] = static_cast<std::uint32_t>(r[d]);
    DISPATCH();

op_be:
    if (insn.imm == 16)      r[d] = __builtin_bswap16(static_cast<std::uint16_t>(r[d]));
    else if (insn.imm == 32) r[d] = __builtin_bswap32(static_cast<std::uint32_t>(r[d]));
    else if (insn.imm == 64) r[d] = __builtin_bswap64(r[d]);
    DISPATCH();

// 64-bit ALU (sign-extended 32-bit immediates per eBPF/sBPF spec!)
op_add64_imm:  r[d] += static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm)); DISPATCH();
op_add64_reg:  r[d] += r[s];                                                            DISPATCH();
op_sub64_imm:  r[d] -= static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm)); DISPATCH();
op_sub64_reg:  r[d] -= r[s];                                                            DISPATCH();
op_mul64_imm:  r[d] *= static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm)); DISPATCH();
op_mul64_reg:  r[d] *= r[s];                                                            DISPATCH();
op_div64_imm:  r[d] /= static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm)); DISPATCH();
op_div64_reg:
    if (r[s] == 0) [[unlikely]] return {VmError::DivideByZero, 0, ic, cu};
    r[d] /= r[s];
    DISPATCH();
op_sdiv64_imm: {
    std::int64_t denom = static_cast<std::int64_t>(insn.imm);
    std::int64_t num   = static_cast<std::int64_t>(r[d]);
    if (num == INT64_MIN && denom == -1) return {VmError::DivideByZero, 0, ic, cu};
    r[d] = static_cast<std::uint64_t>(num / denom);
    DISPATCH();
}
op_sdiv64_reg: {
    std::int64_t denom = static_cast<std::int64_t>(r[s]);
    std::int64_t num   = static_cast<std::int64_t>(r[d]);
    if (denom == 0 || (num == INT64_MIN && denom == -1)) [[unlikely]] return {VmError::DivideByZero, 0, ic, cu};
    r[d] = static_cast<std::uint64_t>(num / denom);
    DISPATCH();
}
op_or64_imm:   r[d] |= static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm)); DISPATCH();
op_or64_reg:   r[d] |= r[s];                                                            DISPATCH();
op_and64_imm:  r[d] &= static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm)); DISPATCH();
op_and64_reg:  r[d] &= r[s];                                                            DISPATCH();
op_lsh64_imm:  r[d] <<= (insn.imm & 63);                                                DISPATCH();
op_lsh64_reg:  r[d] <<= (r[s] & 63);                                                    DISPATCH();
op_rsh64_imm:  r[d] >>= (insn.imm & 63);                                                DISPATCH();
op_rsh64_reg:  r[d] >>= (r[s] & 63);                                                    DISPATCH();
op_neg64:      r[d] = static_cast<std::uint64_t>(-static_cast<std::int64_t>(r[d]));     DISPATCH();
op_mod64_imm:  r[d] %= static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm)); DISPATCH();
op_mod64_reg:
    if (r[s] == 0) [[unlikely]] return {VmError::DivideByZero, 0, ic, cu};
    r[d] %= r[s];
    DISPATCH();
op_xor64_imm:  r[d] ^= static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm)); DISPATCH();
op_xor64_reg:  r[d] ^= r[s];                                                            DISPATCH();
op_mov64_imm:  r[d] = static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm));  DISPATCH();
op_mov64_reg:  r[d] = r[s];                                                             DISPATCH();
op_arsh64_imm: r[d] = static_cast<std::uint64_t>(static_cast<std::int64_t>(r[d]) >> (insn.imm & 63)); DISPATCH();
op_arsh64_reg: r[d] = static_cast<std::uint64_t>(static_cast<std::int64_t>(r[d]) >> (r[s] & 63));     DISPATCH();

// Control Flow
op_ja:       pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jeq_imm:  if (r[d] == static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm))) pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jeq_reg:  if (r[d] == r[s])                                                            pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jgt_imm:  if (r[d] >  static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm))) pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jgt_reg:  if (r[d] >  r[s])                                                            pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jge_imm:  if (r[d] >= static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm))) pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jge_reg:  if (r[d] >= r[s])                                                            pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jset_imm: if (r[d] &  static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm))) pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jset_reg: if (r[d] &  r[s])                                                            pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jne_imm:  if (r[d] != static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm))) pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jne_reg:  if (r[d] != r[s])                                                            pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jsgt_imm: if (static_cast<std::int64_t>(r[d]) >  static_cast<std::int64_t>(insn.imm))  pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jsgt_reg: if (static_cast<std::int64_t>(r[d]) >  static_cast<std::int64_t>(r[s]))      pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jsge_imm: if (static_cast<std::int64_t>(r[d]) >= static_cast<std::int64_t>(insn.imm))  pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jsge_reg: if (static_cast<std::int64_t>(r[d]) >= static_cast<std::int64_t>(r[s]))      pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jlt_imm:  if (r[d] <  static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm))) pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jlt_reg:  if (r[d] <  r[s])                                                            pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jle_imm:  if (r[d] <= static_cast<std::uint64_t>(static_cast<std::int64_t>(insn.imm))) pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jle_reg:  if (r[d] <= r[s])                                                            pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jslt_imm: if (static_cast<std::int64_t>(r[d]) <  static_cast<std::int64_t>(insn.imm))  pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jslt_reg: if (static_cast<std::int64_t>(r[d]) <  static_cast<std::int64_t>(r[s]))      pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jsle_imm: if (static_cast<std::int64_t>(r[d]) <= static_cast<std::int64_t>(insn.imm))  pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();
op_jsle_reg: if (static_cast<std::int64_t>(r[d]) <= static_cast<std::int64_t>(r[s]))      pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.off); DISPATCH();

op_call:
    if (s == 1) {
        // Internal PC-relative call
        if (depth >= MAX_CALL_DEPTH) [[unlikely]] return {VmError::CallDepthExceeded, 0, ic, cu};
        frames[depth].saved_r[0] = r[6];
        frames[depth].saved_r[1] = r[7];
        frames[depth].saved_r[2] = r[8];
        frames[depth].saved_r[3] = r[9];
        frames[depth].saved_r10  = r[10];
        frames[depth].return_pc  = pc;
        ++depth;
        r[10] += STACK_FRAME_SIZE;
        pc = static_cast<std::size_t>(static_cast<std::int64_t>(pc) + insn.imm);
    } else {
        auto fn = syscalls.lookup(static_cast<std::uint32_t>(insn.imm));
        if (!fn) [[unlikely]] return {VmError::UnknownSyscall, 0, ic, cu};
        SyscallContext sctx{&mem, cu, user_data};
        VmError serr = VmError::Ok;
        r[0] = fn(sctx, r[1], r[2], r[3], r[4], r[5], serr);
        cu = sctx.cu_remaining;
        if (serr != VmError::Ok) [[unlikely]] return {serr, 0, ic, cu};
    }
    DISPATCH();

op_exit:
    if (depth == 0) {
        return {VmError::Ok, r[0], ic, cu};
    }
    --depth;
    r[6]  = frames[depth].saved_r[0];
    r[7]  = frames[depth].saved_r[1];
    r[8]  = frames[depth].saved_r[2];
    r[9]  = frames[depth].saved_r[3];
    r[10] = frames[depth].saved_r10;
    pc    = frames[depth].return_pc;
    DISPATCH();

op_bad:
    return {VmError::InvalidProgram, 0, ic, cu};

#undef DISPATCH
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
}

} // namespace solana::sbpf
