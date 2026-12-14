#pragma once
// ============================================================================
// engines/sbpf/sbpf_verifier.hpp — Static sBPF Verifier & Basic-Block Analyzer
// ============================================================================
// TEACHING NOTE:
// Before a single instruction executes (or gets JIT-compiled), Solana's sBPF
// verifier guarantees static safety invariants:
//   1. No invalid opcodes or out-of-range registers (r0..r10 only).
//   2. No instruction may write to `r10` (read-only frame pointer!).
//   3. All branch / internal-call targets land strictly within [0, len) AND
//      never land on the 2nd 64-bit word of a `LD_DW_IMM` instruction.
//   4. Division/modulo by immediate 0 is rejected statically.
//   5. Program cannot silently fall off the end without an `EXIT` or `JA`.
//
// BONUS FOR OUR OPTIMIZING JIT:
// During the same linear O(N) verification pass, we also compute the program's
// **Basic-Block Table** (`BasicBlock { start_pc, end_pc, insn_cost }`), which
// allows the ARM64 optimizing JIT to coalesce compute-unit metering to ONCE
// per basic block instead of once per instruction!
// ============================================================================

#include "sbpf_isa.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace solana::sbpf {

enum class VerifyError : std::uint8_t {
    Ok = 0,
    EmptyProgram,
    ProgramTooLarge,
    InvalidOpcode,
    InvalidRegister,
    WriteToFramePointer,
    TruncatedLddw,
    JumpOutOfBounds,
    JumpIntoLddwSecondSlot,
    DivisionByZeroImmediate,
    InvalidEndianImm,
    NoFinalExitOrJump,
};

struct BasicBlock {
    std::uint32_t start_pc{0};
    std::uint32_t end_pc{0};    // exclusive
    std::uint32_t insn_cost{0}; // exact number of sBPF instructions (LDDW counts as 1!)
    bool          has_side_exit_or_trap{false};
};

struct VerifiedProgram {
    std::vector<Insn>       insns;
    std::vector<BasicBlock> blocks;
    std::vector<std::uint8_t> is_bb_start; // 1 iff pc begins a basic block
    std::vector<std::uint8_t> is_lddw_hi;  // 1 iff pc is 2nd slot of LDDW
};

struct VerifyResult {
    VerifyError error{VerifyError::Ok};
    std::size_t error_pc{0};
    std::optional<VerifiedProgram> program;

    [[nodiscard]] bool ok() const noexcept { return error == VerifyError::Ok; }
};

[[nodiscard]] inline bool is_branch_op(std::uint8_t o) noexcept {
    switch (o) {
        case op::JA:
        case op::JEQ_IMM: case op::JEQ_REG:
        case op::JGT_IMM: case op::JGT_REG:
        case op::JGE_IMM: case op::JGE_REG:
        case op::JSET_IMM: case op::JSET_REG:
        case op::JNE_IMM: case op::JNE_REG:
        case op::JSGT_IMM: case op::JSGT_REG:
        case op::JSGE_IMM: case op::JSGE_REG:
        case op::JLT_IMM: case op::JLT_REG:
        case op::JLE_IMM: case op::JLE_REG:
        case op::JSLT_IMM: case op::JSLT_REG:
        case op::JSLE_IMM: case op::JSLE_REG:
            return true;
        default:
            return false;
    }
}

[[nodiscard]] inline VerifyResult verify_program(std::span<const Insn> code) {
    if (code.empty()) return {VerifyError::EmptyProgram, 0, std::nullopt};
    if (code.size() > PROG_MAX_INSNS) return {VerifyError::ProgramTooLarge, 0, std::nullopt};

    const std::size_t n = code.size();
    std::vector<std::uint8_t> is_lddw_hi(n, 0);
    std::vector<std::uint8_t> is_bb_start(n, 0);
    is_bb_start[0] = 1;

    // Pass 1: Opcode, register, LDDW, and immediate validation.
    for (std::size_t pc = 0; pc < n; ++pc) {
        const Insn& in = code[pc];
        const std::uint8_t d = in.dst();
        const std::uint8_t s = in.src();

        bool writes_dst = false;
        bool uses_src   = false;

        switch (in.opc) {
            case op::LD_DW_IMM:
                if (pc + 1 >= n) return {VerifyError::TruncatedLddw, pc, std::nullopt};
                writes_dst = true;
                is_lddw_hi[pc + 1] = 1;
                break;

            case op::LD_B_REG: case op::LD_H_REG: case op::LD_W_REG: case op::LD_DW_REG:
                writes_dst = true; uses_src = true;
                break;

            case op::ST_B_IMM: case op::ST_H_IMM: case op::ST_W_IMM: case op::ST_DW_IMM:
                // dst holds base pointer (read, not written)
                if (d > 10) return {VerifyError::InvalidRegister, pc, std::nullopt};
                break;

            case op::ST_B_REG: case op::ST_H_REG: case op::ST_W_REG: case op::ST_DW_REG:
                if (d > 10 || s > 10) return {VerifyError::InvalidRegister, pc, std::nullopt};
                break;

            case op::ADD32_IMM: case op::SUB32_IMM: case op::MUL32_IMM:
            case op::OR32_IMM:  case op::AND32_IMM: case op::LSH32_IMM: case op::RSH32_IMM:
            case op::NEG32:     case op::XOR32_IMM: case op::MOV32_IMM: case op::ARSH32_IMM:
            case op::ADD64_IMM: case op::SUB64_IMM: case op::MUL64_IMM:
            case op::OR64_IMM:  case op::AND64_IMM: case op::LSH64_IMM: case op::RSH64_IMM:
            case op::NEG64:     case op::XOR64_IMM: case op::MOV64_IMM: case op::ARSH64_IMM:
                writes_dst = true;
                break;

            case op::DIV32_IMM: case op::MOD32_IMM:
            case op::DIV64_IMM: case op::MOD64_IMM: case op::SDIV64_IMM:
                if (in.imm == 0) return {VerifyError::DivisionByZeroImmediate, pc, std::nullopt};
                writes_dst = true;
                break;

            case op::ADD32_REG: case op::SUB32_REG: case op::MUL32_REG: case op::DIV32_REG:
            case op::OR32_REG:  case op::AND32_REG: case op::LSH32_REG: case op::RSH32_REG:
            case op::MOD32_REG: case op::XOR32_REG: case op::MOV32_REG: case op::ARSH32_REG:
            case op::ADD64_REG: case op::SUB64_REG: case op::MUL64_REG: case op::DIV64_REG:
            case op::OR64_REG:  case op::AND64_REG: case op::LSH64_REG: case op::RSH64_REG:
            case op::MOD64_REG: case op::XOR64_REG: case op::MOV64_REG: case op::ARSH64_REG:
            case op::SDIV64_REG:
                writes_dst = true; uses_src = true;
                break;

            case op::LE: case op::BE:
                if (in.imm != 16 && in.imm != 32 && in.imm != 64) {
                    return {VerifyError::InvalidEndianImm, pc, std::nullopt};
                }
                writes_dst = true;
                break;

            case op::JA:
                break;

            case op::JEQ_IMM: case op::JGT_IMM: case op::JGE_IMM: case op::JSET_IMM:
            case op::JNE_IMM: case op::JSGT_IMM: case op::JSGE_IMM:
            case op::JLT_IMM: case op::JLE_IMM: case op::JSLT_IMM: case op::JSLE_IMM:
                if (d > 10) return {VerifyError::InvalidRegister, pc, std::nullopt};
                break;

            case op::JEQ_REG: case op::JGT_REG: case op::JGE_REG: case op::JSET_REG:
            case op::JNE_REG: case op::JSGT_REG: case op::JSGE_REG:
            case op::JLT_REG: case op::JLE_REG: case op::JSLT_REG: case op::JSLE_REG:
                if (d > 10 || s > 10) return {VerifyError::InvalidRegister, pc, std::nullopt};
                break;

            case op::CALL:
                if (s > 1) return {VerifyError::InvalidRegister, pc, std::nullopt};
                break;

            case op::EXIT:
                break;

            default:
                return {VerifyError::InvalidOpcode, pc, std::nullopt};
        }

        if (writes_dst) {
            if (d == 10) return {VerifyError::WriteToFramePointer, pc, std::nullopt};
            if (d > 10)  return {VerifyError::InvalidRegister, pc, std::nullopt};
        }
        if (uses_src && s > 10) {
            return {VerifyError::InvalidRegister, pc, std::nullopt};
        }

        if (in.opc == op::LD_DW_IMM) {
            ++pc; // Skip 2nd slot
        }
    }

    // Check final instruction cannot fall through off the end of bytecode.
    // Find last real instruction (could be pc = n-1, or n-2 if LDDW — which can't be last!).
    if (is_lddw_hi[n - 1]) return {VerifyError::NoFinalExitOrJump, n - 2, std::nullopt};
    if (code[n - 1].opc != op::EXIT && code[n - 1].opc != op::JA) {
        return {VerifyError::NoFinalExitOrJump, n - 1, std::nullopt};
    }

    // Pass 2: Validate all jump & internal call targets, and mark basic-block leaders.
    for (std::size_t pc = 0; pc < n; ++pc) {
        if (is_lddw_hi[pc]) continue;
        const Insn& in = code[pc];
        if (is_branch_op(in.opc)) {
            std::int64_t target = static_cast<std::int64_t>(pc) + 1 + static_cast<std::int64_t>(in.off);
            if (target < 0 || static_cast<std::size_t>(target) >= n) {
                return {VerifyError::JumpOutOfBounds, pc, std::nullopt};
            }
            if (is_lddw_hi[static_cast<std::size_t>(target)]) {
                return {VerifyError::JumpIntoLddwSecondSlot, pc, std::nullopt};
            }
            is_bb_start[static_cast<std::size_t>(target)] = 1;
            if (pc + 1 < n) is_bb_start[pc + 1] = 1;
        } else if (in.opc == op::CALL) {
            if (in.src() == 1) {
                std::int64_t target = static_cast<std::int64_t>(pc) + 1 + static_cast<std::int64_t>(in.imm);
                if (target < 0 || static_cast<std::size_t>(target) >= n) {
                    return {VerifyError::JumpOutOfBounds, pc, std::nullopt};
                }
                if (is_lddw_hi[static_cast<std::size_t>(target)]) {
                    return {VerifyError::JumpIntoLddwSecondSlot, pc, std::nullopt};
                }
                is_bb_start[static_cast<std::size_t>(target)] = 1;
            }
            if (pc + 1 < n) is_bb_start[pc + 1] = 1;
        } else if (in.opc == op::EXIT) {
            if (pc + 1 < n) is_bb_start[pc + 1] = 1;
        }
    }

    // Pass 3: Build basic blocks with exact instruction cost for CU coalescing.
    VerifiedProgram vp;
    vp.insns.assign(code.begin(), code.end());
    vp.is_bb_start = std::move(is_bb_start);
    vp.is_lddw_hi  = std::move(is_lddw_hi);

    std::size_t pc = 0;
    while (pc < n) {
        BasicBlock bb;
        bb.start_pc = static_cast<std::uint32_t>(pc);
        std::uint32_t cost = 0;
        do {
            const Insn& in = code[pc];
            ++cost;
            // Register division or memory ops can trap mid-block; flag for exact CU reporting
            if (in.opc == op::DIV32_REG || in.opc == op::MOD32_REG ||
                in.opc == op::DIV64_REG || in.opc == op::MOD64_REG || in.opc == op::SDIV64_REG ||
                in.opc == op::LD_B_REG  || in.opc == op::LD_H_REG  || in.opc == op::LD_W_REG  || in.opc == op::LD_DW_REG ||
                in.opc == op::ST_B_IMM  || in.opc == op::ST_H_IMM  || in.opc == op::ST_W_IMM  || in.opc == op::ST_DW_IMM ||
                in.opc == op::ST_B_REG  || in.opc == op::ST_H_REG  || in.opc == op::ST_W_REG  || in.opc == op::ST_DW_REG) {
                bb.has_side_exit_or_trap = true;
            }
            pc += (in.opc == op::LD_DW_IMM) ? 2 : 1;
        } while (pc < n && !vp.is_bb_start[pc]);
        bb.end_pc = static_cast<std::uint32_t>(pc);
        bb.insn_cost = cost;
        vp.blocks.push_back(bb);
    }

    return {VerifyError::Ok, 0, std::move(vp)};
}

} // namespace solana::sbpf
