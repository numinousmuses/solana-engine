#pragma once
// ============================================================================
// engines/sbpf/sbpf_isa.hpp — Canonical Solana sBPF Instruction Set & Builder
// ============================================================================
// TEACHING NOTE:
// Every sBPF instruction is a fixed 64-bit (8-byte) little-endian word:
//   byte 0:    opcode (class | source/size | operation)
//   byte 1:    dst_reg (bits 0..3) | src_reg (bits 4..7)
//   bytes 2-3: off (signed 16-bit offset: memory displacement or branch rel PC)
//   bytes 4-7: imm (signed 32-bit immediate)
//
// The only double-width (16-byte) instruction is `LD_DW_IMM` (0x18), which
// loads a full 64-bit immediate by concatenating `slot[pc].imm` (low 32 bits)
// with `slot[pc+1].imm` (high 32 bits).
//
// Solana Virtual Memory Map (4 GiB region stride -> upper 32 bits = region ID!):
//   Region 0 (0x0_0000_0000): Reserved / Rodata (v3)
//   Region 1 (0x1_0000_0000): Program bytecode & rodata (Read-Only)
//   Region 2 (0x2_0000_0000): Call stack (64 frames × 4096B, Read/Write)
//   Region 3 (0x3_0000_0000): Program heap (32 KiB..256 KiB, Read/Write)
//   Region 4 (0x4_0000_0000): Serialized transaction account input (Read/Write)
// ============================================================================

#include <cstdint>
#include <cstring>
#include <vector>

namespace solana::sbpf {

inline constexpr std::size_t   PROG_MAX_INSNS    = 65'536;
inline constexpr std::size_t   STACK_FRAME_SIZE  = 4096;
inline constexpr std::size_t   MAX_CALL_DEPTH    = 64;
inline constexpr std::uint64_t MM_REGION_SIZE    = 1ULL << 32;
inline constexpr std::uint64_t MM_RODATA_START   = 0ULL * MM_REGION_SIZE;
inline constexpr std::uint64_t MM_BYTECODE_START = 1ULL * MM_REGION_SIZE;
inline constexpr std::uint64_t MM_STACK_START    = 2ULL * MM_REGION_SIZE;
inline constexpr std::uint64_t MM_HEAP_START     = 3ULL * MM_REGION_SIZE;
inline constexpr std::uint64_t MM_INPUT_START    = 4ULL * MM_REGION_SIZE;

// Exact sBPF opcodes verified against `baselines/sbpf/src/ebpf.rs`
namespace op {
// Memory loads/stores
inline constexpr std::uint8_t LD_DW_IMM  = 0x18;
inline constexpr std::uint8_t LD_B_REG   = 0x71;
inline constexpr std::uint8_t LD_H_REG   = 0x69;
inline constexpr std::uint8_t LD_W_REG   = 0x61;
inline constexpr std::uint8_t LD_DW_REG  = 0x79;
inline constexpr std::uint8_t ST_B_IMM   = 0x72;
inline constexpr std::uint8_t ST_H_IMM   = 0x6A;
inline constexpr std::uint8_t ST_W_IMM   = 0x62;
inline constexpr std::uint8_t ST_DW_IMM  = 0x7A;
inline constexpr std::uint8_t ST_B_REG   = 0x73;
inline constexpr std::uint8_t ST_H_REG   = 0x6B;
inline constexpr std::uint8_t ST_W_REG   = 0x63;
inline constexpr std::uint8_t ST_DW_REG  = 0x7B;

// 32-bit ALU (zero-extends result to 64 bits in sBPF!)
inline constexpr std::uint8_t ADD32_IMM  = 0x04;
inline constexpr std::uint8_t ADD32_REG  = 0x0C;
inline constexpr std::uint8_t SUB32_IMM  = 0x14;
inline constexpr std::uint8_t SUB32_REG  = 0x1C;
inline constexpr std::uint8_t MUL32_IMM  = 0x24;
inline constexpr std::uint8_t MUL32_REG  = 0x2C;
inline constexpr std::uint8_t DIV32_IMM  = 0x34;
inline constexpr std::uint8_t DIV32_REG  = 0x3C;
inline constexpr std::uint8_t OR32_IMM   = 0x44;
inline constexpr std::uint8_t OR32_REG   = 0x4C;
inline constexpr std::uint8_t AND32_IMM  = 0x54;
inline constexpr std::uint8_t AND32_REG  = 0x5C;
inline constexpr std::uint8_t LSH32_IMM  = 0x64;
inline constexpr std::uint8_t LSH32_REG  = 0x6C;
inline constexpr std::uint8_t RSH32_IMM  = 0x74;
inline constexpr std::uint8_t RSH32_REG  = 0x7C;
inline constexpr std::uint8_t NEG32      = 0x84;
inline constexpr std::uint8_t MOD32_IMM  = 0x94;
inline constexpr std::uint8_t MOD32_REG  = 0x9C;
inline constexpr std::uint8_t XOR32_IMM  = 0xA4;
inline constexpr std::uint8_t XOR32_REG  = 0xAC;
inline constexpr std::uint8_t MOV32_IMM  = 0xB4;
inline constexpr std::uint8_t MOV32_REG  = 0xBC;
inline constexpr std::uint8_t ARSH32_IMM = 0xC4;
inline constexpr std::uint8_t ARSH32_REG = 0xCC;
inline constexpr std::uint8_t LE         = 0xD4;
inline constexpr std::uint8_t BE         = 0xDC;

// 64-bit ALU
inline constexpr std::uint8_t ADD64_IMM  = 0x07;
inline constexpr std::uint8_t ADD64_REG  = 0x0F;
inline constexpr std::uint8_t SUB64_IMM  = 0x17;
inline constexpr std::uint8_t SUB64_REG  = 0x1F;
inline constexpr std::uint8_t MUL64_IMM  = 0x27;
inline constexpr std::uint8_t MUL64_REG  = 0x2F;
inline constexpr std::uint8_t DIV64_IMM  = 0x37;
inline constexpr std::uint8_t DIV64_REG  = 0x3F;
inline constexpr std::uint8_t OR64_IMM   = 0x47;
inline constexpr std::uint8_t OR64_REG   = 0x4F;
inline constexpr std::uint8_t AND64_IMM  = 0x57;
inline constexpr std::uint8_t AND64_REG  = 0x5F;
inline constexpr std::uint8_t LSH64_IMM  = 0x67;
inline constexpr std::uint8_t LSH64_REG  = 0x6F;
inline constexpr std::uint8_t RSH64_IMM  = 0x77;
inline constexpr std::uint8_t RSH64_REG  = 0x7F;
inline constexpr std::uint8_t NEG64      = 0x87;
inline constexpr std::uint8_t MOD64_IMM  = 0x97;
inline constexpr std::uint8_t MOD64_REG  = 0x9F;
inline constexpr std::uint8_t XOR64_IMM  = 0xA7;
inline constexpr std::uint8_t XOR64_REG  = 0xAF;
inline constexpr std::uint8_t MOV64_IMM  = 0xB7;
inline constexpr std::uint8_t MOV64_REG  = 0xBF;
inline constexpr std::uint8_t ARSH64_IMM = 0xC7;
inline constexpr std::uint8_t ARSH64_REG = 0xCF;
inline constexpr std::uint8_t SDIV64_IMM = 0xD7; // sBPF signed 64-bit div (extension)
inline constexpr std::uint8_t SDIV64_REG = 0xDF;

// Jumps & Control Flow (64-bit comparisons)
inline constexpr std::uint8_t JA         = 0x05;
inline constexpr std::uint8_t JEQ_IMM    = 0x15;
inline constexpr std::uint8_t JEQ_REG    = 0x1D;
inline constexpr std::uint8_t JGT_IMM    = 0x25;
inline constexpr std::uint8_t JGT_REG    = 0x2D;
inline constexpr std::uint8_t JGE_IMM    = 0x35;
inline constexpr std::uint8_t JGE_REG    = 0x3D;
inline constexpr std::uint8_t JSET_IMM   = 0x45;
inline constexpr std::uint8_t JSET_REG   = 0x4D;
inline constexpr std::uint8_t JNE_IMM    = 0x55;
inline constexpr std::uint8_t JNE_REG    = 0x5D;
inline constexpr std::uint8_t JSGT_IMM   = 0x65;
inline constexpr std::uint8_t JSGT_REG   = 0x6D;
inline constexpr std::uint8_t JSGE_IMM   = 0x75;
inline constexpr std::uint8_t JSGE_REG   = 0x7D;
inline constexpr std::uint8_t CALL       = 0x85; // src==0: syscall(imm); src==1: internal PC-rel call
inline constexpr std::uint8_t CALLX      = 0x8D; // indirect call via register
inline constexpr std::uint8_t EXIT       = 0x95;
inline constexpr std::uint8_t JLT_IMM    = 0xA5;
inline constexpr std::uint8_t JLT_REG    = 0xAD;
inline constexpr std::uint8_t JLE_IMM    = 0xB5;
inline constexpr std::uint8_t JLE_REG    = 0xBD;
inline constexpr std::uint8_t JSLT_IMM   = 0xC5;
inline constexpr std::uint8_t JSLT_REG   = 0xCD;
inline constexpr std::uint8_t JSLE_IMM   = 0xD5;
inline constexpr std::uint8_t JSLE_REG   = 0xDD;
} // namespace op

struct Insn {
    std::uint8_t opc{0};
    std::uint8_t regs{0}; // low nibble = dst (0..10), high nibble = src (0..10)
    std::int16_t off{0};
    std::int32_t imm{0};

    [[nodiscard]] constexpr std::uint8_t dst() const noexcept { return regs & 0x0FU; }
    [[nodiscard]] constexpr std::uint8_t src() const noexcept { return regs >> 4; }

    [[nodiscard]] static constexpr Insn make(std::uint8_t o, std::uint8_t d,
                                             std::uint8_t s, std::int16_t offset,
                                             std::int32_t immediate) noexcept {
        return Insn{o, static_cast<std::uint8_t>((s << 4) | (d & 0x0FU)), offset, immediate};
    }
};

static_assert(sizeof(Insn) == 8);

// ----------------------------------------------------------------------------
// Fluent sBPF Program Assembler (ideal for writing clean readable contracts,
// unit tests, and matching benchmarks against Anza sBPF byte-for-byte!)
// ----------------------------------------------------------------------------
class ProgramBuilder {
public:
    std::size_t pc() const noexcept { return code_.size(); }

    ProgramBuilder& emit(std::uint8_t o, std::uint8_t d = 0, std::uint8_t s = 0,
                         std::int16_t off = 0, std::int32_t imm = 0) {
        code_.push_back(Insn::make(o, d, s, off, imm));
        return *this;
    }

    ProgramBuilder& lddw(std::uint8_t d, std::uint64_t imm64) {
        code_.push_back(Insn::make(op::LD_DW_IMM, d, 0, 0, static_cast<std::int32_t>(imm64 & 0xFFFFFFFFULL)));
        code_.push_back(Insn::make(0, 0, 0, 0, static_cast<std::int32_t>(imm64 >> 32)));
        return *this;
    }

    ProgramBuilder& mov64_imm(std::uint8_t d, std::int32_t imm) { return emit(op::MOV64_IMM, d, 0, 0, imm); }
    ProgramBuilder& mov64_reg(std::uint8_t d, std::uint8_t s)   { return emit(op::MOV64_REG, d, s); }
    ProgramBuilder& add64_imm(std::uint8_t d, std::int32_t imm) { return emit(op::ADD64_IMM, d, 0, 0, imm); }
    ProgramBuilder& add64_reg(std::uint8_t d, std::uint8_t s)   { return emit(op::ADD64_REG, d, s); }
    ProgramBuilder& sub64_imm(std::uint8_t d, std::int32_t imm) { return emit(op::SUB64_IMM, d, 0, 0, imm); }
    ProgramBuilder& sub64_reg(std::uint8_t d, std::uint8_t s)   { return emit(op::SUB64_REG, d, s); }
    ProgramBuilder& mul64_imm(std::uint8_t d, std::int32_t imm) { return emit(op::MUL64_IMM, d, 0, 0, imm); }
    ProgramBuilder& mul64_reg(std::uint8_t d, std::uint8_t s)   { return emit(op::MUL64_REG, d, s); }
    ProgramBuilder& div64_imm(std::uint8_t d, std::int32_t imm) { return emit(op::DIV64_IMM, d, 0, 0, imm); }
    ProgramBuilder& div64_reg(std::uint8_t d, std::uint8_t s)   { return emit(op::DIV64_REG, d, s); }
    ProgramBuilder& mod64_imm(std::uint8_t d, std::int32_t imm) { return emit(op::MOD64_IMM, d, 0, 0, imm); }
    ProgramBuilder& xor64_reg(std::uint8_t d, std::uint8_t s)   { return emit(op::XOR64_REG, d, s); }
    ProgramBuilder& xor64_imm(std::uint8_t d, std::int32_t imm) { return emit(op::XOR64_IMM, d, 0, 0, imm); }
    ProgramBuilder& and64_imm(std::uint8_t d, std::int32_t imm) { return emit(op::AND64_IMM, d, 0, 0, imm); }
    ProgramBuilder& or64_imm(std::uint8_t d, std::int32_t imm)  { return emit(op::OR64_IMM,  d, 0, 0, imm); }
    ProgramBuilder& lsh64_imm(std::uint8_t d, std::int32_t imm) { return emit(op::LSH64_IMM, d, 0, 0, imm); }
    ProgramBuilder& rsh64_imm(std::uint8_t d, std::int32_t imm) { return emit(op::RSH64_IMM, d, 0, 0, imm); }

    ProgramBuilder& ldxdw(std::uint8_t d, std::uint8_t s, std::int16_t off = 0) { return emit(op::LD_DW_REG, d, s, off); }
    ProgramBuilder& ldxw(std::uint8_t d,  std::uint8_t s, std::int16_t off = 0) { return emit(op::LD_W_REG,  d, s, off); }
    ProgramBuilder& ldxh(std::uint8_t d,  std::uint8_t s, std::int16_t off = 0) { return emit(op::LD_H_REG,  d, s, off); }
    ProgramBuilder& ldxb(std::uint8_t d,  std::uint8_t s, std::int16_t off = 0) { return emit(op::LD_B_REG,  d, s, off); }
    ProgramBuilder& stxdw(std::uint8_t d, std::uint8_t s, std::int16_t off = 0) { return emit(op::ST_DW_REG, d, s, off); }
    ProgramBuilder& stxw(std::uint8_t d,  std::uint8_t s, std::int16_t off = 0) { return emit(op::ST_W_REG,  d, s, off); }
    ProgramBuilder& stxh(std::uint8_t d,  std::uint8_t s, std::int16_t off = 0) { return emit(op::ST_H_REG,  d, s, off); }
    ProgramBuilder& stxb(std::uint8_t d,  std::uint8_t s, std::int16_t off = 0) { return emit(op::ST_B_REG,  d, s, off); }

    ProgramBuilder& ja(std::int16_t off)                                      { return emit(op::JA, 0, 0, off); }
    ProgramBuilder& jeq_imm(std::uint8_t d, std::int32_t imm, std::int16_t o) { return emit(op::JEQ_IMM, d, 0, o, imm); }
    ProgramBuilder& jne_imm(std::uint8_t d, std::int32_t imm, std::int16_t o) { return emit(op::JNE_IMM, d, 0, o, imm); }
    ProgramBuilder& jlt_imm(std::uint8_t d, std::int32_t imm, std::int16_t o) { return emit(op::JLT_IMM, d, 0, o, imm); }
    ProgramBuilder& jge_imm(std::uint8_t d, std::int32_t imm, std::int16_t o) { return emit(op::JGE_IMM, d, 0, o, imm); }
    ProgramBuilder& jgt_imm(std::uint8_t d, std::int32_t imm, std::int16_t o) { return emit(op::JGT_IMM, d, 0, o, imm); }
    ProgramBuilder& jlt_reg(std::uint8_t d, std::uint8_t s,   std::int16_t o) { return emit(op::JLT_REG, d, s, o); }
    ProgramBuilder& jge_reg(std::uint8_t d, std::uint8_t s,   std::int16_t o) { return emit(op::JGE_REG, d, s, o); }
    ProgramBuilder& jgt_reg(std::uint8_t d, std::uint8_t s,   std::int16_t o) { return emit(op::JGT_REG, d, s, o); }
    ProgramBuilder& jne_reg(std::uint8_t d, std::uint8_t s,   std::int16_t o) { return emit(op::JNE_REG, d, s, o); }
    ProgramBuilder& jeq_reg(std::uint8_t d, std::uint8_t s,   std::int16_t o) { return emit(op::JEQ_REG, d, s, o); }

    ProgramBuilder& syscall(std::uint32_t id) {
        return emit(op::CALL, 0, 0, 0, static_cast<std::int32_t>(id));
    }
    ProgramBuilder& call_internal(std::int32_t rel_pc) {
        return emit(op::CALL, 0, 1, 0, rel_pc);
    }
    ProgramBuilder& exit() { return emit(op::EXIT); }

    void patch_off(std::size_t insn_pc, std::size_t target_pc) {
        code_[insn_pc].off = static_cast<std::int16_t>(
            static_cast<std::int64_t>(target_pc) - static_cast<std::int64_t>(insn_pc) - 1);
    }

    [[nodiscard]] std::vector<Insn> build() const { return code_; }

private:
    std::vector<Insn> code_;
};

} // namespace solana::sbpf
