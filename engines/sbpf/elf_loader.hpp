#pragma once
// ============================================================================
// engines/sbpf/elf_loader.hpp — Complete Solana ELF64 sBPF Loader & Relocator
// ============================================================================
// TEACHING NOTE (How Solana Loads Real Rust/C Smart Contracts From ELF64):
// Every Solana on-chain smart contract compiled with `cargo build-sbf` is a
// 64-bit little-endian ELF shared object (`ET_DYN`, `EM_BPF=247` or
// `EM_SBPF=263`) containing:
//   - `.text`    : Executable sBPF instructions (mapped at `MM_BYTECODE_START`)
//   - `.rodata`  : Read-only constants/strings (mapped alongside `.text`)
//   - `.dynsym`  : Dynamic symbol table (entry points & unresolved syscalls)
//   - `.dynstr`  : Symbol name strings (e.g. `"sol_log_"`, `"sol_memcpy_"`)
//   - `.rel.dyn` : Relocation table:
//        * `R_BPF_64_64` (1): patch `LDDW` 64-bit immediate with section vaddr
//        * `R_BPF_64_RELATIVE` (8): rebase data/rodata pointers to `MM_BYTECODE_START`
//        * `R_BPF_64_32` (10): patch `CALL` immediate with Murmur3-32 hash of
//          syscall name (or PC-relative internal function target!)
//
// This loader parses, validates (strict SIMD-0179 header bounds!), relocates,
// verifies via `verify_program()`, and produces an executable `LoadedElf` ready
// for both our Interpreter and our ARM64 / x86_64 Optimizing JIT compilers!
// ============================================================================

#include "sbpf_isa.hpp"
#include "sbpf_verifier.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace solana::sbpf {

// Official Solana sBPF syscall Murmur3-32 hash (seed = 0, exact match to Agave/Firedancer!)
[[nodiscard]] std::uint32_t murmur3_32_syscall_hash(std::string_view name) noexcept;

enum class SbpfVersion : std::uint8_t {
    V0 = 0,
    V1 = 1,
    V2 = 2,
    V3 = 3,
};

struct LoadedElf {
    SbpfVersion               version{SbpfVersion::V0};
    std::vector<std::uint8_t> rodata;        // Mapped at MM_BYTECODE_START (0x1_0000_0000)
    std::vector<Insn>         text_insns;    // Relocated sBPF instructions
    std::size_t               entry_pc{0};   // Entrypoint PC within `text_insns`
    VerifiedProgram           verified;      // Verifier output ready for JIT::compile()
    std::string               error;
    bool                      ok{false};
};

class ElfLoader {
public:
    // Parse, validate, relocate, and verify a real 64-bit Solana sBPF ELF binary!
    [[nodiscard]] static LoadedElf load(std::span<const std::uint8_t> elf_bytes,
                                        bool strict_v3 = false);

    // Helper: package raw sBPF instructions + rodata + optional syscall relocations
    // into a canonical standards-compliant 64-bit little-endian Solana ELF64 binary!
    struct SyscallReloc {
        std::size_t pc;
        std::string symbol_name;
    };
    [[nodiscard]] static std::vector<std::uint8_t>
    build_minimal_elf64(std::span<const Insn> text,
                        std::span<const std::uint8_t> rodata = {},
                        std::span<const SyscallReloc> relocs = {},
                        SbpfVersion ver = SbpfVersion::V2);
};

} // namespace solana::sbpf
