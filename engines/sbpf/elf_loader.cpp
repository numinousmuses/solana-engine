// ============================================================================
// engines/sbpf/elf_loader.cpp — Complete Solana ELF64 sBPF Loader & Relocator
// ============================================================================

#include "elf_loader.hpp"
#include "primitives/types.hpp"
#include "sbpf_vm.hpp"

#include <cstring>
#include <unordered_map>

namespace solana::sbpf {

namespace {

// Standard ELF64 constants (System V / Solana sBPF)
constexpr std::uint8_t  ELFCLASS64   = 2;
constexpr std::uint8_t  ELFDATA2LSB  = 1;
constexpr std::uint16_t ET_DYN       = 3;
constexpr std::uint16_t EM_BPF       = 247;
constexpr std::uint16_t EM_SBPF      = 263;

constexpr std::uint32_t SHT_PROGBITS = 1;
constexpr std::uint32_t SHT_STRTAB   = 3;
constexpr std::uint32_t SHT_REL      = 9;
constexpr std::uint32_t SHT_DYNSYM   = 11;

constexpr std::uint64_t SHF_ALLOC     = 0x2;
constexpr std::uint64_t SHF_EXECINSTR = 0x4;

constexpr std::uint32_t R_BPF_64_64       = 1;
constexpr std::uint32_t R_BPF_64_RELATIVE = 8;
constexpr std::uint32_t R_BPF_64_32       = 10;

struct Elf64Ehdr {
    std::uint8_t  e_ident[16];
    std::uint16_t e_type;
    std::uint16_t e_machine;
    std::uint32_t e_version;
    std::uint64_t e_entry;
    std::uint64_t e_phoff;
    std::uint64_t e_shoff;
    std::uint32_t e_flags;
    std::uint16_t e_ehsize;
    std::uint16_t e_phentsize;
    std::uint16_t e_phnum;
    std::uint16_t e_shentsize;
    std::uint16_t e_shnum;
    std::uint16_t e_shstrndx;
};
static_assert(sizeof(Elf64Ehdr) == 64);

struct Elf64Shdr {
    std::uint32_t sh_name;
    std::uint32_t sh_type;
    std::uint64_t sh_flags;
    std::uint64_t sh_addr;
    std::uint64_t sh_offset;
    std::uint64_t sh_size;
    std::uint32_t sh_link;
    std::uint32_t sh_info;
    std::uint64_t sh_addralign;
    std::uint64_t sh_entsize;
};
static_assert(sizeof(Elf64Shdr) == 64);

struct Elf64Sym {
    std::uint32_t st_name;
    std::uint8_t  st_info;
    std::uint8_t  st_other;
    std::uint16_t st_shndx;
    std::uint64_t st_value;
    std::uint64_t st_size;
};
static_assert(sizeof(Elf64Sym) == 24);

struct Elf64Rel {
    std::uint64_t r_offset;
    std::uint64_t r_info;
};
static_assert(sizeof(Elf64Rel) == 16);

inline std::uint32_t rotl32(std::uint32_t x, int r) noexcept {
    return (x << r) | (x >> (32 - r));
}

// Map well-known Solana syscall symbol names to our built-in VM syscall IDs
// (and keep exact Murmur3-32 hash for any custom registered syscalls!).
std::uint32_t resolve_syscall_id(std::string_view sym) noexcept {
    if (sym == "sol_log_64_" || sym == "sol_log_u64") return syscalls::SOL_LOG_U64;
    if (sym == "sol_memcpy_")                         return syscalls::SOL_MEMCPY;
    if (sym == "sol_memset_")                         return syscalls::SOL_MEMSET;
    if (sym == "sol_sha256")                          return syscalls::SOL_SHA256;
    if (sym == "sol_invoke_signed_c" || sym == "sol_invoke_signed_rust") return syscalls::SOL_CPI;
    return murmur3_32_syscall_hash(sym);
}

} // namespace

std::uint32_t murmur3_32_syscall_hash(std::string_view name) noexcept {
    const auto* data = reinterpret_cast<const std::uint8_t*>(name.data());
    const std::size_t len = name.size();
    std::uint32_t h = 0; // Solana uses seed = 0!
    const std::size_t nblocks = len / 4;
    for (std::size_t i = 0; i < nblocks; ++i) {
        std::uint32_t k = load_le32(data + i * 4);
        k *= 0xcc9e2d51U;
        k = rotl32(k, 15);
        k *= 0x1b873593U;
        h ^= k;
        h = rotl32(h, 13);
        h = h * 5U + 0xe6546b64U;
    }
    const std::uint8_t* tail = data + nblocks * 4;
    std::uint32_t k1 = 0;
    switch (len & 3U) {
        case 3: k1 ^= static_cast<std::uint32_t>(tail[2]) << 16; [[fallthrough]];
        case 2: k1 ^= static_cast<std::uint32_t>(tail[1]) << 8;  [[fallthrough]];
        case 1: k1 ^= static_cast<std::uint32_t>(tail[0]);
                k1 *= 0xcc9e2d51U;
                k1 = rotl32(k1, 15);
                k1 *= 0x1b873593U;
                h ^= k1;
                break;
        default: break;
    }
    h ^= static_cast<std::uint32_t>(len);
    h ^= h >> 16;
    h *= 0x85ebca6bU;
    h ^= h >> 13;
    h *= 0xc2b2ae35U;
    h ^= h >> 16;
    return h;
}

LoadedElf ElfLoader::load(std::span<const std::uint8_t> elf, bool strict_v3) {
    LoadedElf out;
    if (elf.size() < sizeof(Elf64Ehdr)) {
        out.error = "ELF truncated (< 64B header)";
        return out;
    }

    Elf64Ehdr eh{};
    std::memcpy(&eh, elf.data(), sizeof(eh));

    // Validate ELF64 magic, class, endianness, type, and BPF/sBPF machine
    if (eh.e_ident[0] != 0x7F || eh.e_ident[1] != 'E' ||
        eh.e_ident[2] != 'L'  || eh.e_ident[3] != 'F') {
        out.error = "Invalid ELF magic";
        return out;
    }
    if (eh.e_ident[4] != ELFCLASS64 || eh.e_ident[5] != ELFDATA2LSB) {
        out.error = "ELF must be 64-bit little-endian";
        return out;
    }
    if (eh.e_type != ET_DYN || (eh.e_machine != EM_BPF && eh.e_machine != EM_SBPF)) {
        out.error = "ELF must be ET_DYN with EM_BPF(247) or EM_SBPF(263)";
        return out;
    }
    if (eh.e_shentsize != sizeof(Elf64Shdr) || eh.e_shnum == 0 ||
        eh.e_shoff + static_cast<std::uint64_t>(eh.e_shnum) * sizeof(Elf64Shdr) > elf.size()) {
        out.error = "Invalid ELF section header table bounds";
        return out;
    }

    // Decode sBPF version from e_flags (Solana SIMD-0161 / SIMD-0162)
    switch (eh.e_flags) {
        case 0: out.version = SbpfVersion::V0; break;
        case 1: out.version = SbpfVersion::V1; break;
        case 2: out.version = SbpfVersion::V2; break;
        case 3: out.version = SbpfVersion::V3; break;
        default:
            out.error = "Unsupported sBPF e_flags version";
            return out;
    }
    if (strict_v3 && out.version < SbpfVersion::V3) {
        out.error = "Strict sBPF v3 required";
        return out;
    }

    std::vector<Elf64Shdr> shdrs(eh.e_shnum);
    std::memcpy(shdrs.data(), elf.data() + eh.e_shoff, eh.e_shnum * sizeof(Elf64Shdr));

    auto section_slice = [&](std::size_t idx) -> std::optional<std::span<const std::uint8_t>> {
        if (idx >= shdrs.size()) return std::nullopt;
        const auto& s = shdrs[idx];
        if (s.sh_offset + s.sh_size > elf.size()) return std::nullopt;
        return elf.subspan(static_cast<std::size_t>(s.sh_offset), static_cast<std::size_t>(s.sh_size));
    };

    auto shstrtab = section_slice(eh.e_shstrndx);
    if (!shstrtab) {
        out.error = "Invalid shstrtab section";
        return out;
    }
    auto section_name = [&](std::uint32_t name_off) -> std::string_view {
        if (name_off >= shstrtab->size()) return {};
        const char* p = reinterpret_cast<const char*>(shstrtab->data() + name_off);
        return {p, strnlen(p, shstrtab->size() - name_off)};
    };

    // Locate .text, .rodata, .dynsym, .dynstr, and .rel.dyn
    std::optional<std::size_t> text_idx, rodata_idx, dynsym_idx, dynstr_idx, reldyn_idx;
    for (std::size_t i = 0; i < shdrs.size(); ++i) {
        std::string_view nm = section_name(shdrs[i].sh_name);
        if (nm == ".text")    text_idx   = i;
        if (nm == ".rodata")  rodata_idx = i;
        if (nm == ".dynsym")  dynsym_idx = i;
        if (nm == ".dynstr")  dynstr_idx = i;
        if (nm == ".rel.dyn") reldyn_idx = i;
    }

    if (!text_idx) {
        out.error = "Missing .text section";
        return out;
    }
    auto text_sec = section_slice(*text_idx);
    if (!text_sec || text_sec->empty() || (text_sec->size() & 7U) != 0) {
        out.error = "Invalid .text section alignment/size";
        return out;
    }

    const std::size_t num_insns = text_sec->size() / sizeof(Insn);
    out.text_insns.resize(num_insns);
    std::memcpy(out.text_insns.data(), text_sec->data(), text_sec->size());

    // Build contiguous rodata image mapped at MM_BYTECODE_START
    if (rodata_idx) {
        auto ro = section_slice(*rodata_idx);
        if (!ro) { out.error = "Invalid .rodata bounds"; return out; }
        out.rodata.assign(ro->begin(), ro->end());
    }

    // Validate & compute entrypoint PC
    const std::uint64_t text_vaddr = shdrs[*text_idx].sh_addr;
    if (eh.e_entry >= text_vaddr && eh.e_entry < text_vaddr + text_sec->size()) {
        std::uint64_t delta = eh.e_entry - text_vaddr;
        if ((delta & 7U) != 0) { out.error = "Misaligned e_entry"; return out; }
        out.entry_pc = static_cast<std::size_t>(delta / 8);
    }

    // Apply .rel.dyn relocations (R_BPF_64_32 syscalls/calls, R_BPF_64_64, R_BPF_64_RELATIVE)
    if (reldyn_idx) {
        auto rels = section_slice(*reldyn_idx);
        if (!rels || (rels->size() % sizeof(Elf64Rel)) != 0) {
            out.error = "Invalid .rel.dyn section";
            return out;
        }
        std::optional<std::span<const std::uint8_t>> syms, strs;
        if (dynsym_idx) syms = section_slice(*dynsym_idx);
        if (dynstr_idx) strs = section_slice(*dynstr_idx);

        const std::size_t nrel = rels->size() / sizeof(Elf64Rel);
        for (std::size_t i = 0; i < nrel; ++i) {
            Elf64Rel r{};
            std::memcpy(&r, rels->data() + i * sizeof(Elf64Rel), sizeof(r));
            const std::uint32_t rtype = static_cast<std::uint32_t>(r.r_info & 0xFFFFFFFFULL);
            const std::uint32_t sym_i = static_cast<std::uint32_t>(r.r_info >> 32);

            if (r.r_offset < text_vaddr || r.r_offset + 8 > text_vaddr + text_sec->size()) {
                out.error = "Relocation offset outside .text";
                return out;
            }
            const std::size_t pc = static_cast<std::size_t>((r.r_offset - text_vaddr) / 8);

            if (rtype == R_BPF_64_32) {
                if (!syms || !strs || (sym_i + 1) * sizeof(Elf64Sym) > syms->size()) {
                    out.error = "Invalid relocation symbol index";
                    return out;
                }
                Elf64Sym sym{};
                std::memcpy(&sym, syms->data() + sym_i * sizeof(Elf64Sym), sizeof(sym));
                if (sym.st_name >= strs->size()) { out.error = "Invalid dynstr offset"; return out; }
                const char* nm_ptr = reinterpret_cast<const char*>(strs->data() + sym.st_name);
                std::string_view nm(nm_ptr, strnlen(nm_ptr, strs->size() - sym.st_name));

                if (sym.st_shndx == 0) {
                    // External syscall symbol! Patch CALL imm with syscall ID / Murmur3-32 hash!
                    out.text_insns[pc].imm = static_cast<std::int32_t>(resolve_syscall_id(nm));
                } else if (sym.st_value >= text_vaddr) {
                    // Internal function relocation -> PC-relative offset
                    std::int64_t target_pc = static_cast<std::int64_t>((sym.st_value - text_vaddr) / 8);
                    out.text_insns[pc].regs = static_cast<std::uint8_t>((1U << 4) | (out.text_insns[pc].regs & 0x0FU));
                    out.text_insns[pc].imm  = static_cast<std::int32_t>(target_pc - static_cast<std::int64_t>(pc) - 1);
                }
            } else if (rtype == R_BPF_64_64 || rtype == R_BPF_64_RELATIVE) {
                if (pc + 1 >= out.text_insns.size() || out.text_insns[pc].opc != op::LD_DW_IMM) {
                    out.error = "64-bit relocation target is not LDDW";
                    return out;
                }
                std::uint64_t orig = static_cast<std::uint32_t>(out.text_insns[pc].imm) |
                                     (static_cast<std::uint64_t>(static_cast<std::uint32_t>(out.text_insns[pc + 1].imm)) << 32);
                std::uint64_t rebased = MM_BYTECODE_START + orig;
                out.text_insns[pc].imm     = static_cast<std::int32_t>(rebased & 0xFFFFFFFFULL);
                out.text_insns[pc + 1].imm = static_cast<std::int32_t>(rebased >> 32);
            }
        }
    }

    // Run full static sBPF CFG / register / divide-by-zero verifier!
    auto vr = verify_program(out.text_insns);
    if (!vr.ok() || !vr.program.has_value()) {
        out.error = "sBPF verifier rejected ELF .text";
        return out;
    }
    out.verified = std::move(*vr.program);

    out.ok = true;
    return out;
}

std::vector<std::uint8_t>
ElfLoader::build_minimal_elf64(std::span<const Insn> text,
                               std::span<const std::uint8_t> rodata,
                               std::span<const SyscallReloc> relocs,
                               SbpfVersion ver) {
    // Sections:
    //  0: NULL
    //  1: .text
    //  2: .rodata
    //  3: .dynsym
    //  4: .dynstr
    //  5: .rel.dyn
    //  6: .shstrtab
    std::string shstrtab;
    shstrtab.push_back('\0');
    auto add_str = [](std::string& tbl, std::string_view s) -> std::uint32_t {
        std::uint32_t off = static_cast<std::uint32_t>(tbl.size());
        tbl.append(s);
        tbl.push_back('\0');
        return off;
    };
    std::uint32_t nm_text    = add_str(shstrtab, ".text");
    std::uint32_t nm_rodata  = add_str(shstrtab, ".rodata");
    std::uint32_t nm_dynsym  = add_str(shstrtab, ".dynsym");
    std::uint32_t nm_dynstr  = add_str(shstrtab, ".dynstr");
    std::uint32_t nm_reldyn  = add_str(shstrtab, ".rel.dyn");
    std::uint32_t nm_shstr   = add_str(shstrtab, ".shstrtab");

    std::string dynstr;
    dynstr.push_back('\0');
    std::vector<Elf64Sym> dynsym(1); // symbol 0 = STN_UNDEF
    std::vector<Elf64Rel> reldyn;
    std::unordered_map<std::string, std::uint32_t> sym_idx_map;

    constexpr std::uint64_t kTextVaddr = 0x1000ULL;
    for (const auto& r : relocs) {
        std::uint32_t sidx = 0;
        auto it = sym_idx_map.find(r.symbol_name);
        if (it == sym_idx_map.end()) {
            Elf64Sym sym{};
            sym.st_name  = add_str(dynstr, r.symbol_name);
            sym.st_info  = 0x12; // STB_GLOBAL | STT_FUNC
            sym.st_shndx = 0;    // SHN_UNDEF -> external syscall!
            sidx = static_cast<std::uint32_t>(dynsym.size());
            dynsym.push_back(sym);
            sym_idx_map[r.symbol_name] = sidx;
        } else {
            sidx = it->second;
        }
        Elf64Rel er{};
        er.r_offset = kTextVaddr + r.pc * sizeof(Insn);
        er.r_info   = (static_cast<std::uint64_t>(sidx) << 32) | R_BPF_64_32;
        reldyn.push_back(er);
    }

    std::vector<std::uint8_t> buf(sizeof(Elf64Ehdr), 0);
    auto append_aligned = [&](const void* ptr, std::size_t sz) -> std::uint64_t {
        while (buf.size() & 7U) buf.push_back(0);
        std::uint64_t off = buf.size();
        const auto* b = static_cast<const std::uint8_t*>(ptr);
        buf.insert(buf.end(), b, b + sz);
        return off;
    };

    std::uint64_t text_off   = append_aligned(text.data(), text.size() * sizeof(Insn));
    std::uint64_t rodata_off = append_aligned(rodata.data(), rodata.size());
    std::uint64_t dynsym_off = append_aligned(dynsym.data(), dynsym.size() * sizeof(Elf64Sym));
    std::uint64_t dynstr_off = append_aligned(dynstr.data(), dynstr.size());
    std::uint64_t reldyn_off = append_aligned(reldyn.data(), reldyn.size() * sizeof(Elf64Rel));
    std::uint64_t shstr_off  = append_aligned(shstrtab.data(), shstrtab.size());

    Elf64Shdr shdrs[7]{};
    shdrs[1] = {nm_text,   SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, kTextVaddr, text_off,   text.size() * sizeof(Insn), 0, 0, 8, 0};
    shdrs[2] = {nm_rodata, SHT_PROGBITS, SHF_ALLOC,                 0,          rodata_off, rodata.size(),              0, 0, 8, 0};
    shdrs[3] = {nm_dynsym, SHT_DYNSYM,   SHF_ALLOC,                 0,          dynsym_off, dynsym.size() * sizeof(Elf64Sym), 4, 1, 8, sizeof(Elf64Sym)};
    shdrs[4] = {nm_dynstr, SHT_STRTAB,   SHF_ALLOC,                 0,          dynstr_off, dynstr.size(),              0, 0, 1, 0};
    shdrs[5] = {nm_reldyn, SHT_REL,      SHF_ALLOC,                 0,          reldyn_off, reldyn.size() * sizeof(Elf64Rel), 3, 1, 8, sizeof(Elf64Rel)};
    shdrs[6] = {nm_shstr,  SHT_STRTAB,   0,                         0,          shstr_off,  shstrtab.size(),            0, 0, 1, 0};

    std::uint64_t shoff = append_aligned(shdrs, sizeof(shdrs));

    Elf64Ehdr eh{};
    eh.e_ident[0] = 0x7F; eh.e_ident[1] = 'E'; eh.e_ident[2] = 'L'; eh.e_ident[3] = 'F';
    eh.e_ident[4] = ELFCLASS64; eh.e_ident[5] = ELFDATA2LSB; eh.e_ident[6] = 1;
    eh.e_type      = ET_DYN;
    eh.e_machine   = (ver >= SbpfVersion::V3) ? EM_SBPF : EM_BPF;
    eh.e_version   = 1;
    eh.e_entry     = kTextVaddr;
    eh.e_shoff     = shoff;
    eh.e_flags     = static_cast<std::uint32_t>(ver);
    eh.e_ehsize    = sizeof(Elf64Ehdr);
    eh.e_shentsize = sizeof(Elf64Shdr);
    eh.e_shnum     = 7;
    eh.e_shstrndx  = 6;
    std::memcpy(buf.data(), &eh, sizeof(eh));
    return buf;
}

} // namespace solana::sbpf
