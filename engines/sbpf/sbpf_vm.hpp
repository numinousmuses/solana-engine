#pragma once
// ============================================================================
// engines/sbpf/sbpf_vm.hpp — sBPF Virtual Machine Runtime & Memory Model
// ============================================================================

#include "primitives/types.hpp"
#include "sbpf_isa.hpp"
#include "sbpf_verifier.hpp"

#include <array>
#include <cstdint>
#include <functional>
#include <span>
#include <unordered_map>
#include <vector>

namespace solana::sbpf {

enum class VmError : std::uint8_t {
    Ok = 0,
    ComputeUnitsExceeded,
    DivideByZero,
    AccessViolation,
    CallDepthExceeded,
    UnknownSyscall,
    SyscallError,
    InvalidProgram,
};

struct MemoryRegion {
    std::uint8_t* host_ptr{nullptr};
    std::uint64_t len{0};
    bool          writable{false};
};

// Fixed 5-slot region table indexed directly by `vaddr >> 32`!
// Layout is shared verbatim between the C++ interpreter AND our ARM64 JIT!
struct alignas(16) MemoryTable {
    struct Entry {
        std::uint8_t* base{nullptr};
        std::uint64_t len{0};
        std::uint64_t writable{0}; // 1 if writable, 0 if read-only
        std::uint64_t pad{0};      // 32 bytes per entry -> `index << 5` in ARM64 JIT!
    };
    Entry regions[5]{};

    // Fast inline virtual-to-host address translation with bounds & permission check.
    [[nodiscard]] inline std::uint8_t* translate(std::uint64_t vaddr,
                                                 std::uint64_t access_len,
                                                 bool write) const noexcept {
        std::uint64_t region_idx = vaddr >> 32;
        if (region_idx >= 5ULL) [[unlikely]] return nullptr;
        const Entry& e = regions[region_idx];
        if (write && !e.writable) [[unlikely]] return nullptr;
        std::uint64_t off = vaddr & 0xFFFFFFFFULL;
        if (off + access_len > e.len) [[unlikely]] return nullptr;
        return e.base + off;
    }
};
static_assert(sizeof(MemoryTable::Entry) == 32);

struct SyscallContext {
    MemoryTable*  mem{nullptr};
    std::uint64_t cu_remaining{0};
    void*         user_data{nullptr};
};

// Syscall handler signature matching sBPF calling convention (r1..r5 -> r0).
using SyscallFn = std::uint64_t (*)(SyscallContext& ctx,
                                    std::uint64_t r1, std::uint64_t r2,
                                    std::uint64_t r3, std::uint64_t r4,
                                    std::uint64_t r5, VmError& err);

struct VmResult {
    VmError       error{VmError::Ok};
    std::uint64_t return_value{0};
    std::uint64_t instructions_executed{0};
    std::uint64_t cu_remaining{0};
};

// Well-known built-in syscall IDs
namespace syscalls {
inline constexpr std::uint32_t SOL_LOG_U64 = 0x00000001U;
inline constexpr std::uint32_t SOL_MEMCPY  = 0x00000002U;
inline constexpr std::uint32_t SOL_MEMSET  = 0x00000003U;
inline constexpr std::uint32_t SOL_SHA256  = 0x00000004U;
inline constexpr std::uint32_t SOL_CPI     = 0x00000005U;
} // namespace syscalls

class SyscallRegistry {
public:
    SyscallRegistry(); // Registers built-in SOL_MEMCPY, SOL_MEMSET, SOL_SHA256, SOL_LOG_U64

    void register_syscall(std::uint32_t id, SyscallFn fn) {
        table_[id] = fn;
    }

    [[nodiscard]] SyscallFn lookup(std::uint32_t id) const noexcept {
        auto it = table_.find(id);
        return (it != table_.end()) ? it->second : nullptr;
    }

private:
    std::unordered_map<std::uint32_t, SyscallFn> table_;
};

// Direct-threaded computed-goto interpreter (oracle + cold-start baseline).
[[nodiscard]] VmResult execute_interpreter(const VerifiedProgram& prog,
                                           MemoryTable& mem,
                                           const SyscallRegistry& syscalls,
                                           std::uint64_t cu_budget,
                                           void* user_data = nullptr) noexcept;

} // namespace solana::sbpf
