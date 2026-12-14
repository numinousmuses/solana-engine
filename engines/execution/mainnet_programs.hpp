#pragma once
// ============================================================================
// engines/execution/mainnet_programs.hpp — Mainnet Native Programs & Precompiles
// ============================================================================
// Implements the full Solana mainnet native program & signature precompile suite:
//   1. Vote Program            (`Vote111111111111111111111111111111111111111`)
//   2. Stake Program           (`Stake11111111111111111111111111111111111111`)
//   3. Address Lookup Table    (`AddressLookupTab1e1111111111111111111111111`)
//   4. BPF Upgradeable Loader  (`BPFLoaderUpgradeab1e11111111111111111111111`)
//   5. Ed25519 Precompile      (`Ed25519SigVerify111111111111111111111111111`)
//   6. Secp256k1 Precompile    (`KeccakSecp256k11111111111111111111111111111`)
//   7. Secp256r1 (P-256)       (`Secp256r1SigVerify1111111111111111111111111`)
// ============================================================================

#include "accounts/accounts_db.hpp"
#include "execution_engine.hpp"
#include "primitives/base58.hpp"
#include "primitives/types.hpp"

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace solana::exec {

// Exact official Solana Mainnet-Beta Program & Precompile Pubkeys
namespace mainnet_ids {
inline const Pubkey& vote_program() {
    static const Pubkey k = must_pubkey_base58("Vote111111111111111111111111111111111111111");
    return k;
}
inline const Pubkey& stake_program() {
    static const Pubkey k = must_pubkey_base58("Stake11111111111111111111111111111111111111");
    return k;
}
inline const Pubkey& alt_program() {
    static const Pubkey k = must_pubkey_base58("AddressLookupTab1e1111111111111111111111111");
    return k;
}
inline const Pubkey& bpf_loader_upgradeable() {
    static const Pubkey k = must_pubkey_base58("BPFLoaderUpgradeab1e11111111111111111111111");
    return k;
}
inline const Pubkey& ed25519_precompile() {
    static const Pubkey k = must_pubkey_base58("Ed25519SigVerify111111111111111111111111111");
    return k;
}
inline const Pubkey& secp256k1_precompile() {
    static const Pubkey k = must_pubkey_base58("KeccakSecp256k11111111111111111111111111111");
    return k;
}
inline const Pubkey& secp256r1_precompile() {
    static const Pubkey k = must_pubkey_base58("Secp256r1SigVerify1111111111111111111111111");
    return k;
}
} // namespace mainnet_ids

// Pure C++23 Keccak-256 (Ethereum / Solana `sol_keccak256` & Secp256k1 precompile!)
[[nodiscard]] Hash keccak256(std::span<const std::uint8_t> data) noexcept;

// Account view passed from ExecutionEngine into mainnet native program handlers
struct NativeAccountRef {
    Pubkey*            key{nullptr};
    accounts::Account* acc{nullptr};
    bool               is_signer{false};
    bool               is_writable{false};
    bool*              modified{nullptr};
};

// Dispatch a mainnet native program or cryptographic precompile.
// Returns std::nullopt if `program_id` is NOT one of these 7 mainnet builtins.
[[nodiscard]] std::optional<TxError>
try_dispatch_mainnet_program(const Pubkey& program_id,
                             std::span<NativeAccountRef> accounts,
                             std::span<const std::uint8_t> ix_data,
                             ComputeUnits& cu_remaining,
                             ProgramCache& program_cache);

// Helper builders for Solana Ed25519 / Secp256k1 / Secp256r1 precompile ix payloads
[[nodiscard]] std::vector<std::uint8_t>
make_ed25519_precompile_ix(const Pubkey& pubkey,
                           const Signature& sig,
                           std::span<const std::uint8_t> msg);

// Returns true iff OpenSSL P-256 & libsecp256k1 hardware/crypto backends are active.
[[nodiscard]] bool has_native_secp256k1_backend() noexcept;
[[nodiscard]] bool has_native_secp256r1_backend() noexcept;

} // namespace solana::exec
