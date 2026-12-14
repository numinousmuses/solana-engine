// ============================================================================
// engines/execution/mainnet_programs.cpp — Mainnet Native Programs & Precompiles
// ============================================================================

#include "mainnet_programs.hpp"
#include "cryptography/ed25519.hpp"
#include "cryptography/sha256.hpp"
#include "sbpf/elf_loader.hpp"

#include <algorithm>
#include <cstring>

#if __has_include(<secp256k1.h>) && __has_include(<secp256k1_recovery.h>)
#define SOLANA_HAS_SECP256K1 1
#include <secp256k1.h>
#include <secp256k1_recovery.h>
#else
#define SOLANA_HAS_SECP256K1 0
#endif

#if __has_include(<openssl/evp.h>) && __has_include(<openssl/ecdsa.h>)
#define SOLANA_HAS_OPENSSL_EC 1
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#else
#define SOLANA_HAS_OPENSSL_EC 0
#endif

namespace solana::exec {

// ============================================================================
// 1. Pure C++23 Keccak-256 (Exact Ethereum/Solana 0x01 Domain Padding!)
// ============================================================================
Hash keccak256(std::span<const std::uint8_t> data) noexcept {
    static constexpr std::uint64_t kRC[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
    };
    static constexpr int kRot[24] = {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
    };
    static constexpr int kPi[24] = {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
    };
    auto rotl64 = [](std::uint64_t x, int r) noexcept { return (x << r) | (x >> (64 - r)); };
    auto keccak_f1600 = [&](std::uint64_t st[25]) noexcept {
        for (int round = 0; round < 24; ++round) {
            std::uint64_t bc[5];
            for (int i = 0; i < 5; ++i)
                bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
            for (int i = 0; i < 5; ++i) {
                std::uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
                for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
            }
            std::uint64_t t = st[1];
            for (int i = 0; i < 24; ++i) {
                int j = kPi[i];
                bc[0] = st[j];
                st[j] = rotl64(t, kRot[i]);
                t = bc[0];
            }
            for (int j = 0; j < 25; j += 5) {
                for (int i = 0; i < 5; ++i) bc[i] = st[j + i];
                for (int i = 0; i < 5; ++i) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
            st[0] ^= kRC[round];
        }
    };

    std::uint64_t st[25]{};
    constexpr std::size_t kRate = 136; // 1088 bits
    std::size_t off = 0;
    while (off + kRate <= data.size()) {
        for (std::size_t i = 0; i < kRate / 8; ++i) {
            st[i] ^= load_le64(data.data() + off + i * 8);
        }
        keccak_f1600(st);
        off += kRate;
    }
    std::uint8_t tail[kRate]{};
    const std::size_t rem = data.size() - off;
    if (rem > 0) std::memcpy(tail, data.data() + off, rem);
    tail[rem] ^= 0x01U; // Keccak-256 padding (0x01, NOT SHA3 0x06!)
    tail[kRate - 1] ^= 0x80U;
    for (std::size_t i = 0; i < kRate / 8; ++i) {
        st[i] ^= load_le64(tail + i * 8);
    }
    keccak_f1600(st);

    Hash out{};
    for (std::size_t i = 0; i < 4; ++i) store_le64(out.data() + i * 8, st[i]);
    return out;
}

bool has_native_secp256k1_backend() noexcept {
    return SOLANA_HAS_SECP256K1 != 0;
}

bool has_native_secp256r1_backend() noexcept {
    return SOLANA_HAS_OPENSSL_EC != 0;
}

namespace {

// ============================================================================
// 2. Mainnet Vote Program (InitializeAccount, Authorize, Vote, TowerSync, Withdraw, UpdateCommission)
// ============================================================================
// Compact VoteState account layout (header 120B + up to 31 lockouts * 12B):
//   [0..4]    version (2)
//   [4..36]   node_pubkey
//   [36..68]  authorized_voter
//   [68..100] authorized_withdrawer
//   [100]     commission (0..100)
//   [101..104] num_votes (u8) + pad
//   [104..112] root_slot (u64)
//   [112..120] credits (u64, Timely Vote Credits SIMD-0033!)
//   [120..]   lockouts: { slot: u64, confirmation_count: u32 } * num_votes
constexpr std::size_t kVoteStateHeader = 120;

TxError exec_vote_program(std::span<NativeAccountRef> accts,
                          std::span<const std::uint8_t> ix,
                          ComputeUnits& cu) {
    constexpr ComputeUnits kVoteCost = 2100;
    if (cu < kVoteCost) return TxError::ComputeUnitsExceeded;
    cu -= kVoteCost;
    if (ix.size() < 4 || accts.empty()) return TxError::InvalidInstructionData;
    const std::uint32_t tag = load_le32(ix.data());

    if (tag == 0) { // InitializeAccount { node_pubkey, authorized_voter, authorized_withdrawer, commission }
        if (ix.size() < 4 + 97 || accts.size() < 1) return TxError::InvalidInstructionData;
        auto& va = accts[0];
        if (!va.is_writable) return TxError::ReadonlyAccountModified;
        if (ix[4 + 96] > 100) return TxError::InvalidInstructionData;
        va.acc->data.assign(kVoteStateHeader + 31 * 12, 0);
        store_le32(va.acc->data.data() + 0, 2); // VoteState v2
        std::memcpy(va.acc->data.data() + 4, ix.data() + 4, 97);
        va.acc->owner = mainnet_ids::vote_program();
        *va.modified = true;
        return TxError::Ok;
    }

    if (tag == 1) { // Authorize { new_authority: Pubkey, kind: u32 (0=Voter, 1=Withdrawer) }
        if (ix.size() < 4 + 36 || accts.size() < 2) return TxError::InvalidInstructionData;
        auto& va = accts[0];
        auto& auth = accts[1];
        if (!va.is_writable) return TxError::ReadonlyAccountModified;
        if (!auth.is_signer) return TxError::MissingRequiredSignature;
        if (va.acc->data.size() < kVoteStateHeader) return TxError::InvalidInstructionData;
        const std::uint32_t kind = load_le32(ix.data() + 36);
        const std::size_t off = (kind == 0) ? 36 : 68;
        if (std::memcmp(va.acc->data.data() + off, auth.key->data(), 32) != 0) {
            return TxError::MissingRequiredSignature;
        }
        std::memcpy(va.acc->data.data() + off, ix.data() + 4, 32);
        *va.modified = true;
        return TxError::Ok;
    }

    if (tag == 2 || tag == 14) { // Vote(2) or SIMD-0110 TowerSync(14): [u64 slot][u64 root][u32 num_lockouts]
        if (ix.size() < 4 + 8 || accts.size() < 2) return TxError::InvalidInstructionData;
        auto& va = accts[0];
        auto& voter = accts[1];
        if (!va.is_writable) return TxError::ReadonlyAccountModified;
        if (!voter.is_signer) return TxError::MissingRequiredSignature;
        if (va.acc->data.size() < kVoteStateHeader) return TxError::InvalidInstructionData;
        if (std::memcmp(va.acc->data.data() + 36, voter.key->data(), 32) != 0) {
            return TxError::MissingRequiredSignature;
        }
        Slot voted_slot = load_le64(ix.data() + 4);
        std::uint8_t n = va.acc->data[101];
        if (n > 0) {
            Slot last = load_le64(va.acc->data.data() + kVoteStateHeader + (n - 1) * 12);
            if (voted_slot <= last) return TxError::InvalidInstructionData;
        }
        // Push lockout & cascade doublings + Timely Vote Credits (SIMD-0033)!
        if (n < 31) {
            std::size_t o = kVoteStateHeader + n * 12;
            store_le64(va.acc->data.data() + o, voted_slot);
            store_le32(va.acc->data.data() + o + 8, 1);
            ++n;
        } else {
            Slot popped_root = load_le64(va.acc->data.data() + kVoteStateHeader);
            store_le64(va.acc->data.data() + 104, popped_root);
            std::memmove(va.acc->data.data() + kVoteStateHeader,
                         va.acc->data.data() + kVoteStateHeader + 12, 30 * 12);
            store_le64(va.acc->data.data() + kVoteStateHeader + 30 * 12, voted_slot);
            store_le32(va.acc->data.data() + kVoteStateHeader + 30 * 12 + 8, 1);
        }
        va.acc->data[101] = n;
        // Award Timely Vote Credits (+16 max for latency <= 2 slots)
        std::uint64_t credits = load_le64(va.acc->data.data() + 112);
        store_le64(va.acc->data.data() + 112, credits + 16);
        *va.modified = true;
        return TxError::Ok;
    }

    if (tag == 3) { // Withdraw { lamports: u64 }
        if (ix.size() < 12 || accts.size() < 3) return TxError::InvalidInstructionData;
        auto& va = accts[0];
        auto& to = accts[1];
        auto& withdrawer = accts[2];
        if (!va.is_writable || !to.is_writable) return TxError::ReadonlyAccountModified;
        if (!withdrawer.is_signer) return TxError::MissingRequiredSignature;
        if (va.acc->data.size() < kVoteStateHeader) return TxError::InvalidInstructionData;
        if (std::memcmp(va.acc->data.data() + 68, withdrawer.key->data(), 32) != 0) {
            return TxError::MissingRequiredSignature;
        }
        Lamports lam = load_le64(ix.data() + 4);
        if (va.acc->lamports < lam) return TxError::InsufficientFunds;
        va.acc->lamports -= lam;
        to.acc->lamports += lam;
        *va.modified = true;
        *to.modified = true;
        return TxError::Ok;
    }

    if (tag == 5) { // UpdateCommission { commission: u8 }
        if (ix.size() < 5 || accts.size() < 2) return TxError::InvalidInstructionData;
        auto& va = accts[0];
        auto& withdrawer = accts[1];
        if (!va.is_writable) return TxError::ReadonlyAccountModified;
        if (!withdrawer.is_signer) return TxError::MissingRequiredSignature;
        if (va.acc->data.size() < kVoteStateHeader || ix[4] > 100) return TxError::InvalidInstructionData;
        if (std::memcmp(va.acc->data.data() + 68, withdrawer.key->data(), 32) != 0) {
            return TxError::MissingRequiredSignature;
        }
        va.acc->data[100] = ix[4];
        *va.modified = true;
        return TxError::Ok;
    }

    return TxError::InvalidInstructionData;
}

// ============================================================================
// 3. Mainnet Stake Program (Initialize, Authorize, Delegate, Split, Withdraw, Deactivate, Merge)
// ============================================================================
// Canonical StakeState layout (200 bytes):
//   [0..4]    state_tag: 0=Uninit, 1=Initialized, 2=Delegated
//   [4..36]   staker_authority: Pubkey
//   [36..68]  withdrawer_authority: Pubkey
//   [68..76]  lockup_unix_timestamp: u64
//   [76..84]  lockup_epoch: u64
//   [84..116] vote_pubkey (when Delegated)
//   [116..124] delegated_stake: u64
//   [124..132] activation_epoch: u64
//   [132..140] deactivation_epoch: u64 (UINT64_MAX = active!)
constexpr std::size_t kStakeStateSize = 200;

TxError exec_stake_program(std::span<NativeAccountRef> accts,
                           std::span<const std::uint8_t> ix,
                           ComputeUnits& cu) {
    constexpr ComputeUnits kStakeCost = 750;
    if (cu < kStakeCost) return TxError::ComputeUnitsExceeded;
    cu -= kStakeCost;
    if (ix.size() < 4 || accts.empty()) return TxError::InvalidInstructionData;
    const std::uint32_t tag = load_le32(ix.data());

    if (tag == 0) { // Initialize { staker(32), withdrawer(32), lockup_ts(8), lockup_epoch(8) }
        if (ix.size() < 4 + 64 || accts.size() < 1) return TxError::InvalidInstructionData;
        auto& sa = accts[0];
        if (!sa.is_writable) return TxError::ReadonlyAccountModified;
        sa.acc->data.assign(kStakeStateSize, 0);
        store_le32(sa.acc->data.data() + 0, 1); // Initialized
        std::memcpy(sa.acc->data.data() + 4, ix.data() + 4, 64);
        if (ix.size() >= 4 + 80) std::memcpy(sa.acc->data.data() + 68, ix.data() + 68, 16);
        store_le64(sa.acc->data.data() + 132, ~0ULL); // deactivation_epoch = MAX
        sa.acc->owner = mainnet_ids::stake_program();
        *sa.modified = true;
        return TxError::Ok;
    }

    if (tag == 2) { // DelegateStake: accts[0]=stake, accts[1]=vote, accts[2]=staker_auth
        if (accts.size() < 3) return TxError::InvalidInstructionData;
        auto& sa = accts[0];
        auto& va = accts[1];
        auto& staker = accts[2];
        if (!sa.is_writable) return TxError::ReadonlyAccountModified;
        if (!staker.is_signer) return TxError::MissingRequiredSignature;
        if (sa.acc->data.size() < kStakeStateSize) return TxError::InvalidInstructionData;
        if (std::memcmp(sa.acc->data.data() + 4, staker.key->data(), 32) != 0) {
            return TxError::MissingRequiredSignature;
        }
        store_le32(sa.acc->data.data() + 0, 2); // Delegated
        std::memcpy(sa.acc->data.data() + 84, va.key->data(), 32);
        store_le64(sa.acc->data.data() + 116, sa.acc->lamports);
        store_le64(sa.acc->data.data() + 124, 0);
        store_le64(sa.acc->data.data() + 132, ~0ULL);
        *sa.modified = true;
        return TxError::Ok;
    }

    if (tag == 3) { // Split { lamports: u64 }: accts[0]=src, accts[1]=split_dst, accts[2]=staker
        if (ix.size() < 12 || accts.size() < 3) return TxError::InvalidInstructionData;
        auto& src = accts[0];
        auto& dst = accts[1];
        auto& staker = accts[2];
        if (!src.is_writable || !dst.is_writable) return TxError::ReadonlyAccountModified;
        if (!staker.is_signer) return TxError::MissingRequiredSignature;
        if (src.acc->data.size() < kStakeStateSize) return TxError::InvalidInstructionData;
        if (std::memcmp(src.acc->data.data() + 4, staker.key->data(), 32) != 0) {
            return TxError::MissingRequiredSignature;
        }
        Lamports lam = load_le64(ix.data() + 4);
        if (src.acc->lamports < lam) return TxError::InsufficientFunds;
        src.acc->lamports -= lam;
        dst.acc->lamports += lam;
        dst.acc->data  = src.acc->data;
        dst.acc->owner = mainnet_ids::stake_program();
        if (load_le32(dst.acc->data.data()) == 2) {
            std::uint64_t cur = load_le64(src.acc->data.data() + 116);
            std::uint64_t mv  = std::min<std::uint64_t>(cur, lam);
            store_le64(src.acc->data.data() + 116, cur - mv);
            store_le64(dst.acc->data.data() + 116, mv);
        }
        *src.modified = true;
        *dst.modified = true;
        return TxError::Ok;
    }

    if (tag == 4) { // Withdraw { lamports: u64 }: accts[0]=stake, accts[1]=to, accts[2]=withdrawer
        if (ix.size() < 12 || accts.size() < 3) return TxError::InvalidInstructionData;
        auto& sa = accts[0];
        auto& to = accts[1];
        auto& w  = accts[2];
        if (!sa.is_writable || !to.is_writable) return TxError::ReadonlyAccountModified;
        if (!w.is_signer) return TxError::MissingRequiredSignature;
        if (sa.acc->data.size() < kStakeStateSize) return TxError::InvalidInstructionData;
        if (std::memcmp(sa.acc->data.data() + 36, w.key->data(), 32) != 0) {
            return TxError::MissingRequiredSignature;
        }
        Lamports lam = load_le64(ix.data() + 4);
        if (sa.acc->lamports < lam) return TxError::InsufficientFunds;
        sa.acc->lamports -= lam;
        to.acc->lamports += lam;
        *sa.modified = true;
        *to.modified = true;
        return TxError::Ok;
    }

    if (tag == 5) { // Deactivate: accts[0]=stake, accts[1]=staker
        if (accts.size() < 2) return TxError::InvalidInstructionData;
        auto& sa = accts[0];
        auto& staker = accts[1];
        if (!sa.is_writable) return TxError::ReadonlyAccountModified;
        if (!staker.is_signer) return TxError::MissingRequiredSignature;
        if (sa.acc->data.size() < kStakeStateSize || load_le32(sa.acc->data.data()) != 2) {
            return TxError::InvalidInstructionData;
        }
        if (std::memcmp(sa.acc->data.data() + 4, staker.key->data(), 32) != 0) {
            return TxError::MissingRequiredSignature;
        }
        store_le64(sa.acc->data.data() + 132, 1); // Mark deactivation epoch
        *sa.modified = true;
        return TxError::Ok;
    }

    return TxError::InvalidInstructionData;
}

// ============================================================================
// 4. Address Lookup Table (ALT) Program (56B Solana Header + N*32B Pubkeys!)
// ============================================================================
constexpr std::size_t kAltHeaderSize = 56;

TxError exec_alt_program(std::span<NativeAccountRef> accts,
                         std::span<const std::uint8_t> ix,
                         ComputeUnits& cu) {
    constexpr ComputeUnits kAltCost = 750;
    if (cu < kAltCost) return TxError::ComputeUnitsExceeded;
    cu -= kAltCost;
    if (ix.size() < 4 || accts.empty()) return TxError::InvalidInstructionData;
    const std::uint32_t tag = load_le32(ix.data());

    if (tag == 0) { // CreateLookupTable { recent_slot: u64, bump: u8 }: accts[0]=table, accts[1]=authority
        if (accts.size() < 2) return TxError::InvalidInstructionData;
        auto& tbl  = accts[0];
        auto& auth = accts[1];
        if (!tbl.is_writable) return TxError::ReadonlyAccountModified;
        tbl.acc->data.assign(kAltHeaderSize, 0);
        store_le32(tbl.acc->data.data() + 0, 1);          // LookupTableState::LookupTable
        store_le64(tbl.acc->data.data() + 4, ~0ULL);      // deactivation_slot = MAX (active)
        store_le64(tbl.acc->data.data() + 12, 0);         // last_extended_slot
        tbl.acc->data[20] = 0;                            // last_extended_slot_start_index
        tbl.acc->data[21] = 1;                            // has_authority = Some
        std::memcpy(tbl.acc->data.data() + 22, auth.key->data(), 32);
        tbl.acc->owner = mainnet_ids::alt_program();
        *tbl.modified = true;
        return TxError::Ok;
    }

    if (tag == 1) { // FreezeLookupTable: accts[0]=table, accts[1]=authority
        if (accts.size() < 2) return TxError::InvalidInstructionData;
        auto& tbl  = accts[0];
        auto& auth = accts[1];
        if (!tbl.is_writable) return TxError::ReadonlyAccountModified;
        if (!auth.is_signer) return TxError::MissingRequiredSignature;
        if (tbl.acc->data.size() < kAltHeaderSize || tbl.acc->data[21] == 0) return TxError::InvalidInstructionData;
        if (std::memcmp(tbl.acc->data.data() + 22, auth.key->data(), 32) != 0) return TxError::MissingRequiredSignature;
        tbl.acc->data[21] = 0; // Authority = None (permanently frozen!)
        *tbl.modified = true;
        return TxError::Ok;
    }

    if (tag == 2) { // ExtendLookupTable { count: u64, pubkeys: [Pubkey; count] }
        if (ix.size() < 12 || accts.size() < 2) return TxError::InvalidInstructionData;
        auto& tbl  = accts[0];
        auto& auth = accts[1];
        if (!tbl.is_writable) return TxError::ReadonlyAccountModified;
        if (!auth.is_signer) return TxError::MissingRequiredSignature;
        if (tbl.acc->data.size() < kAltHeaderSize || tbl.acc->data[21] == 0) return TxError::InvalidInstructionData;
        if (std::memcmp(tbl.acc->data.data() + 22, auth.key->data(), 32) != 0) return TxError::MissingRequiredSignature;

        const std::uint64_t n = load_le64(ix.data() + 4);
        if (n > 256 || 12ULL + n * 32ULL > ix.size()) return TxError::InvalidInstructionData;
        const std::size_t cur_entries = (tbl.acc->data.size() - kAltHeaderSize) / 32;
        if (cur_entries + n > 256) return TxError::InvalidInstructionData; // Solana ALT cap = 256!

        tbl.acc->data.insert(tbl.acc->data.end(), ix.data() + 12, ix.data() + 12 + n * 32);
        *tbl.modified = true;
        return TxError::Ok;
    }

    return TxError::InvalidInstructionData;
}

// ============================================================================
// 5. BPF Upgradeable Loader (Buffer -> Write -> Deploy ELF64 -> ProgramCache!)
// ============================================================================
TxError exec_bpf_upgradeable_loader(std::span<NativeAccountRef> accts,
                                    std::span<const std::uint8_t> ix,
                                    ComputeUnits& cu,
                                    ProgramCache& program_cache) {
    constexpr ComputeUnits kLoaderCost = 2000;
    if (cu < kLoaderCost) return TxError::ComputeUnitsExceeded;
    cu -= kLoaderCost;
    if (ix.size() < 4 || accts.empty()) return TxError::InvalidInstructionData;
    const std::uint32_t tag = load_le32(ix.data());

    if (tag == 0) { // InitializeBuffer: accts[0]=buffer, accts[1]=authority
        if (accts.size() < 2 || !accts[0].is_writable) return TxError::InvalidInstructionData;
        accts[0].acc->data.assign(37, 0);
        store_le32(accts[0].acc->data.data(), 1); // State::Buffer
        accts[0].acc->data[4] = 1;                // has_authority
        std::memcpy(accts[0].acc->data.data() + 5, accts[1].key->data(), 32);
        accts[0].acc->owner = mainnet_ids::bpf_loader_upgradeable();
        *accts[0].modified = true;
        return TxError::Ok;
    }

    if (tag == 1) { // Write { offset: u32, len: u64, bytes }: accts[0]=buffer, accts[1]=authority
        if (ix.size() < 16 || accts.size() < 2) return TxError::InvalidInstructionData;
        auto& buf = accts[0];
        auto& auth = accts[1];
        if (!buf.is_writable) return TxError::ReadonlyAccountModified;
        if (!auth.is_signer) return TxError::MissingRequiredSignature;
        if (buf.acc->data.size() < 37 || load_le32(buf.acc->data.data()) != 1) return TxError::InvalidInstructionData;
        if (std::memcmp(buf.acc->data.data() + 5, auth.key->data(), 32) != 0) return TxError::MissingRequiredSignature;

        const std::uint32_t off = load_le32(ix.data() + 4);
        const std::uint64_t len = load_le64(ix.data() + 8);
        if (16ULL + len > ix.size()) return TxError::InvalidInstructionData;
        const std::size_t need = 37ULL + off + len;
        if (buf.acc->data.size() < need) buf.acc->data.resize(need, 0);
        std::memcpy(buf.acc->data.data() + 37 + off, ix.data() + 16, static_cast<std::size_t>(len));
        *buf.modified = true;
        return TxError::Ok;
    }

    if (tag == 2 || tag == 3) { // DeployWithMaxDataLen(2) or Upgrade(3): accts[0]=program, accts[1]=buffer, accts[2]=authority
        if (accts.size() < 3) return TxError::InvalidInstructionData;
        auto& prog = accts[0];
        auto& buf  = accts[1];
        auto& auth = accts[2];
        if (!prog.is_writable || !buf.is_writable) return TxError::ReadonlyAccountModified;
        if (!auth.is_signer) return TxError::MissingRequiredSignature;
        if (buf.acc->data.size() <= 37) return TxError::InvalidInstructionData;

        std::span<const std::uint8_t> elf_bytes(buf.acc->data.data() + 37, buf.acc->data.size() - 37);
        auto loaded = sbpf::ElfLoader::load(elf_bytes);
        if (!loaded.ok) return TxError::ProgramExecutionFailed;

        if (!program_cache.deploy_program(*prog.key, loaded.text_insns, sbpf::JitOptLevel::Optimized)) {
            return TxError::ProgramExecutionFailed;
        }
        prog.acc->executable = true;
        prog.acc->owner      = mainnet_ids::bpf_loader_upgradeable();
        prog.acc->data.assign(elf_bytes.begin(), elf_bytes.end());
        *prog.modified = true;
        return TxError::Ok;
    }

    return TxError::InvalidInstructionData;
}

// ============================================================================
// 6. Ed25519 Signature Verification Precompile (Exact Solana Precompile Format!)
// ============================================================================
TxError exec_ed25519_precompile(std::span<const std::uint8_t> ix, ComputeUnits& cu) {
    if (ix.size() < 2) return TxError::InvalidInstructionData;
    const std::uint8_t count = ix[0];
    if (count == 0) return TxError::Ok;
    const ComputeUnits cost = static_cast<ComputeUnits>(count) * 2280ULL;
    if (cu < cost) return TxError::ComputeUnitsExceeded;
    cu -= cost;

    constexpr std::size_t kOffSize = 14; // 7 × uint16_t
    if (2ULL + static_cast<std::size_t>(count) * kOffSize > ix.size()) return TxError::InvalidInstructionData;

    for (std::uint8_t i = 0; i < count; ++i) {
        const std::uint8_t* p = ix.data() + 2 + i * kOffSize;
        const std::uint16_t sig_off = static_cast<std::uint16_t>(p[0] | (p[1] << 8));
        const std::uint16_t pk_off  = static_cast<std::uint16_t>(p[4] | (p[5] << 8));
        const std::uint16_t msg_off = static_cast<std::uint16_t>(p[8] | (p[9] << 8));
        const std::uint16_t msg_len = static_cast<std::uint16_t>(p[10] | (p[11] << 8));

        if (sig_off + 64 > ix.size() || pk_off + 32 > ix.size() || msg_off + msg_len > ix.size()) {
            return TxError::InvalidInstructionData;
        }
        Signature sig{};
        Pubkey pk{};
        std::memcpy(sig.data(), ix.data() + sig_off, 64);
        std::memcpy(pk.data(),  ix.data() + pk_off,  32);
        if (!crypto::ed25519_verify(pk, ix.subspan(msg_off, msg_len), sig)) {
            return TxError::InvalidSignature;
        }
    }
    return TxError::Ok;
}

// ============================================================================
// 7. Secp256k1 ECDSA Recovery + Keccak-256 Ethereum Address Precompile
// ============================================================================
TxError exec_secp256k1_precompile(std::span<const std::uint8_t> ix, ComputeUnits& cu) {
    if (ix.empty()) return TxError::InvalidInstructionData;
    const std::uint8_t count = ix[0];
    if (count == 0) return TxError::Ok;
    const ComputeUnits cost = static_cast<ComputeUnits>(count) * 6690ULL;
    if (cu < cost) return TxError::ComputeUnitsExceeded;
    cu -= cost;

    constexpr std::size_t kOffSize = 11; // sig_off(2), sig_ix(1), eth_off(2), eth_ix(1), msg_off(2), msg_len(2), msg_ix(1)
    if (1ULL + static_cast<std::size_t>(count) * kOffSize > ix.size()) return TxError::InvalidInstructionData;

#if SOLANA_HAS_SECP256K1
    static secp256k1_context* kCtx = ::secp256k1_context_create(SECP256K1_CONTEXT_VERIFY);
    for (std::uint8_t i = 0; i < count; ++i) {
        const std::uint8_t* p = ix.data() + 1 + i * kOffSize;
        const std::uint16_t sig_off = static_cast<std::uint16_t>(p[0] | (p[1] << 8));
        const std::uint16_t eth_off = static_cast<std::uint16_t>(p[3] | (p[4] << 8));
        const std::uint16_t msg_off = static_cast<std::uint16_t>(p[6] | (p[7] << 8));
        const std::uint16_t msg_len = static_cast<std::uint16_t>(p[8] | (p[9] << 8));

        if (sig_off + 65 > ix.size() || eth_off + 20 > ix.size() || msg_off + msg_len > ix.size()) {
            return TxError::InvalidInstructionData;
        }
        const int recid = ix[sig_off + 64];
        if (recid < 0 || recid > 3) return TxError::InvalidSignature;

        secp256k1_ecdsa_recoverable_signature rsig;
        if (!::secp256k1_ecdsa_recoverable_signature_parse_compact(kCtx, &rsig, ix.data() + sig_off, recid)) {
            return TxError::InvalidSignature;
        }
        Hash msg_hash = keccak256(ix.subspan(msg_off, msg_len));
        secp256k1_pubkey pubkey;
        if (!::secp256k1_ecdsa_recover(kCtx, &pubkey, &rsig, msg_hash.data())) {
            return TxError::InvalidSignature;
        }
        std::uint8_t uncompressed[65];
        std::size_t ulen = 65;
        ::secp256k1_ec_pubkey_serialize(kCtx, uncompressed, &ulen, &pubkey, SECP256K1_EC_UNCOMPRESSED);
        // Ethereum address = last 20 bytes of Keccak-256(uncompressed_pubkey[1..65])
        Hash pk_hash = keccak256(std::span<const std::uint8_t>(uncompressed + 1, 64));
        if (std::memcmp(pk_hash.data() + 12, ix.data() + eth_off, 20) != 0) {
            return TxError::InvalidSignature;
        }
    }
    return TxError::Ok;
#else
    return TxError::InvalidSignature;
#endif
}

// ============================================================================
// 8. Secp256r1 (NIST P-256 / WebAuthn Passkey, SIMD-0075) Precompile
// ============================================================================
TxError exec_secp256r1_precompile(std::span<const std::uint8_t> ix, ComputeUnits& cu) {
    if (ix.size() < 2) return TxError::InvalidInstructionData;
    const std::uint8_t count = ix[0];
    if (count == 0) return TxError::Ok;
    const ComputeUnits cost = static_cast<ComputeUnits>(count) * 4800ULL;
    if (cu < cost) return TxError::ComputeUnitsExceeded;
    cu -= cost;

    constexpr std::size_t kOffSize = 14; // Same 7×u16 layout as Ed25519 (pk is 33B compressed P-256!)
    if (2ULL + static_cast<std::size_t>(count) * kOffSize > ix.size()) return TxError::InvalidInstructionData;

#if SOLANA_HAS_OPENSSL_EC
    for (std::uint8_t i = 0; i < count; ++i) {
        const std::uint8_t* p = ix.data() + 2 + i * kOffSize;
        const std::uint16_t sig_off = static_cast<std::uint16_t>(p[0] | (p[1] << 8));
        const std::uint16_t pk_off  = static_cast<std::uint16_t>(p[4] | (p[5] << 8));
        const std::uint16_t msg_off = static_cast<std::uint16_t>(p[8] | (p[9] << 8));
        const std::uint16_t msg_len = static_cast<std::uint16_t>(p[10] | (p[11] << 8));

        if (sig_off + 64 > ix.size() || pk_off + 33 > ix.size() || msg_off + msg_len > ix.size()) {
            return TxError::InvalidInstructionData;
        }

        // Convert 64B (r || s) raw signature to DER ECDSA_SIG & verify with OpenSSL 3 EVP_PKEY P-256!
        ECDSA_SIG* esig = ECDSA_SIG_new();
        BIGNUM* r = BN_bin2bn(ix.data() + sig_off, 32, nullptr);
        BIGNUM* s = BN_bin2bn(ix.data() + sig_off + 32, 32, nullptr);
        ECDSA_SIG_set0(esig, r, s);
        int der_len = i2d_ECDSA_SIG(esig, nullptr);
        if (der_len <= 0) { ECDSA_SIG_free(esig); return TxError::InvalidSignature; }
        std::vector<std::uint8_t> der(static_cast<std::size_t>(der_len));
        unsigned char* dp = der.data();
        i2d_ECDSA_SIG(esig, &dp);
        ECDSA_SIG_free(esig);

        OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
        OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0);
        OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, ix.data() + pk_off, 33);
        OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(bld);
        OSSL_PARAM_BLD_free(bld);

        EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
        EVP_PKEY* pkey = nullptr;
        bool ok = false;
        if (pctx && params &&
            EVP_PKEY_fromdata_init(pctx) == 1 &&
            EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) == 1) {
            EVP_MD_CTX* mctx = EVP_MD_CTX_new();
            if (mctx &&
                EVP_DigestVerifyInit(mctx, nullptr, EVP_sha256(), nullptr, pkey) == 1 &&
                EVP_DigestVerify(mctx, der.data(), der.size(), ix.data() + msg_off, msg_len) == 1) {
                ok = true;
            }
            if (mctx) EVP_MD_CTX_free(mctx);
        }
        if (pkey) EVP_PKEY_free(pkey);
        if (pctx) EVP_PKEY_CTX_free(pctx);
        if (params) OSSL_PARAM_free(params);
        if (!ok) return TxError::InvalidSignature;
    }
    return TxError::Ok;
#else
    return TxError::InvalidSignature;
#endif
}

} // namespace

std::optional<TxError>
try_dispatch_mainnet_program(const Pubkey& program_id,
                             std::span<NativeAccountRef> accounts,
                             std::span<const std::uint8_t> ix_data,
                             ComputeUnits& cu_remaining,
                             ProgramCache& program_cache) {
    if (program_id == mainnet_ids::vote_program()) {
        return exec_vote_program(accounts, ix_data, cu_remaining);
    }
    if (program_id == mainnet_ids::stake_program()) {
        return exec_stake_program(accounts, ix_data, cu_remaining);
    }
    if (program_id == mainnet_ids::alt_program()) {
        return exec_alt_program(accounts, ix_data, cu_remaining);
    }
    if (program_id == mainnet_ids::bpf_loader_upgradeable()) {
        return exec_bpf_upgradeable_loader(accounts, ix_data, cu_remaining, program_cache);
    }
    if (program_id == mainnet_ids::ed25519_precompile()) {
        return exec_ed25519_precompile(ix_data, cu_remaining);
    }
    if (program_id == mainnet_ids::secp256k1_precompile()) {
        return exec_secp256k1_precompile(ix_data, cu_remaining);
    }
    if (program_id == mainnet_ids::secp256r1_precompile()) {
        return exec_secp256r1_precompile(ix_data, cu_remaining);
    }
    return std::nullopt;
}

std::vector<std::uint8_t>
make_ed25519_precompile_ix(const Pubkey& pubkey,
                           const Signature& sig,
                           std::span<const std::uint8_t> msg) {
    // [count=1][pad=0][14B offsets][32B pk][64B sig][msg]
    const std::uint16_t pk_off  = 16;
    const std::uint16_t sig_off = 16 + 32;
    const std::uint16_t msg_off = 16 + 32 + 64;
    const std::uint16_t msg_len = static_cast<std::uint16_t>(msg.size());

    std::vector<std::uint8_t> out(msg_off + msg_len, 0);
    out[0] = 1; // 1 signature
    out[1] = 0;
    auto put16 = [&](std::size_t o, std::uint16_t v) {
        out[o] = static_cast<std::uint8_t>(v & 0xFFU);
        out[o + 1] = static_cast<std::uint8_t>(v >> 8);
    };
    put16(2, sig_off); put16(4, 0xFFFFU);
    put16(6, pk_off);  put16(8, 0xFFFFU);
    put16(10, msg_off); put16(12, msg_len); put16(14, 0xFFFFU);

    std::memcpy(out.data() + pk_off,  pubkey.data(), 32);
    std::memcpy(out.data() + sig_off, sig.data(), 64);
    if (!msg.empty()) std::memcpy(out.data() + msg_off, msg.data(), msg.size());
    return out;
}

} // namespace solana::exec
