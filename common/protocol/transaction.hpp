#pragma once
// ============================================================================
// common/protocol/transaction.hpp — Solana Wire Transaction & Entry Codec
// ============================================================================
// TEACHING NOTE:
// A Solana Legacy Transaction on the wire has the exact binary layout:
//   [compact-u16: num_sigs] [Signature × num_sigs]
//   --- message bytes (signed by every signature above!) ---
//   [u8: num_required_signatures]
//   [u8: num_readonly_signed_accounts]
//   [u8: num_readonly_unsigned_accounts]
//   [compact-u16: num_account_keys] [Pubkey × num_account_keys]
//   [Hash: recent_blockhash]
//   [compact-u16: num_instructions]
//     for each instruction:
//       [u8: program_id_index]
//       [compact-u16: num_account_indices] [u8 × num_account_indices]
//       [compact-u16: data_len]            [u8 × data_len]
//
// Why is the account key list ordered by privilege?
//   [0 .. num_req_sigs - num_ro_signed)                    -> Writable Signers
//   [num_req_sigs - num_ro_signed .. num_req_sigs)         -> Readonly Signers
//   [num_req_sigs .. num_keys - num_ro_unsigned)           -> Writable Non-Signers
//   [num_keys - num_ro_unsigned .. num_keys)               -> Readonly Non-Signers
//
// Because of this sorted layout, checking `is_signer(idx)` or `is_writable(idx)`
// is TWO integer comparisons—no hash table or bitmask unpacking required!
// ============================================================================

#include "cryptography/ed25519.hpp"
#include "cryptography/sha256.hpp"
#include "primitives/types.hpp"

#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <vector>

namespace solana::proto {

struct MessageHeader {
    std::uint8_t num_required_signatures{0};
    std::uint8_t num_readonly_signed_accounts{0};
    std::uint8_t num_readonly_unsigned_accounts{0};
};

struct CompiledInstruction {
    std::uint8_t              program_id_index{0};
    std::vector<std::uint8_t> accounts;
    std::vector<std::uint8_t> data;
};

struct Transaction {
    std::vector<Signature>           signatures;
    MessageHeader                    header{};
    std::vector<Pubkey>              account_keys;
    Hash                             recent_blockhash{};
    std::vector<CompiledInstruction> instructions;

    // Cached/optional metadata populated during ingestion/scheduling (not on wire)
    std::uint64_t arrival_time_ns{0};
    std::uint64_t priority_fee_micro_lamports{0};
    ComputeUnits  compute_unit_limit{DEFAULT_TX_CU_LIMIT};

    [[nodiscard]] bool is_signer(std::size_t idx) const noexcept {
        return idx < header.num_required_signatures;
    }

    [[nodiscard]] bool is_writable(std::size_t idx) const noexcept {
        if (idx >= account_keys.size()) return false;
        if (idx < header.num_required_signatures) {
            return idx < static_cast<std::size_t>(
                header.num_required_signatures - header.num_readonly_signed_accounts);
        }
        std::size_t num_writable_unsigned =
            account_keys.size() - header.num_required_signatures - header.num_readonly_unsigned_accounts;
        return idx < (header.num_required_signatures + num_writable_unsigned);
    }

    [[nodiscard]] std::uint64_t total_fee_lamports() const noexcept {
        std::uint64_t base = static_cast<std::uint64_t>(signatures.size()) * LAMPORTS_PER_SIGNATURE;
        // Priority fee = ceil(cu_limit * micro_lamports_per_cu / 1_000_000)
        __uint128_t prio = (static_cast<__uint128_t>(compute_unit_limit) *
                            priority_fee_micro_lamports + 999'999ULL) / 1'000'000ULL;
        return base + static_cast<std::uint64_t>(prio);
    }

    // Serialize just the message portion (what Ed25519 signers sign!).
    [[nodiscard]] std::vector<std::uint8_t> serialize_message() const {
        std::vector<std::uint8_t> out;
        out.reserve(256);
        out.push_back(header.num_required_signatures);
        out.push_back(header.num_readonly_signed_accounts);
        out.push_back(header.num_readonly_unsigned_accounts);

        std::uint8_t tmp[3];
        std::size_t n = CompactU16::encode(static_cast<std::uint16_t>(account_keys.size()), tmp);
        out.insert(out.end(), tmp, tmp + n);
        for (const auto& pk : account_keys) {
            out.insert(out.end(), pk.data(), pk.data() + 32);
        }
        out.insert(out.end(), recent_blockhash.data(), recent_blockhash.data() + 32);

        n = CompactU16::encode(static_cast<std::uint16_t>(instructions.size()), tmp);
        out.insert(out.end(), tmp, tmp + n);
        for (const auto& ix : instructions) {
            out.push_back(ix.program_id_index);
            n = CompactU16::encode(static_cast<std::uint16_t>(ix.accounts.size()), tmp);
            out.insert(out.end(), tmp, tmp + n);
            out.insert(out.end(), ix.accounts.begin(), ix.accounts.end());
            n = CompactU16::encode(static_cast<std::uint16_t>(ix.data.size()), tmp);
            out.insert(out.end(), tmp, tmp + n);
            out.insert(out.end(), ix.data.begin(), ix.data.end());
        }
        return out;
    }

    // Serialize complete wire transaction.
    [[nodiscard]] std::vector<std::uint8_t> serialize() const {
        std::vector<std::uint8_t> out;
        out.reserve(512);
        std::uint8_t tmp[3];
        std::size_t n = CompactU16::encode(static_cast<std::uint16_t>(signatures.size()), tmp);
        out.insert(out.end(), tmp, tmp + n);
        for (const auto& sig : signatures) {
            out.insert(out.end(), sig.data(), sig.data() + 64);
        }
        auto msg = serialize_message();
        out.insert(out.end(), msg.begin(), msg.end());
        return out;
    }

    // Sign transaction in-place with provided keypairs (matching account_keys[0..k-1]).
    void sign(std::span<const crypto::Keypair* const> signers) {
        auto msg = serialize_message();
        signatures.resize(signers.size());
        for (std::size_t i = 0; i < signers.size(); ++i) {
            signatures[i] = crypto::ed25519_sign(*signers[i], msg);
        }
    }

    // Parse & structurally sanitize a wire transaction. Rejects truncated,
    // trailing-garbage, non-canonical compact-u16, or out-of-range account indices.
    [[nodiscard]] static std::optional<Transaction>
    deserialize(std::span<const std::uint8_t> wire) {
        if (wire.size() > MAX_TX_PACKET_SIZE) return std::nullopt;
        std::size_t off = 0;

        auto num_sigs = CompactU16::decode(wire, off);
        if (!num_sigs || *num_sigs == 0) return std::nullopt;
        if (off + static_cast<std::size_t>(*num_sigs) * 64 > wire.size()) return std::nullopt;

        Transaction tx;
        tx.signatures.resize(*num_sigs);
        for (std::uint16_t i = 0; i < *num_sigs; ++i) {
            std::memcpy(tx.signatures[i].data(), wire.data() + off, 64);
            off += 64;
        }

        if (off + 3 > wire.size()) return std::nullopt;
        tx.header.num_required_signatures        = wire[off++];
        tx.header.num_readonly_signed_accounts   = wire[off++];
        tx.header.num_readonly_unsigned_accounts = wire[off++];

        if (tx.header.num_required_signatures != tx.signatures.size()) return std::nullopt;
        if (tx.header.num_readonly_signed_accounts >= tx.header.num_required_signatures) {
            return std::nullopt; // Fee payer (index 0) MUST be a writable signer!
        }

        auto num_keys = CompactU16::decode(wire, off);
        if (!num_keys || *num_keys < tx.header.num_required_signatures) return std::nullopt;
        if (static_cast<std::size_t>(tx.header.num_required_signatures) +
            static_cast<std::size_t>(tx.header.num_readonly_unsigned_accounts) > *num_keys) {
            return std::nullopt;
        }
        if (off + static_cast<std::size_t>(*num_keys) * 32 + 32 > wire.size()) return std::nullopt;

        tx.account_keys.resize(*num_keys);
        for (std::uint16_t i = 0; i < *num_keys; ++i) {
            std::memcpy(tx.account_keys[i].data(), wire.data() + off, 32);
            off += 32;
        }

        std::memcpy(tx.recent_blockhash.data(), wire.data() + off, 32);
        off += 32;

        auto num_ixs = CompactU16::decode(wire, off);
        if (!num_ixs) return std::nullopt;
        tx.instructions.resize(*num_ixs);

        for (std::uint16_t i = 0; i < *num_ixs; ++i) {
            if (off >= wire.size()) return std::nullopt;
            std::uint8_t prog_idx = wire[off++];
            if (prog_idx >= *num_keys) return std::nullopt;
            tx.instructions[i].program_id_index = prog_idx;

            auto acc_len = CompactU16::decode(wire, off);
            if (!acc_len || off + *acc_len > wire.size()) return std::nullopt;
            tx.instructions[i].accounts.resize(*acc_len);
            for (std::uint16_t j = 0; j < *acc_len; ++j) {
                std::uint8_t aidx = wire[off++];
                if (aidx >= *num_keys) return std::nullopt;
                tx.instructions[i].accounts[j] = aidx;
            }

            auto data_len = CompactU16::decode(wire, off);
            if (!data_len || off + *data_len > wire.size()) return std::nullopt;
            tx.instructions[i].data.assign(wire.data() + off, wire.data() + off + *data_len);
            off += *data_len;
        }

        // Strict canonical check: no trailing bytes allowed.
        if (off != wire.size()) return std::nullopt;
        return tx;
    }

    // Parse ComputeBudget instructions (SetComputeUnitLimit = 2, SetComputeUnitPrice = 3)
    // directly into `compute_unit_limit` and `priority_fee_micro_lamports`.
    void extract_compute_budget() noexcept {
        compute_unit_limit = DEFAULT_TX_CU_LIMIT;
        priority_fee_micro_lamports = 0;
        for (const auto& ix : instructions) {
            if (ix.program_id_index < account_keys.size() &&
                account_keys[ix.program_id_index] == programs::COMPUTE_BUDGET_PROGRAM) {
                if (ix.data.size() == 5 && ix.data[0] == 2) {
                    std::uint32_t lim = load_le32(ix.data.data() + 1);
                    compute_unit_limit = (lim > MAX_TX_CU_LIMIT) ? MAX_TX_CU_LIMIT : lim;
                } else if (ix.data.size() == 9 && ix.data[0] == 3) {
                    priority_fee_micro_lamports = load_le64(ix.data.data() + 1);
                }
            }
        }
    }
};

// ----------------------------------------------------------------------------
// Zero-Copy Transaction View (parses wire packet with ZERO heap allocations!)
// Used by the networking & sigverify tiles on the hot ingress path.
// ----------------------------------------------------------------------------
struct TransactionView {
    const Signature*    signatures{nullptr};
    std::uint16_t       num_signatures{0};
    const std::uint8_t* message_ptr{nullptr};
    std::size_t         message_len{0};
    MessageHeader       header{};
    const Pubkey*       account_keys{nullptr};
    std::uint16_t       num_account_keys{0};
    const std::uint8_t* recent_blockhash{nullptr};
    std::uint16_t       num_instructions{0};

    [[nodiscard]] static std::optional<TransactionView>
    parse(std::span<const std::uint8_t> wire) noexcept {
        if (wire.size() > MAX_TX_PACKET_SIZE) return std::nullopt;
        std::size_t off = 0;

        auto num_sigs = CompactU16::decode(wire, off);
        if (!num_sigs || *num_sigs == 0) return std::nullopt;
        if (off + static_cast<std::size_t>(*num_sigs) * 64 > wire.size()) return std::nullopt;

        TransactionView v;
        v.signatures     = reinterpret_cast<const Signature*>(wire.data() + off);
        v.num_signatures = *num_sigs;
        off += static_cast<std::size_t>(*num_sigs) * 64;

        v.message_ptr = wire.data() + off;
        v.message_len = wire.size() - off;

        if (off + 3 > wire.size()) return std::nullopt;
        v.header.num_required_signatures        = wire[off++];
        v.header.num_readonly_signed_accounts   = wire[off++];
        v.header.num_readonly_unsigned_accounts = wire[off++];
        if (v.header.num_required_signatures != v.num_signatures) return std::nullopt;
        if (v.header.num_readonly_signed_accounts >= v.header.num_required_signatures) return std::nullopt;

        auto num_keys = CompactU16::decode(wire, off);
        if (!num_keys || *num_keys < v.header.num_required_signatures) return std::nullopt;
        if (static_cast<std::size_t>(v.header.num_required_signatures) +
            static_cast<std::size_t>(v.header.num_readonly_unsigned_accounts) > *num_keys) return std::nullopt;
        if (off + static_cast<std::size_t>(*num_keys) * 32 + 32 > wire.size()) return std::nullopt;

        v.account_keys     = reinterpret_cast<const Pubkey*>(wire.data() + off);
        v.num_account_keys = *num_keys;
        off += static_cast<std::size_t>(*num_keys) * 32;

        v.recent_blockhash = wire.data() + off;
        off += 32;

        auto num_ixs = CompactU16::decode(wire, off);
        if (!num_ixs) return std::nullopt;
        v.num_instructions = *num_ixs;
        for (std::uint16_t i = 0; i < *num_ixs; ++i) {
            if (off >= wire.size() || wire[off++] >= *num_keys) return std::nullopt;
            auto alen = CompactU16::decode(wire, off);
            if (!alen || off + *alen > wire.size()) return std::nullopt;
            for (std::uint16_t j = 0; j < *alen; ++j) {
                if (wire[off++] >= *num_keys) return std::nullopt;
            }
            auto dlen = CompactU16::decode(wire, off);
            if (!dlen || off + *dlen > wire.size()) return std::nullopt;
            off += *dlen;
        }
        if (off != wire.size()) return std::nullopt;
        return v;
    }
};

// ----------------------------------------------------------------------------
// Entry: A PoH checkpoint optionally mixing in a batch of transactions.
//   - If `transactions.empty()`, it is a PoH tick (`hash = SHA256^{num_hashes}(prev)`).
//   - Otherwise, `hash = SHA256(SHA256^{num_hashes - 1}(prev) || tx_merkle_root)`.
// ----------------------------------------------------------------------------
struct Entry {
    std::uint64_t            num_hashes{0};
    Hash                     hash{};
    std::vector<Transaction> transactions;

    // Compute Merkle root of transaction signatures for PoH mixin (Solana Entry spec).
    [[nodiscard]] static Hash compute_tx_merkle_root(std::span<const Transaction> txs) noexcept {
        if (txs.empty()) return Hash{};
        std::vector<Hash> level;
        level.reserve(txs.size());
        for (const auto& tx : txs) {
            if (!tx.signatures.empty()) {
                level.push_back(crypto::Sha256::hash(tx.signatures[0].data(), 64));
            } else {
                level.push_back(Hash{});
            }
        }
        while (level.size() > 1) {
            std::vector<Hash> next;
            next.reserve((level.size() + 1) / 2);
            for (std::size_t i = 0; i < level.size(); i += 2) {
                const Hash& left  = level[i];
                const Hash& right = (i + 1 < level.size()) ? level[i + 1] : level[i];
                Hash parent;
                crypto::sha256_64(left.data(), right.data(), parent.data());
                next.push_back(parent);
            }
            level = std::move(next);
        }
        return level[0];
    }
};

} // namespace solana::proto
