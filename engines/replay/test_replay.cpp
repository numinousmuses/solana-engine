// ============================================================================
// engines/replay/test_replay.cpp — Fork-Aware Parallel Block Replay Tests
// ============================================================================
// Verifies:
//   1. Parallel vs Sequential block replay produces BIT-EXACT `bank_hash`!
//   2. Corrupted PoH hash in any entry is immediately rejected!
//   3. Competing sibling forks (slot 1A vs slot 1B) produce independent valid
//      bank hashes without cross-fork state corruption!
// ============================================================================

#include "replay_engine.hpp"
#include "test_macros.hpp"

#include <cstdio>
#include <vector>

using namespace solana;
using namespace solana::accounts;
using namespace solana::exec;
using namespace solana::replay;

namespace {

Block make_synthetic_block(Slot slot, const Hash& parent_bank, const Hash& parent_poh,
                           const std::vector<Pubkey>& pks, std::size_t num_entries,
                           std::size_t txs_per_entry, std::uint64_t hashes_per_entry,
                           std::uint64_t seed_off) {
    Block blk;
    blk.slot             = slot;
    blk.parent_slot      = slot - 1;
    blk.parent_bank_hash = parent_bank;
    blk.parent_poh_hash  = parent_poh;

    Hash cur_poh = parent_poh;
    for (std::size_t e = 0; e < num_entries; ++e) {
        proto::Entry entry;
        for (std::size_t t = 0; t < txs_per_entry; ++t) {
            std::size_t i = e * txs_per_entry + t + seed_off;
            std::size_t a = (i * 13) % pks.size();
            std::size_t b = (i * 29 + 3) % pks.size();
            if (a == b) b = (b + 1) % pks.size();
            entry.transactions.push_back(
                ExecutionEngine::make_system_transfer(pks[a], pks[b], 500 + (i % 1000)));
        }
        Hash pre    = crypto::poh_hash_chain(cur_poh, hashes_per_entry - 1);
        Hash merkle = proto::Entry::compute_tx_merkle_root(entry.transactions);
        cur_poh     = crypto::poh_mixin(pre, merkle);
        entry.num_hashes = hashes_per_entry;
        entry.hash       = cur_poh;
        blk.entries.push_back(std::move(entry));
    }
    return blk;
}

void test_parallel_vs_sequential_bank_hash_and_forks() {
    AccountsDb db_seq(64), db_par(64);
    ProgramCache cache;
    std::vector<Pubkey> pks(256);
    for (std::size_t i = 0; i < pks.size(); ++i) {
        pks[i] = Pubkey::from_u64(i + 1);
        Account a{10'000'000'000ULL, programs::SYSTEM_PROGRAM, false, 0, {}};
        db_seq.store(db_seq.root_fork(), pks[i], a);
        db_par.store(db_par.root_fork(), pks[i], a);
    }

    Hash genesis_bank = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("genesis-bank"), 12);
    Hash genesis_poh  = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("genesis-poh"),  11);

    Block blk1 = make_synthetic_block(1, genesis_bank, genesis_poh, pks, 32, 32, 200, 0);

    ReplayEngine rep_seq(db_seq, cache, 1);
    ReplayEngine rep_par(db_par, cache, 0);

    auto r_seq = rep_seq.replay_block(db_seq.root_fork(), blk1, {true, false, false});
    auto r_par = rep_par.replay_block(db_par.root_fork(), blk1, {true, false, true});

    CHECK(r_seq.error == ReplayError::Ok);
    CHECK(r_par.error == ReplayError::Ok);
    CHECK(r_par.total_txs == 1024);
    CHECK(r_par.succeeded_txs == 1024);
    CHECK(r_par.accounts_delta_hash == r_seq.accounts_delta_hash);
    CHECK(r_par.bank_hash == r_seq.bank_hash);

    // Competing sibling fork 1B branching from root_fork produces a distinct valid bank_hash!
    Block blk1b = make_synthetic_block(1, genesis_bank, genesis_poh, pks, 16, 16, 100, 5000);
    auto r_1b = rep_par.replay_block(db_par.root_fork(), blk1b, {true, false, true});
    CHECK(r_1b.error == ReplayError::Ok);
    CHECK(r_1b.bank_hash != r_par.bank_hash);

    // Corrupt a single bit in an entry's PoH hash -> MUST reject with InvalidPohChain!
    Block bad_blk = blk1;
    bad_blk.entries[10].hash.bytes[0] ^= 0x01;
    auto r_bad = rep_par.replay_block(db_par.root_fork(), bad_blk, {true, false, true});
    CHECK(r_bad.error == ReplayError::InvalidPohChain);

    std::printf("[PASS] test_parallel_vs_sequential_bank_hash_and_forks (1,024 txs, bit-exact bank hash)\n");
}

} // namespace

int main() {
    test_parallel_vs_sequential_bank_hash_and_forks();
    std::printf("ALL Block Replay Engine tests PASSED!\n");
    return 0;
}
