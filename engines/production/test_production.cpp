// ============================================================================
// engines/production/test_production.cpp — Leader Produce -> Follower Replay E2E
// ============================================================================
// Produces a real block on a Leader `AccountsDb` (packing prioritized txs,
// executing them, mixing into hardware PoH), then feeds the emitted `Block`
// to an independent Follower `AccountsDb` + `ReplayEngine` and asserts
// BIT-EXACT `bank_hash` and `accounts_delta_hash` consensus equivalence!
// ============================================================================

#include "production_engine.hpp"
#include "test_macros.hpp"

#include <cstdio>
#include <vector>

using namespace solana;
using namespace solana::accounts;
using namespace solana::exec;
using namespace solana::prod;
using namespace solana::replay;

int main() {
    AccountsDb leader_db(64), follower_db(64);
    ProgramCache cache;

    constexpr std::size_t NUM_ACCS = 256;
    std::vector<Pubkey> pks(NUM_ACCS);
    for (std::size_t i = 0; i < NUM_ACCS; ++i) {
        pks[i] = Pubkey::from_u64(i + 1);
        Account a{100'000'000'000ULL, programs::SYSTEM_PROGRAM, false, 0, {}};
        leader_db.store(leader_db.root_fork(), pks[i], a);
        follower_db.store(follower_db.root_fork(), pks[i], a);
    }

    // Build mempool with mixed priority fees + hot-account contention
    std::vector<proto::Transaction> mempool;
    for (std::size_t i = 0; i < 600; ++i) {
        std::size_t a = i % 128;
        std::size_t b = (i % 3 == 0) ? 200 : (128 + (i % 128)); // Account 200 is hot!
        auto tx = ExecutionEngine::make_system_transfer(pks[a], pks[b], 1000, (i % 50) * 10'000, 100'000);
        tx.arrival_time_ns = i * 100'000ULL;
        mempool.push_back(std::move(tx));
    }

    Hash g_bank = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("g-bank"), 6);
    Hash g_poh  = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("g-poh"),  5);

    ProducerConfig pcfg;
    pcfg.ticks_per_slot  = 8;
    pcfg.hashes_per_tick = 1000;
    pcfg.use_fee_density_packer = true;

    BlockProducer producer(leader_db, cache);
    auto produced = producer.produce_block(1, 0, leader_db.root_fork(), g_bank, g_poh, mempool, pcfg);
    CHECK(produced.included_txs > 0);
    CHECK(produced.total_fees > 0);

    // Independent Follower replays the leader's block and verifies PoH + bank hash!
    ReplayEngine follower(follower_db, cache);
    auto replayed = follower.replay_block(follower_db.root_fork(), produced.block, {true, false, true});
    CHECK(replayed.error == ReplayError::Ok);
    CHECK(replayed.accounts_delta_hash == produced.accounts_delta_hash);
    CHECK(replayed.bank_hash == produced.bank_hash);

    // Compare Fee-Density vs FIFO on identical mempool!
    AccountsDb fifo_db(64);
    for (std::size_t i = 0; i < NUM_ACCS; ++i) {
        fifo_db.store(fifo_db.root_fork(), pks[i], Account{100'000'000'000ULL, programs::SYSTEM_PROGRAM, false, 0, {}});
    }
    pcfg.use_fee_density_packer = false;
    BlockProducer fifo_prod(fifo_db, cache);
    auto fifo_blk = fifo_prod.produce_block(1, 0, fifo_db.root_fork(), g_bank, g_poh, mempool, pcfg);
    CHECK(produced.total_fees >= fifo_blk.total_fees);

    std::printf("[PASS] Leader produce -> Follower replay E2E consensus bank_hash match! (opt_fees=%llu vs fifo_fees=%llu)\n",
                static_cast<unsigned long long>(produced.total_fees),
                static_cast<unsigned long long>(fifo_blk.total_fees));
    return 0;
}
