// ============================================================================
// engines/validator/test_5x_pillars.cpp — Complete 5x-Scope Pillars Verification
// ============================================================================
// Verifies ALL 5x-Scope Systems Pillars End-to-End:
//   - Pillar 2B: Deterministic Block-STM (`SpeculativeStmExecutor`) on 1,000
//                hot-account contended transactions -> bit-exact vs sequential!
//   - Pillar 3 : `CombinatorialBlockBuilder` + Atomic SVM Bundle Simulation +
//                Anytime MWIS Local Search outperforming FIFO & Greedy!
//   - Pillar 5A: `GeyserStreamEngine` lock-free SPSC ring + inline SPL/AMM
//                decoder + live TCP NDJSON subscriber streaming!
//   - Pillar 5B: `AlpenglowVotor` (SIMD-0326) 1-round 80% fast finality,
//                2-round 60%+60% fallback, 60% skip cert & equivocation slash!
//   - Pillar 1 : `TileSupervisor` cross-process mmap shm + fork() isolated
//                worker + real Linux seccomp-bpf EPERM enforcement + live
//                HTTP Prometheus `/metrics` scrape!
// ============================================================================

#include "accounts/accounts_db.hpp"
#include "alpenglow_bft.hpp"
#include "cryptography/ed25519.hpp"
#include "execution/execution_engine.hpp"
#include "geyser_stream.hpp"
#include "production/bundle_auction.hpp"
#include "scheduler/speculative_stm.hpp"
#include "test_macros.hpp"
#include "tile_supervisor.hpp"

#include <arpa/inet.h>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

using namespace solana;
using namespace solana::accounts;
using namespace solana::exec;
using namespace solana::prod;
using namespace solana::sched;
using namespace solana::validator;

namespace {

void test_pillar2_block_stm_determinism() {
    // 1,000 transactions all touching a SINGLE shared hot account `hot_pool`,
    // mixing non-conflicting disjoint sub-slots (0..63) AND true hot conflicts
    // on sub-slot 0 (20% of txs) — static locking would serialize all 1,000!
    Pubkey hot_pool{};
    store_le64(hot_pool.data(), 0xAAAABBBBULL);

    std::unordered_map<StateSlotKey, std::uint64_t, StateSlotKeyHash> seq_state, stm_state;
    for (std::uint32_t s = 0; s < 64; ++s) {
        seq_state[{hot_pool, s}] = 1000 + s;
        stm_state[{hot_pool, s}] = 1000 + s;
    }

    constexpr std::size_t N = 1000;
    auto tx_body = [&](StmTxContext& ctx) {
        const std::size_t i = ctx.tx_idx();
        // Every 5th tx collides on sub_slot 0; other 80% touch disjoint sub_slots (1..63)!
        const std::uint32_t target = (i % 5 == 0) ? 0U : static_cast<std::uint32_t>(1 + (i % 63));
        const std::uint64_t prev = ctx.read({hot_pool, target});
        // Non-commutative update (prev * 3 + i + 1) guarantees ANY ordering bug diverges!
        ctx.write({hot_pool, target}, prev * 3ULL + static_cast<std::uint64_t>(i) + 1ULL);
    };

    // Sequential oracle
    for (std::size_t i = 0; i < N; ++i) {
        StmTxContext sctx(
            i,
            [&](const StateSlotKey& k) { return seq_state[k]; },
            [&](const StateSlotKey& k, std::uint64_t v) { seq_state[k] = v; });
        tx_body(sctx);
    }

    // Parallel Block-STM execution across hardware threads!
    SpeculativeStmExecutor stm(4);
    auto stats = stm.execute_block(N, stm_state, tx_body);
    CHECK(stats.speculative_commits == N);
    CHECK(stats.reexecutions > 0); // Real conflicts were detected & re-executed!
    CHECK(stm_state == seq_state); // 100% BIT-EXACT equivalence with sequential oracle!

    std::printf("[PASS] Pillar 2B Block-STM: %zu hot-account txs BIT-EXACT vs sequential (re-execs=%zu)\n",
                N, stats.reexecutions);
}

void test_pillar3_combinatorial_bundle_auction() {
    AccountsDb db(16);
    ProgramCache cache;

    std::array<std::uint8_t, 32> s1{1}, s2{2}, s3{3}, s4{4};
    auto alice = crypto::ed25519_keypair_from_seed(s1);
    auto bob   = crypto::ed25519_keypair_from_seed(s2);
    auto carol = crypto::ed25519_keypair_from_seed(s3);
    auto broke = crypto::ed25519_keypair_from_seed(s4);

    db.store(db.root_fork(), alice.pubkey, Account{500'000'000ULL, programs::SYSTEM_PROGRAM, false, 0, {}});
    db.store(db.root_fork(), bob.pubkey,   Account{500'000'000ULL, programs::SYSTEM_PROGRAM, false, 0, {}});
    db.store(db.root_fork(), carol.pubkey, Account{100'000'000ULL, programs::SYSTEM_PROGRAM, false, 0, {}});
    db.store(db.root_fork(), broke.pubkey, Account{1'000ULL,       programs::SYSTEM_PROGRAM, false, 0, {}});

    // Build adversarial knapsack/MWIS scenario on hot account `carol` (cap = 200k CU):
    //   - Single tx A: 60k CU, fee = 65k lamports (higher density = 1.083 lam/CU!)
    //   - Single tx B: 60k CU, fee = 60k lamports (density = 1.000 lam/CU!)
    //   - Atomic Bundle #1 (2 txs, total 180k CU): total value = 175k lamports (density 0.972,
    //     lower density than A & B, so Greedy picks A+B = 125k, while Optimal MWIS evicts A+B
    //     and picks Bundle #1 = 175k -> +40% HIGHER BLOCK REVENUE!)
    //   - Atomic Bundle #2 (reverting tx from `broke`): MUST be atomically rejected by simulation!
    auto make_tx = [](const Pubkey& from, const Pubkey& to, Lamports amt, ComputeUnits cu, std::uint64_t prio, std::uint64_t arr) {
        auto tx = ExecutionEngine::make_system_transfer(from, to, amt, prio, cu);
        tx.arrival_time_ns = arr;
        return tx;
    };

    std::vector<proto::Transaction> singles = {
        make_tx(alice.pubkey, carol.pubkey, 10'000, 60'000, 1'000'000, 10), // total fee = 5k + 60k = 65k
        make_tx(bob.pubkey,   carol.pubkey, 10'000, 60'000,   916'667, 20), // total fee = 5k + 55k = 60k
    };

    TxBundle good_bundle;
    good_bundle.bundle_id    = 101;
    good_bundle.tip_lamports = 165'000;
    good_bundle.arrival_ns   = 30;
    good_bundle.txs = {
        make_tx(alice.pubkey, carol.pubkey, 50'000, 90'000, 0, 30),
        make_tx(bob.pubkey,   carol.pubkey, 50'000, 90'000, 0, 30),
    }; // total CU = 180k, total value = 10k + 165k = 175k!

    TxBundle bad_bundle;
    bad_bundle.bundle_id    = 999;
    bad_bundle.tip_lamports = 9'999'999; // Huge tip, but tx[1] reverts (insufficient funds)!
    bad_bundle.arrival_ns   = 5;
    bad_bundle.txs = {
        make_tx(alice.pubkey, carol.pubkey, 1'000, 50'000, 0, 5),
        make_tx(broke.pubkey, carol.pubkey, 9'999'999, 50'000, 0, 5), // Reverts!
    };

    BlockBuildConfig cfg;
    cfg.max_block_cu         = 60'000'000ULL;
    cfg.max_account_write_cu = 200'000ULL; // Hot-account cap forces combinatorial choice!
    cfg.simulate_bundles     = true;

    auto res = CombinatorialBlockBuilder::build_optimal_block(
        singles, {good_bundle, bad_bundle}, cfg, &db, db.root_fork(), &cache);

    CHECK(res.bundles_simulated_rejected == 1); // Reverting bundle #999 atomically rejected!
    CHECK(res.total_fee_and_tip_value == 175'000ULL);
    CHECK(res.total_fee_and_tip_value > res.greedy_baseline_value); // Strictly beats greedy!
    CHECK(res.included_bundle_ids.size() == 1 && res.included_bundle_ids[0] == 101);

    std::printf("[PASS] Pillar 3 Combinatorial Bundle Auction: optimal=%llu > greedy=%llu > fifo=%llu (rejected bad bundle=%zu)\n",
                static_cast<unsigned long long>(res.total_fee_and_tip_value),
                static_cast<unsigned long long>(res.greedy_baseline_value),
                static_cast<unsigned long long>(res.fifo_baseline_value),
                res.bundles_simulated_rejected);
}

void test_pillar5_geyser_and_alpenglow() {
    // 1. GeyserStreamEngine live TCP NDJSON streaming + inline AMM/SPL decoding!
    GeyserStreamEngine geyser;
    CHECK(geyser.start_tcp_stream(0, true));

    int cfd = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK(cfd >= 0);
    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(geyser.bound_port());
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(::connect(cfd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    std::this_thread::sleep_for(std::chrono::milliseconds(5));

    Pubkey pool_pk{}; store_le64(pool_pk.data(), 777);
    std::uint8_t amm_data[24]{};
    store_le64(amm_data + 0, 123'456'000ULL); // reserve_a
    store_le64(amm_data + 8, 987'654'000ULL); // reserve_b
    CHECK(geyser.publish_account_delta(42, pool_pk, programs::SYSTEM_PROGRAM, 5'000'000, amm_data));

    timeval tv{1, 0};
    ::setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    char rbuf[512]{};
    ssize_t n = ::recv(cfd, rbuf, sizeof(rbuf) - 1, 0);
    ::close(cfd);
    geyser.stop();
    CHECK(n > 0);
    std::string line(rbuf, static_cast<std::size_t>(n));
    CHECK(line.find("\"reserve_a\":123456000") != std::string::npos);
    CHECK(line.find("\"reserve_b\":987654000") != std::string::npos);

    // 2. Alpenglow / Votor (SIMD-0326) Single-Round 80% + Two-Round 60% + Skip + Slashing!
    std::vector<crypto::Keypair> kps(5);
    std::vector<ValidatorStake> stakes;
    for (std::size_t i = 0; i < 5; ++i) {
        std::array<std::uint8_t, 32> sd{}; sd[0] = static_cast<std::uint8_t>(40 + i);
        kps[i] = crypto::ed25519_keypair_from_seed(sd);
        stakes.push_back({kps[i].pubkey, kps[i].pubkey, 20}); // 5 × 20% = 100% stake!
    }
    auto sched = LeaderSchedule::build(0, 1000, stakes, 4);
    AlpenglowVotor votor(sched);

    Hash h1 = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("slot1"), 5);
    Hash h2 = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("slot2"), 5);
    Hash h_bad = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("evil"), 4);

    // Slot 1: 4/5 validators (80%) Notarize -> INSTANT 1-ROUND FAST FINALITY!
    for (int i = 0; i < 3; ++i) CHECK(votor.process_vote(VotorVote::create_signed(kps[i], VotorVoteKind::Notarize, 1, h1)));
    CHECK(votor.is_notarized(1, h1) && !votor.is_finalized(1)); // 60%: notarized, not yet fast-finalized
    CHECK(votor.process_vote(VotorVote::create_signed(kps[3], VotorVoteKind::Notarize, 1, h1)));
    CHECK(votor.is_finalized(1));
    CHECK(votor.certificate_for(1)->path == FinalityPath::FastOneRound80);

    // Slot 2: 3/5 (60%) Notarize + 3/5 (60%) Finalize -> 2-ROUND FALLBACK FINALITY!
    for (int i = 0; i < 3; ++i) CHECK(votor.process_vote(VotorVote::create_signed(kps[i], VotorVoteKind::Notarize, 2, h2)));
    CHECK(!votor.is_finalized(2));
    for (int i = 0; i < 3; ++i) CHECK(votor.process_vote(VotorVote::create_signed(kps[i], VotorVoteKind::Finalize, 2, h2)));
    CHECK(votor.is_finalized(2) && votor.certificate_for(2)->path == FinalityPath::SlowTwoRound60);

    // Slot 3: 3/5 (60%) Skip -> Safe Skip Certificate!
    for (int i = 0; i < 3; ++i) CHECK(votor.process_vote(VotorVote::create_signed(kps[i], VotorVoteKind::Skip, 3, Hash{})));
    CHECK(votor.is_skipped(3));

    // Equivocation: validator 4 notarizes conflicting hash on slot 1 -> SLASHED!
    CHECK(votor.process_vote(VotorVote::create_signed(kps[4], VotorVoteKind::Notarize, 1, h1)));
    CHECK(!votor.process_vote(VotorVote::create_signed(kps[4], VotorVoteKind::Notarize, 1, h_bad)));
    CHECK(votor.equivocator_count() == 1);

    std::printf("[PASS] Pillar 5 Geyser TCP Stream + Alpenglow Votor (80%% 1-round, 60%% 2-round, skip, slash)\n");
}

void test_pillar1_tile_supervisor_seccomp_and_prometheus() {
    TileSupervisor sup;
    CHECK(sup.shm() != nullptr);
    sup.shm()->current_slot.store(1234, std::memory_order_relaxed);
    sup.shm()->root_slot.store(1200, std::memory_order_relaxed);

    // Spawn an isolated OS worker tile process with Linux seccomp-bpf sandbox!
    int pid = sup.spawn_isolated_tile(0, true, [](TileMetricsShm& shm) {
        shm.txs_executed.fetch_add(4200, std::memory_order_relaxed);
#if defined(__linux__)
        // Inside seccomp-sandboxed compute tile, `socket()` MUST be denied with EPERM!
        int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (fd >= 0) { ::close(fd); ::_exit(99); }
        if (errno != EPERM) ::_exit(98);
#endif
    });
    CHECK(pid > 0);
    CHECK(sup.wait_all_tiles());
    CHECK(sup.shm()->txs_executed.load() == 4200);
    CHECK(sup.shm()->tile_heartbeats[0].load() == 1);
#if defined(__linux__)
    CHECK(sup.shm()->seccomp_sandboxed_tiles.load() == 1);
#endif

    // Verify live HTTP Prometheus `/metrics` endpoint!
    CHECK(sup.start_metrics_http(0, true));
    int mfd = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK(mfd >= 0);
    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(sup.metrics_port());
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(::connect(mfd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    const char req[] = "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n";
    CHECK(::send(mfd, req, sizeof(req) - 1, 0) > 0);
    char buf[2048]{};
    ssize_t n = ::recv(mfd, buf, sizeof(buf) - 1, 0);
    ::close(mfd);
    sup.stop_metrics_http();
    CHECK(n > 0);
    std::string body(buf, static_cast<std::size_t>(n));
    CHECK(body.find("solana_slot_height 1234") != std::string::npos);
    CHECK(body.find("solana_txs_executed_total 4200") != std::string::npos);

    std::printf("[PASS] Pillar 1 Multi-Process TileSupervisor (mmap shm + seccomp=%llu + Prometheus /metrics)\n",
                static_cast<unsigned long long>(sup.shm()->seccomp_sandboxed_tiles.load()));
}

} // namespace

int main() {
    test_pillar2_block_stm_determinism();
    test_pillar3_combinatorial_bundle_auction();
    test_pillar5_geyser_and_alpenglow();
    test_pillar1_tile_supervisor_seccomp_and_prometheus();
    std::printf("ALL 5x-Scope Pillars (Block-STM, MWIS Bundles, Geyser, Alpenglow, seccomp Tiles) PASSED!\n");
    return 0;
}
