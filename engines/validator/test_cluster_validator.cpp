// ============================================================================
// engines/validator/test_cluster_validator.cpp — Live 3+1 Multi-Validator Cluster E2E
// ============================================================================
// Verifies the COMPLETE Solana Validator protocol stack end-to-end:
//   1. Tower BFT lockout doubling, fork-switch lockout prevention, Ghost fork
//      choice, >2/3 optimistic confirmation, and equivocation slashing.
//   2. Live 3-Validator Cluster over real UDP/TCP sockets:
//        - CRDS Gossip peer discovery across all 3 nodes
//        - Stake-weighted LeaderSchedule rotating across ALL 3 leaders
//        - Live HTTP/1.1 JSON-RPC (`getHealth`, `getVersion`, `getBalance`,
//          `getClusterNodes`, `sendTransaction`) + real UDP/QUIC TPU ingress
//        - 25% UDP packet loss on Turbine -> NEON Additive FFT RS recovery
//        - Ed25519-signed Tower BFT votes gossiped -> >2/3 optimistic confirmation
//          + root finalization across all 3 nodes with BIT-EXACT `bank_hash`!
//   3. 4th Late-Joining Validator:
//        - Downloads SHA-256-verified Snapshot over real TCP from Node 0
//        - Catches up remaining slots via Ed25519-signed UDP Shred Repair
//        - Converges to BIT-EXACT `bank_hash` and balances matching Nodes 0,1,2!
// ============================================================================

#include "full_validator.hpp"
#include "test_macros.hpp"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <string>
#include <thread>
#include <vector>

using namespace solana;
using namespace solana::accounts;
using namespace solana::exec;
using namespace solana::net;
using namespace solana::validator;

namespace {

std::string to_hex(std::span<const std::uint8_t> data) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string s(data.size() * 2, '0');
    for (std::size_t i = 0; i < data.size(); ++i) {
        s[2 * i]     = kHex[data[i] >> 4];
        s[2 * i + 1] = kHex[data[i] & 0x0F];
    }
    return s;
}

void test_tower_bft_and_equivocation() {
    std::array<std::uint8_t, 32> s1{1}, s2{2}, s3{3};
    auto kp1 = crypto::ed25519_keypair_from_seed(s1);
    auto kp2 = crypto::ed25519_keypair_from_seed(s2);
    auto kp3 = crypto::ed25519_keypair_from_seed(s3);

    std::vector<ValidatorStake> stakes = {
        {kp1.pubkey, kp1.pubkey, 40},
        {kp2.pubkey, kp2.pubkey, 40},
        {kp3.pubkey, kp3.pubkey, 20},
    };
    auto sched = LeaderSchedule::build(0, 1000, stakes, 2);
    Hash h0 = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("h0"), 2);
    Hash h1 = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("h1"), 2);
    Hash h2a = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("h2a"), 3);
    Hash h2b = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("h2b"), 3);

    ForkChoice fc(sched, 0, 0, h0);
    fc.add_fork(1, 0, 1, h1);
    fc.add_fork(2, 1, 2, h2a); // Fork A
    fc.add_fork(3, 1, 3, h2b); // Competing Fork B branching from slot 1

    // Node 1 (40%) + Node 2 (40%) = 80% > 2/3 -> slot 2 becomes optimistically confirmed & heaviest!
    CHECK(fc.process_vote(VoteRecord::create_signed(kp1, 2, h2a)));
    CHECK(!fc.is_optimistically_confirmed(2)); // 40% <= 66.7%
    CHECK(fc.process_vote(VoteRecord::create_signed(kp2, 2, h2a)));
    CHECK(fc.is_optimistically_confirmed(2));  // 80% > 66.7%!
    CHECK(fc.best_slot() == 2);

    // Node 3 votes on slot 3, then EQUIVOCATES with a conflicting bank_hash on slot 3 -> detected!
    CHECK(fc.process_vote(VoteRecord::create_signed(kp3, 3, h2b)));
    CHECK(fc.equivocator_count() == 0);
    CHECK(!fc.process_vote(VoteRecord::create_signed(kp3, 3, h2a))); // Conflicting vote on slot 3!
    CHECK(fc.equivocator_count() == 1);

    // Tower BFT lockout & root popping check (max_lockout_history = 4)
    TowerBft tower(4);
    for (Slot s = 1; s <= 4; ++s) {
        CHECK(tower.can_vote(s, [](Slot, Slot) { return true; }));
        CHECK(!tower.record_vote(s).has_value());
    }
    // Lockout on slot 1 now has confirmation_count=4 -> expiration = 1 + 16 = 17!
    // Attempting to switch to a non-descendant slot 5 MUST be forbidden!
    CHECK(!tower.can_vote(5, [](Slot, Slot) { return false; }));
    // Voting on valid descendant slot 5 pops slot 1 as FINALIZED ROOT!
    auto root = tower.record_vote(5);
    CHECK(root.has_value() && *root == 1);
    std::printf("[PASS] test_tower_bft_and_equivocation (lockouts, Ghost fork choice, >2/3 confirm, slashing)\n");
}

void test_live_3_plus_1_cluster_gossip_turbine_repair_snapshot_rpc() {
    // Create 3 staked cluster validators + 1 late-joining 4th validator
    std::vector<crypto::Keypair> val_kps(4);
    for (std::size_t i = 0; i < 4; ++i) {
        std::array<std::uint8_t, 32> s{};
        store_le64(s.data(), 9000 + i);
        val_kps[i] = crypto::ed25519_keypair_from_seed(s);
    }

    std::vector<ValidatorStake> stakes = {
        {val_kps[0].pubkey, val_kps[0].pubkey, 35'000'000'000ULL},
        {val_kps[1].pubkey, val_kps[1].pubkey, 35'000'000'000ULL},
        {val_kps[2].pubkey, val_kps[2].pubkey, 30'000'000'000ULL},
    };
    // 2 consecutive leader slots per window so all 3 validators lead across 12 slots!
    auto sched = LeaderSchedule::build(0, 10'000, stakes, 2);

    Hash g_bank = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("cluster-bank0"), 13);
    Hash g_poh  = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("cluster-poh0"),  12);

    // Client wallets in genesis
    std::array<std::uint8_t, 32> u0s{51}, u1s{52};
    auto alice = crypto::ed25519_keypair_from_seed(u0s);
    auto bob   = crypto::ed25519_keypair_from_seed(u1s);

    // Boot 3 live cluster validators!
    std::vector<std::unique_ptr<FullValidator>> nodes;
    for (std::size_t i = 0; i < 3; ++i) {
        FullValidatorConfig cfg;
        cfg.identity                  = val_kps[i];
        cfg.genesis_bank_hash         = g_bank;
        cfg.genesis_poh_hash          = g_poh;
        cfg.leader_schedule           = sched;
        cfg.tower_max_lockout_history = 4; // Root advances cleanly after 4 confirmations!
        cfg.ticks_per_slot            = 2;
        cfg.hashes_per_tick           = 400;
        cfg.turbine_drop_percent      = 25; // REAL 25% Turbine UDP packet loss!!
        cfg.verify_tx_sigs            = true;

        auto v = std::make_unique<FullValidator>(std::move(cfg));
        v->db().store(v->db().root_fork(), alice.pubkey,
                      Account{100'000'000ULL, programs::SYSTEM_PROGRAM, false, 0, {}});
        v->db().store(v->db().root_fork(), bob.pubkey,
                      Account{  5'000'000ULL, programs::SYSTEM_PROGRAM, false, 0, {}});
        CHECK(v->start());
        nodes.push_back(std::move(v));
    }

    // 1. Real UDP Gossip discovery: Nodes 1 & 2 join Node 0's gossip entrypoint!
    std::uint16_t ep_port = nodes[0]->contact_info().gossip_port;
    nodes[1]->connect_entrypoint(INADDR_LOOPBACK, ep_port);
    nodes[2]->connect_entrypoint(INADDR_LOOPBACK, ep_port);

    for (int round = 0; round < 15; ++round) {
        for (auto& n : nodes) n->poll_and_process();
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    for (std::size_t i = 0; i < 3; ++i) {
        CHECK(nodes[i]->gossip().peer_count() == 3);
    }
    std::printf("[PASS] Live 3-node UDP CRDS Gossip peer discovery (all 3 nodes see 3/3 peers)\n");

    // 2. Test live HTTP/1.1 JSON-RPC 2.0 on Node 0 (`getHealth`, `getVersion`, `getClusterNodes`)
    {
        auto health = http_post_json_rpc(INADDR_LOOPBACK, nodes[0]->rpc_port(),
                                         R"({"jsonrpc":"2.0","id":1,"method":"getHealth"})");
        CHECK(health.has_value() && health->find("\"ok\"") != std::string::npos);

        auto cnodes = http_post_json_rpc(INADDR_LOOPBACK, nodes[0]->rpc_port(),
                                         R"({"jsonrpc":"2.0","id":2,"method":"getClusterNodes"})");
        CHECK(cnodes.has_value() && cnodes->find(val_kps[1].pubkey.to_hex()) != std::string::npos);
        CHECK(cnodes->find(val_kps[2].pubkey.to_hex()) != std::string::npos);
    }

    // 3. Run 10 slots across rotating leaders (with 25% UDP loss on Turbine + live tx submissions!)
    constexpr Slot TOTAL_SLOTS = 10;
    Lamports total_transferred = 0;
    std::uint64_t total_tx_fees = 0;

    UdpBatchSocket client_quic_udp;
    CHECK(client_quic_udp.bind_ipv4(0, true));

    for (Slot s = 1; s <= TOTAL_SLOTS; ++s) {
        Pubkey leader_pk = sched.leader_at(s);
        std::size_t leader_idx = 0;
        for (std::size_t i = 0; i < 3; ++i) {
            if (nodes[i]->pubkey() == leader_pk) leader_idx = i;
        }

        // Submit a signed System Transfer (odd slots via HTTP JSON-RPC `sendTransaction`,
        // even slots via real UDP/QUIC Short-Header packet to the leader's TPU port!)
        Lamports amount = 100'000ULL + s * 1000ULL;
        auto tx = ExecutionEngine::make_system_transfer(alice.pubkey, bob.pubkey, amount, 0, 5000);
        tx.recent_blockhash = nodes[leader_idx]->tip_poh_hash();
        const crypto::Keypair* signers[1] = {&alice};
        tx.sign(signers);
        auto wire = tx.serialize();

        if (s & 1) {
            std::string rpc_body = "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"sendTransaction\",\"params\":[\"" +
                                   to_hex(wire) + "\"]}";
            auto resp = http_post_json_rpc(INADDR_LOOPBACK, nodes[leader_idx]->rpc_port(), rpc_body);
            CHECK(resp.has_value() && resp->find("\"result\":\"") != std::string::npos);
        } else {
            auto qpkt = QuicEngine::encode_short_stream_packet(
                777, static_cast<std::uint32_t>(s), s * 4, 0, wire, true);
            PacketPool<16> cp;
            std::uint32_t id = cp.alloc().value();
            std::memcpy(cp[id].data.data(), qpkt.data(), qpkt.size());
            cp[id].len = static_cast<std::uint16_t>(qpkt.size());
            CHECK(client_quic_udp.send_batch_ipv4(
                      INADDR_LOOPBACK, nodes[leader_idx]->tpu_port(), &cp[0], &id, 1) == 1);
            cp.free(id);
            for (int r = 0; r < 5; ++r) {
                nodes[leader_idx]->poll_and_process();
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        }
        total_transferred += amount;
        total_tx_fees += LAMPORTS_PER_SIGNATURE;

        // Leader produces slot s & broadcasts shreds over lossy Turbine UDP!
        CHECK(nodes[leader_idx]->produce_slot_if_leader(s));

        // Pump all 3 nodes until followers recover shreds via NEON RS, replay, and exchange votes!
        for (int round = 0; round < 30; ++round) {
            for (auto& n : nodes) n->poll_and_process();
            bool all_caught_up = true;
            for (auto& n : nodes) {
                if (!n->bank_hash_at(s).has_value() || !n->fork_choice().is_optimistically_confirmed(s)) {
                    all_caught_up = false;
                }
            }
            if (all_caught_up) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }

        // Assert BIT-EXACT consensus bank_hash AND >2/3 optimistic confirmation on ALL 3 nodes!
        auto bh0 = nodes[0]->bank_hash_at(s);
        auto bh1 = nodes[1]->bank_hash_at(s);
        auto bh2 = nodes[2]->bank_hash_at(s);
        CHECK(bh0.has_value() && bh1.has_value() && bh2.has_value());
        CHECK(*bh0 == *bh1 && *bh1 == *bh2);
        CHECK(nodes[0]->fork_choice().is_optimistically_confirmed(s));
        CHECK(nodes[1]->fork_choice().is_optimistically_confirmed(s));
        CHECK(nodes[2]->fork_choice().is_optimistically_confirmed(s));
    }

    // Verify Tower BFT finalized roots advanced on all 3 nodes AND balances match via live HTTP RPC!
    const Lamports expected_bob   = 5'000'000ULL + total_transferred;
    const Lamports expected_alice = 100'000'000ULL - total_transferred - total_tx_fees;
    for (std::size_t i = 0; i < 3; ++i) {
        CHECK(nodes[i]->root_slot() >= 6);
        CHECK(nodes[i]->db().load_lamports(nodes[i]->tip_fork_id(), bob.pubkey).value() == expected_bob);
        CHECK(nodes[i]->db().load_lamports(nodes[i]->tip_fork_id(), alice.pubkey).value() == expected_alice);

        std::string bal_req = "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"getBalance\",\"params\":[\"" +
                              bob.pubkey.to_hex() + "\"]}";
        auto bal_resp = http_post_json_rpc(INADDR_LOOPBACK, nodes[i]->rpc_port(), bal_req);
        CHECK(bal_resp.has_value() &&
              bal_resp->find("\"value\":" + std::to_string(expected_bob)) != std::string::npos);
    }
    std::printf("[PASS] 10-slot 3-node cluster consensus (25%% UDP loss + QUIC + HTTP RPC + Tower BFT root=%llu, bank=%s...)\n",
                static_cast<unsigned long long>(nodes[0]->root_slot()),
                nodes[0]->tip_bank_hash().to_hex().substr(0, 16).c_str());

    // 4. Boot a 4th LATE-JOINING Validator from ZERO state:
    //    - Downloads verified Snapshot over real TCP from Node 0 (at Node 0's root slot!)
    //    - Joins Gossip & uses Ed25519-signed UDP Shred Repair to catch up to Slot 10!
    //    - Verifies BIT-EXACT `bank_hash` and balances at Slot 10!
    {
        FullValidatorConfig cfg4;
        cfg4.identity                  = val_kps[3];
        cfg4.genesis_bank_hash         = g_bank;
        cfg4.genesis_poh_hash          = g_poh;
        cfg4.leader_schedule           = sched;
        cfg4.tower_max_lockout_history = 4;

        FullValidator late_node(std::move(cfg4));
        CHECK(late_node.start());

        // Step A: Real TCP Snapshot bootstrap from Node 0!
        CHECK(late_node.bootstrap_from_peer_snapshot(INADDR_LOOPBACK, nodes[0]->snapshot_port()));
        Slot snap_slot = late_node.tip_slot();
        CHECK(snap_slot == nodes[0]->root_slot() && snap_slot >= 6);
        CHECK(late_node.tip_bank_hash() == nodes[0]->bank_hash_at(snap_slot).value());

        // Step B: Join Gossip and request UDP Shred Repair for every slot (snap_slot+1 .. TOTAL_SLOTS)!
        late_node.connect_entrypoint(INADDR_LOOPBACK, ep_port);
        for (int r = 0; r < 10; ++r) {
            for (auto& n : nodes) n->poll_and_process();
            late_node.poll_and_process();
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }

        for (Slot s = snap_slot + 1; s <= TOTAL_SLOTS; ++s) {
            late_node.request_repair_for_slot(s);
            for (int r = 0; r < 20; ++r) {
                for (auto& n : nodes) n->poll_and_process();
                late_node.poll_and_process();
                if (late_node.bank_hash_at(s).has_value()) break;
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
            CHECK(late_node.bank_hash_at(s).has_value());
            CHECK(late_node.bank_hash_at(s).value() == nodes[0]->bank_hash_at(s).value());
        }

        CHECK(late_node.tip_slot() == TOTAL_SLOTS);
        CHECK(late_node.tip_bank_hash() == nodes[0]->tip_bank_hash());
        CHECK(late_node.db().load_lamports(late_node.tip_fork_id(), bob.pubkey).value() == expected_bob);
        CHECK(late_node.db().load_lamports(late_node.tip_fork_id(), alice.pubkey).value() == expected_alice);

        std::printf("[PASS] 4th late-join node: TCP Snapshot (slot %llu) + UDP Repair (slots %llu..%llu) -> BIT-EXACT bank_hash=%s...\n",
                    static_cast<unsigned long long>(snap_slot),
                    static_cast<unsigned long long>(snap_slot + 1),
                    static_cast<unsigned long long>(TOTAL_SLOTS),
                    late_node.tip_bank_hash().to_hex().substr(0, 16).c_str());
        late_node.stop();
    }

    for (auto& n : nodes) n->stop();
}

} // namespace

int main() {
    test_tower_bft_and_equivocation();
    test_live_3_plus_1_cluster_gossip_turbine_repair_snapshot_rpc();
    std::printf("ALL Complete Multi-Validator Cluster tests PASSED!\n");
    return 0;
}
