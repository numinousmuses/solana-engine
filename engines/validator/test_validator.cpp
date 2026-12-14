// ============================================================================
// engines/validator/test_validator.cpp — Full 8-Engine Leader <-> Follower E2E Test
// ============================================================================
// Exercises the ENTIRE Solana validator stack across 3 consecutive slots:
//   1. Clients sign real Ed25519 Solana transactions (System Transfers + sBPF
//      ARM64-JIT AMM Swaps!) and send them over RFC 9000 QUIC Short-Header packets.
//   2. Leader Validator ingests QUIC streams, verifies Ed25519 sigs, packs &
//      executes blocks, mixes into ARMv8 hardware PoH, and shreds via Stage-Tiled
//      64B NEON Additive FFT Reed-Solomon + 4-way ARMv8 SHA-256 Merkle trees.
//   3. Turbine network simulation drops 35% of UDP shreds and shuffles the rest!
//   4. Follower Validator receives lossy shreds over real loopback UDP sockets,
//      recovers ALL missing shreds via RS erasure coding, verifies Merkle + PoH
//      + replays in parallel across 18 cores, and asserts BIT-EXACT CONSENSUS
//      `bank_hash` match on all 3 slots, then finalizes root!
// ============================================================================

#include "test_macros.hpp"
#include "validator.hpp"

#include <algorithm>
#include <cstdio>
#include <netinet/in.h>
#include <vector>

using namespace solana;
using namespace solana::accounts;
using namespace solana::exec;
using namespace solana::net;
using namespace solana::validator;

int main() {
    std::array<std::uint8_t, 32> leader_seed{1, 3, 5, 7};
    std::array<std::uint8_t, 32> follower_seed{2, 4, 6, 8};
    auto leader_kp   = crypto::ed25519_keypair_from_seed(leader_seed);
    auto follower_kp = crypto::ed25519_keypair_from_seed(follower_seed);

    Hash g_bank = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("sol-genesis-bank"), 16);
    Hash g_poh  = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("sol-genesis-poh"),  15);

    ValidatorNode leader(leader_kp, g_bank, g_poh);
    ValidatorNode follower(follower_kp, g_bank, g_poh);

    // Deploy an ARM64-JIT sBPF DeFi AMM program on both nodes!
    sbpf::ProgramBuilder amm;
    amm.ldxdw(2, 1, 24).ldxdw(3, 1, 32).ldxdw(4, 1, 48)
       .mul64_imm(4, 997).mov64_reg(5, 2).mul64_imm(5, 1000).add64_reg(5, 4)
       .mov64_reg(6, 4).mul64_reg(6, 3).div64_reg(6, 5)
       .ldxdw(4, 1, 48).add64_reg(2, 4).sub64_reg(3, 6)
       .stxdw(1, 2, 24).stxdw(1, 3, 32).mov64_imm(0, 0).exit();
    Pubkey amm_prog = Pubkey::from_u64(777'777);
    CHECK(leader.programs().deploy_program(amm_prog, amm.build()));
    CHECK(follower.programs().deploy_program(amm_prog, amm.build()));

    // Genesis state: 32 client wallets + 4 AMM pools
    constexpr std::size_t NUM_USERS = 32;
    std::vector<crypto::Keypair> users(NUM_USERS);
    for (std::size_t i = 0; i < NUM_USERS; ++i) {
        std::array<std::uint8_t, 32> s{};
        store_le64(s.data(), 1000 + i);
        users[i] = crypto::ed25519_keypair_from_seed(s);
        Account a{50'000'000'000ULL, programs::SYSTEM_PROGRAM, false, 0, {}};
        leader.db().store(leader.db().root_fork(), users[i].pubkey, a);
        follower.db().store(follower.db().root_fork(), users[i].pubkey, a);
    }
    std::vector<Pubkey> pools(4);
    for (std::size_t p = 0; p < 4; ++p) {
        pools[p] = Pubkey::from_u64(800'000 + p);
        Account pa{1'000'000, amm_prog, false, 0, std::vector<std::uint8_t>(16, 0)};
        store_le64(pa.data.data() + 0, 10'000'000'000ULL);
        store_le64(pa.data.data() + 8, 10'000'000'000ULL);
        leader.db().store(leader.db().root_fork(), pools[p], pa);
        follower.db().store(follower.db().root_fork(), pools[p], pa);
    }

    // Bind real loopback UDP sockets for Leader -> Follower Turbine broadcast!
    UdpBatchSocket leader_udp, follower_udp;
    CHECK(leader_udp.bind_ipv4(0, true));
    CHECK(follower_udp.bind_ipv4(0, true));

    // Run 3 consecutive slots end-to-end!
    for (Slot slot = 1; slot <= 3; ++slot) {
        std::vector<std::vector<std::uint8_t>> quic_pkts;
        for (std::size_t i = 0; i < 40; ++i) {
            const auto& sender = users[i % NUM_USERS];
            const auto& recip  = users[(i + 7) % NUM_USERS];
            proto::Transaction tx;
            if (i % 4 == 0) {
                std::uint8_t dx[8];
                store_le64(dx, 50'000ULL + slot * 1000 + i);
                Pubkey w[1] = {pools[i % 4]};
                tx = ExecutionEngine::make_sbpf_call(sender.pubkey, amm_prog, w, dx, 5000, 100'000);
            } else {
                tx = ExecutionEngine::make_system_transfer(sender.pubkey, recip.pubkey, 10'000 + i, 2000, 5000);
            }
            const crypto::Keypair* signers[1] = {&sender};
            tx.sign(signers);
            auto wire = tx.serialize();
            quic_pkts.push_back(QuicEngine::encode_short_stream_packet(
                100 + i, static_cast<std::uint32_t>(slot * 100 + i), i * 4, 0, wire, true));
        }

        // 1. Leader ingests QUIC packets + verifies Ed25519 sigs
        std::size_t admitted = leader.ingest_quic_packets(quic_pkts, true);
        CHECK(admitted == 40);

        // 2. Leader produces block + shreds via NEON Additive FFT RS + Merkle!
        prod::ProducerConfig pcfg;
        pcfg.ticks_per_slot = 4;
        pcfg.hashes_per_tick = 1000;
        auto lout = leader.produce_and_shred_slot(slot, pcfg);
        CHECK(lout.produced.included_txs == 40);
        CHECK(!lout.shreds.empty());

        // 3. Simulate lossy Turbine UDP broadcast (DROP 35% of shreds + reverse order!)
        std::vector<shred::ShredPacket> surviving;
        for (std::size_t i = 0; i < lout.shreds.size(); ++i) {
            // Drop 22 out of every 64 shreds (~34.4% packet loss, within 50% RS capacity!)
            if ((i % 64) < 22) continue;
            surviving.push_back(lout.shreds[i]);
        }
        std::reverse(surviving.begin(), surviving.end());

        // Transmit surviving shreds over REAL OS loopback UDP socket!
        PacketPool<512> pool;
        std::vector<shred::ShredPacket> udp_received;
        udp_received.reserve(surviving.size());
        for (std::size_t off = 0; off < surviving.size(); off += 16) {
            std::size_t cnt = std::min<std::size_t>(16, surviving.size() - off);
            std::uint32_t tidx[16], ridx[16];
            for (std::size_t k = 0; k < cnt; ++k) {
                tidx[k] = pool.alloc().value();
                ridx[k] = pool.alloc().value();
                std::memcpy(pool[tidx[k]].data.data(), surviving[off + k].raw.data(), shred::SHRED_PACKET_SIZE);
                pool[tidx[k]].len = shred::SHRED_PACKET_SIZE;
            }
            CHECK(leader_udp.send_batch_ipv4(INADDR_LOOPBACK, follower_udp.local_port(), &pool[0], tidx, cnt) == cnt);
            std::size_t got = follower_udp.recv_batch(&pool[0], ridx, cnt);
            CHECK(got == cnt);
            for (std::size_t k = 0; k < got; ++k) {
                shred::ShredPacket sp;
                std::memcpy(sp.raw.data(), pool[ridx[k]].data.data(), shred::SHRED_PACKET_SIZE);
                udp_received.push_back(sp);
                pool.free(tidx[k]);
                pool.free(ridx[k]);
            }
        }

        // 4. Follower recovers lost shreds via NEON RS, replays block, and checks Bank Hash!
        auto frep = follower.receive_shreds_and_replay(
            slot, udp_received, leader.pubkey(), lout.serialized_block_bytes, true);
        CHECK(frep.has_value());
        CHECK(frep->error == replay::ReplayError::Ok);
        CHECK(frep->accounts_delta_hash == lout.produced.accounts_delta_hash);
        CHECK(frep->bank_hash == lout.produced.bank_hash);

        std::printf("[PASS] Slot %llu: QUIC(40 tx) -> Produce -> Shred(35%% UDP loss) -> RS Recover -> Replay: BIT-EXACT bank_hash=%s...\n",
                    static_cast<unsigned long long>(slot),
                    frep->bank_hash.to_hex().substr(0, 16).c_str());
    }

    // Finalize slot 2 as root on both nodes!
    CHECK(leader.finalize_root(2));
    CHECK(follower.finalize_root(2));
    std::printf("ALL End-to-End 8-Engine Integrated Validator tests PASSED!\n");
    return 0;
}
