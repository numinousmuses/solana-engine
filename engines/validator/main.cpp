// ============================================================================
// engines/validator/main.cpp — Standalone `solana-validator` CLI Daemon
// ============================================================================
// Usage examples:
//   # Boot a single-node localnet validator with live JSON-RPC on port 8899:
//   ./build/release/solana-validator --localnet --rpc-port 8899 --slot-ms 200
//
//   # Smoke-test 10 slots and exit cleanly:
//   ./build/release/solana-validator --localnet --rpc-port 8899 --slot-ms 50 --max-slots 10
//
//   # Query live node via curl:
//   curl -s http://127.0.0.1:8899 -X POST -H "Content-Type: application/json" \
//     -d '{"jsonrpc":"2.0","id":1,"method":"getSlot"}'
// ============================================================================

#include "full_validator.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>

using namespace solana;
using namespace solana::validator;

namespace {
std::atomic<bool> g_stop{false};

void handle_signal(int) {
    g_stop.store(true, std::memory_order_release);
}

void print_usage(const char* argv0) {
    std::printf(
        "solana-validator (solana-engine C++23 independent validator)\n"
        "Usage: %s [options]\n"
        "  --localnet               Single-node localnet mode (default)\n"
        "  --identity-seed <u64>    Deterministic Ed25519 identity seed (default: 1)\n"
        "  --rpc-port <u16>         HTTP JSON-RPC 2.0 port (default: 8899)\n"
        "  --gossip-port <u16>      UDP CRDS Gossip port (default: 8001)\n"
        "  --tpu-port <u16>         UDP/QUIC TPU ingress port (default: 8003)\n"
        "  --tvu-port <u16>         UDP Turbine TVU port (default: 8004)\n"
        "  --repair-port <u16>      UDP Shred Repair port (default: 8005)\n"
        "  --snapshot-port <u16>    TCP Snapshot server port (default: 8006)\n"
        "  --entrypoint <port>      Loopback entrypoint gossip port to join\n"
        "  --slot-ms <u64>          Slot duration in milliseconds (default: 400)\n"
        "  --max-slots <u64>        Exit cleanly after producing/replaying N slots (0=forever)\n"
        "  --ledger-dir <path>      Enable persistent Accounts/Blockstore WAL in directory\n"
        "  --help                   Show this help\n",
        argv0);
}
} // namespace

int main(int argc, char** argv) {
    std::uint64_t identity_seed = 1;
    std::uint16_t rpc_port      = 8899;
    std::uint16_t gossip_port   = 8001;
    std::uint16_t tpu_port      = 8003;
    std::uint16_t tvu_port      = 8004;
    std::uint16_t repair_port   = 8005;
    std::uint16_t snapshot_port = 8006;
    std::uint16_t entrypoint    = 0;
    std::uint64_t slot_ms       = 400;
    std::uint64_t max_slots     = 0;
    std::string   ledger_dir;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto next_u64 = [&]() -> std::uint64_t {
            if (i + 1 >= argc) { std::fprintf(stderr, "Missing value for %s\n", arg.c_str()); std::exit(1); }
            return std::strtoull(argv[++i], nullptr, 10);
        };
        if (arg == "--help" || arg == "-h") { print_usage(argv[0]); return 0; }
        else if (arg == "--localnet")       { /* default single-node leader */ }
        else if (arg == "--identity-seed")  { identity_seed = next_u64(); }
        else if (arg == "--rpc-port")       { rpc_port      = static_cast<std::uint16_t>(next_u64()); }
        else if (arg == "--gossip-port")    { gossip_port   = static_cast<std::uint16_t>(next_u64()); }
        else if (arg == "--tpu-port")       { tpu_port      = static_cast<std::uint16_t>(next_u64()); }
        else if (arg == "--tvu-port")       { tvu_port      = static_cast<std::uint16_t>(next_u64()); }
        else if (arg == "--repair-port")    { repair_port   = static_cast<std::uint16_t>(next_u64()); }
        else if (arg == "--snapshot-port")  { snapshot_port = static_cast<std::uint16_t>(next_u64()); }
        else if (arg == "--entrypoint")     { entrypoint    = static_cast<std::uint16_t>(next_u64()); }
        else if (arg == "--slot-ms")        { slot_ms       = next_u64(); }
        else if (arg == "--max-slots")      { max_slots     = next_u64(); }
        else if (arg == "--ledger-dir")     {
            if (i + 1 >= argc) { std::fprintf(stderr, "Missing value for --ledger-dir\n"); return 1; }
            ledger_dir = argv[++i];
        } else {
            std::fprintf(stderr, "Unknown option: %s\n", arg.c_str());
            return 1;
        }
    }

    std::signal(SIGINT,  handle_signal);
    std::signal(SIGTERM, handle_signal);

    std::array<std::uint8_t, 32> seed{};
    store_le64(seed.data(), identity_seed);
    auto id_kp = crypto::ed25519_keypair_from_seed(seed);

    FullValidatorConfig cfg;
    cfg.identity                  = id_kp;
    cfg.genesis_bank_hash         = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("solana-engine-genesis-bank"), 26);
    cfg.genesis_poh_hash          = crypto::Sha256::hash(reinterpret_cast<const std::uint8_t*>("solana-engine-genesis-poh"),  25);
    cfg.gossip_port               = gossip_port;
    cfg.tpu_port                  = tpu_port;
    cfg.tvu_port                  = tvu_port;
    cfg.repair_port               = repair_port;
    cfg.snapshot_port             = snapshot_port;
    cfg.rpc_port                  = rpc_port;
    cfg.tower_max_lockout_history = 8;
    cfg.ticks_per_slot            = 4;
    cfg.hashes_per_tick           = 2000;
    cfg.allow_airdrop             = true;
    cfg.ledger_dir                = ledger_dir;

    std::vector<ValidatorStake> stakes = {{id_kp.pubkey, id_kp.pubkey, 100'000'000'000ULL}};
    cfg.leader_schedule = LeaderSchedule::build(0, 432'000, stakes);

    FullValidator node(std::move(cfg));
    // Fund validator's own identity wallet in genesis for localnet convenience
    node.db().store(node.db().root_fork(), id_kp.pubkey,
                    accounts::Account{1'000'000 * LAMPORTS_PER_SOL, programs::SYSTEM_PROGRAM, false, 0, {}});

    if (!node.start()) {
        std::fprintf(stderr, "ERROR: Failed to bind validator sockets (ports may be in use)\n");
        return 1;
    }

    if (entrypoint != 0) {
        node.connect_entrypoint(0x7F000001U, entrypoint);
    }

    std::printf("=================================================================\n");
    std::printf(" solana-validator (solana-engine C++23) ONLINE\n");
    std::printf(" Identity : %s\n", node.pubkey().to_hex().c_str());
    std::printf(" JSON-RPC : http://127.0.0.1:%u\n", node.rpc_port());
    std::printf(" Gossip   : 127.0.0.1:%u | TPU: %u | TVU: %u | Repair: %u | Snap: %u\n",
                node.contact_info().gossip_port, node.tpu_port(),
                node.contact_info().tvu_port, node.contact_info().repair_port,
                node.snapshot_port());
    std::printf("=================================================================\n");
    std::fflush(stdout);

    Slot current_slot = 1;
    while (!g_stop.load(std::memory_order_acquire)) {
        auto t0 = std::chrono::steady_clock::now();
        node.poll_and_process();
        (void)node.produce_slot_if_leader(current_slot);

        if (current_slot % 5 == 0 || (max_slots > 0 && current_slot == max_slots)) {
            std::printf("[slot=%4llu | root=%4llu | peers=%zu | bank=%s...]\n",
                        static_cast<unsigned long long>(node.tip_slot()),
                        static_cast<unsigned long long>(node.root_slot()),
                        node.gossip().peer_count(),
                        node.tip_bank_hash().to_hex().substr(0, 16).c_str());
            std::fflush(stdout);
        }

        if (max_slots > 0 && current_slot >= max_slots) break;
        ++current_slot;

        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0);
        if (elapsed.count() < static_cast<long long>(slot_ms)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(slot_ms) - elapsed);
        }
    }

    node.stop();
    std::printf("solana-validator stopped cleanly at slot %llu (root %llu).\n",
                static_cast<unsigned long long>(node.tip_slot()),
                static_cast<unsigned long long>(node.root_slot()));
    return 0;
}
