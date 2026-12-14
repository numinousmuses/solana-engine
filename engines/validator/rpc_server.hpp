#pragma once
// ============================================================================
// engines/validator/rpc_server.hpp — HTTP/1.1 Solana JSON-RPC 2.0 Server
// ============================================================================
// TEACHING NOTE:
// Implements a zero-dependency HTTP/1.1 JSON-RPC 2.0 server supporting standard
// Solana RPC methods so wallets, CLI clients, curl, and cluster tests can query
// state and submit signed transactions directly to a live `FullValidator` node:
//   - `getHealth`
//   - `getVersion`
//   - `getSlot`
//   - `getBlockHeight`
//   - `getLatestBlockhash`
//   - `getBalance`           (params: [pubkey_hex])
//   - `getAccountInfo`       (params: [pubkey_hex])
//   - `getEpochInfo`
//   - `getClusterNodes`
//   - `sendTransaction`      (params: [wire_tx_hex])
//   - `requestAirdrop`       (params: [pubkey_hex, lamports] — localnet faucet)
// ============================================================================

#include "primitives/types.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace solana::validator {

struct RpcCallbacks {
    std::function<Slot()>                                         get_slot;
    std::function<Slot()>                                         get_root_slot;
    std::function<Hash()>                                         get_latest_blockhash;
    std::function<std::optional<Lamports>(const Pubkey&)>         get_balance;
    std::function<std::string(const Pubkey&)>                     get_account_info_json;
    std::function<std::string()>                                  get_epoch_info_json;
    std::function<std::string()>                                  get_cluster_nodes_json;
    std::function<std::optional<std::string>(std::span<const std::uint8_t>)> send_transaction;
    std::function<bool(const Pubkey&, Lamports)>                  request_airdrop;
};

class JsonRpcServer {
public:
    JsonRpcServer() = default;
    ~JsonRpcServer();

    JsonRpcServer(const JsonRpcServer&) = delete;
    JsonRpcServer& operator=(const JsonRpcServer&) = delete;

    bool start(std::uint16_t port, RpcCallbacks cbs, bool loopback_only = true);
    void stop();

    [[nodiscard]] std::uint16_t bound_port() const noexcept { return port_; }

    // Pure functional JSON-RPC request dispatcher (also directly unit-testable!).
    [[nodiscard]] std::string handle_json_rpc(std::string_view request_body) const;

private:
    void serve_loop();

    int               listen_fd_{-1};
    std::uint16_t     port_{0};
    std::atomic<bool> running_{false};
    RpcCallbacks      cbs_;
    std::thread       thread_;
};

// Minimal HTTP POST client helper (used by cluster tests to hit live JSON-RPC!)
[[nodiscard]] std::optional<std::string>
http_post_json_rpc(std::uint32_t ipv4, std::uint16_t port, std::string_view json_body);

} // namespace solana::validator
