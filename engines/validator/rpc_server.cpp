// ============================================================================
// engines/validator/rpc_server.cpp — Zero-Dependency HTTP/1.1 JSON-RPC 2.0
// ============================================================================

#include "rpc_server.hpp"
#include "primitives/base58.hpp"

#include <arpa/inet.h>
#include <cstring>
#include <netinet/in.h>
#include <sstream>
#include <sys/socket.h>
#include <unistd.h>

namespace solana::validator {

namespace {

std::optional<std::vector<std::uint8_t>> parse_hex(std::string_view hex) {
    if (hex.size() % 2 != 0) return std::nullopt;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::vector<std::uint8_t> out(hex.size() / 2);
    for (std::size_t i = 0; i < out.size(); ++i) {
        int hi = nibble(hex[2 * i]);
        int lo = nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return std::nullopt;
        out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return out;
}

std::optional<Pubkey> parse_pubkey_any(std::string_view s) {
    return parse_pubkey_flexible(s);
}

std::optional<std::vector<std::uint8_t>> parse_tx_payload(std::string_view s, std::string_view req_body) {
    if (req_body.find("\"base64\"") != std::string_view::npos) {
        return base64_decode(s);
    }
    if (req_body.find("\"base58\"") != std::string_view::npos) {
        return base58_decode(s);
    }
    // Auto-detect: try hex first if even length & all hex chars, then Base64, then Base58
    if (auto h = parse_hex(s)) return h;
    if (auto b64 = base64_decode(s)) return b64;
    return base58_decode(s);
}

// Lightweight JSON helpers for JSON-RPC 2.0 parsing (zero external JSON deps!)
std::string extract_json_string_field(std::string_view body, std::string_view key) {
    std::string needle = "\"" + std::string(key) + "\"";
    auto pos = body.find(needle);
    if (pos == std::string_view::npos) return {};
    pos = body.find(':', pos + needle.size());
    if (pos == std::string_view::npos) return {};
    pos = body.find('"', pos + 1);
    if (pos == std::string_view::npos) return {};
    auto end = body.find('"', pos + 1);
    if (end == std::string_view::npos) return {};
    return std::string(body.substr(pos + 1, end - pos - 1));
}

std::string extract_json_id(std::string_view body) {
    auto pos = body.find("\"id\"");
    if (pos == std::string_view::npos) return "1";
    pos = body.find(':', pos + 4);
    if (pos == std::string_view::npos) return "1";
    ++pos;
    while (pos < body.size() && (body[pos] == ' ' || body[pos] == '\t')) ++pos;
    if (pos >= body.size()) return "1";
    if (body[pos] == '"') {
        auto end = body.find('"', pos + 1);
        if (end == std::string_view::npos) return "1";
        return std::string(body.substr(pos, end - pos + 1));
    }
    std::size_t end = pos;
    while (end < body.size() && ((body[end] >= '0' && body[end] <= '9') || body[end] == '-')) ++end;
    return (end > pos) ? std::string(body.substr(pos, end - pos)) : "1";
}

// Extract string element `idx` inside `"params":[ ... ]`
std::string extract_param_string(std::string_view body, std::size_t idx) {
    auto p = body.find("\"params\"");
    if (p == std::string_view::npos) return {};
    auto lb = body.find('[', p);
    auto rb = body.find(']', lb == std::string_view::npos ? p : lb);
    if (lb == std::string_view::npos || rb == std::string_view::npos) return {};
    std::string_view arr = body.substr(lb + 1, rb - lb - 1);

    std::size_t cur = 0;
    std::size_t pos = 0;
    while (pos < arr.size()) {
        auto q1 = arr.find('"', pos);
        if (q1 == std::string_view::npos) break;
        auto q2 = arr.find('"', q1 + 1);
        if (q2 == std::string_view::npos) break;
        if (cur == idx) return std::string(arr.substr(q1 + 1, q2 - q1 - 1));
        ++cur;
        pos = q2 + 1;
    }
    return {};
}

std::optional<std::uint64_t> extract_param_u64(std::string_view body, std::size_t after_comma_idx) {
    auto p = body.find("\"params\"");
    if (p == std::string_view::npos) return std::nullopt;
    auto lb = body.find('[', p);
    auto rb = body.find(']', lb == std::string_view::npos ? p : lb);
    if (lb == std::string_view::npos || rb == std::string_view::npos) return std::nullopt;
    std::string_view arr = body.substr(lb + 1, rb - lb - 1);

    std::size_t pos = 0;
    for (std::size_t c = 0; c < after_comma_idx; ++c) {
        pos = arr.find(',', pos);
        if (pos == std::string_view::npos) return std::nullopt;
        ++pos;
    }
    while (pos < arr.size() && (arr[pos] == ' ' || arr[pos] == '\t')) ++pos;
    std::uint64_t val = 0;
    bool any = false;
    while (pos < arr.size() && arr[pos] >= '0' && arr[pos] <= '9') {
        val = val * 10ULL + static_cast<std::uint64_t>(arr[pos] - '0');
        any = true;
        ++pos;
    }
    return any ? std::optional<std::uint64_t>(val) : std::nullopt;
}

std::string json_ok(const std::string& id, const std::string& result_json) {
    return "{\"jsonrpc\":\"2.0\",\"result\":" + result_json + ",\"id\":" + id + "}";
}

std::string json_err(const std::string& id, int code, const std::string& msg) {
    return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":" + std::to_string(code) +
           ",\"message\":\"" + msg + "\"},\"id\":" + id + "}";
}

} // namespace

JsonRpcServer::~JsonRpcServer() {
    stop();
}

bool JsonRpcServer::start(std::uint16_t port, RpcCallbacks cbs, bool loopback_only) {
    cbs_ = std::move(cbs);
    listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd_ < 0) return false;

    int yes = 1;
    ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(port);
    addr.sin_addr.s_addr = htonl(loopback_only ? INADDR_LOOPBACK : INADDR_ANY);
    if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0 ||
        ::listen(listen_fd_, 32) < 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
        return false;
    }
    socklen_t alen = sizeof(addr);
    if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&addr), &alen) == 0) {
        port_ = ntohs(addr.sin_port);
    }

    timeval tv{0, 100'000};
    ::setsockopt(listen_fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    running_.store(true, std::memory_order_release);
    thread_ = std::thread([this]() { serve_loop(); });
    return true;
}

void JsonRpcServer::stop() {
    if (running_.exchange(false, std::memory_order_acq_rel)) {
        if (listen_fd_ >= 0) {
            ::shutdown(listen_fd_, SHUT_RDWR);
            ::close(listen_fd_);
            listen_fd_ = -1;
        }
        if (thread_.joinable()) thread_.join();
    }
}

std::string JsonRpcServer::handle_json_rpc(std::string_view req) const {
    std::string id     = extract_json_id(req);
    std::string method = extract_json_string_field(req, "method");

    if (method == "getHealth") {
        return json_ok(id, "\"ok\"");
    }
    if (method == "getVersion") {
        return json_ok(id, "{\"solana-core\":\"2.1.0-solana-engine-cpp23\",\"feature-set\":1}");
    }
    if (method == "getSlot") {
        Slot s = cbs_.get_slot ? cbs_.get_slot() : 0;
        return json_ok(id, std::to_string(s));
    }
    if (method == "getBlockHeight") {
        Slot s = cbs_.get_root_slot ? cbs_.get_root_slot() : 0;
        return json_ok(id, std::to_string(s));
    }
    if (method == "getLatestBlockhash") {
        Hash bh = cbs_.get_latest_blockhash ? cbs_.get_latest_blockhash() : Hash{};
        Slot s  = cbs_.get_slot ? cbs_.get_slot() : 0;
        return json_ok(id, "{\"context\":{\"slot\":" + std::to_string(s) +
                           "},\"value\":{\"blockhash\":\"" + pubkey_to_base58(bh) +
                           "\",\"lastValidBlockHeight\":" + std::to_string(s + 150) + "}}");
    }
    if (method == "getBalance") {
        auto pk = parse_pubkey_any(extract_param_string(req, 0));
        if (!pk) return json_err(id, -32602, "Invalid pubkey (Base58 or hex)");
        Lamports lam = (cbs_.get_balance && cbs_.get_balance(*pk).has_value())
                           ? cbs_.get_balance(*pk).value() : 0;
        Slot s = cbs_.get_slot ? cbs_.get_slot() : 0;
        return json_ok(id, "{\"context\":{\"slot\":" + std::to_string(s) +
                           "},\"value\":" + std::to_string(lam) + "}");
    }
    if (method == "getAccountInfo") {
        auto pk = parse_pubkey_any(extract_param_string(req, 0));
        if (!pk) return json_err(id, -32602, "Invalid pubkey (Base58 or hex)");
        std::string info = cbs_.get_account_info_json ? cbs_.get_account_info_json(*pk) : "null";
        return json_ok(id, info);
    }
    if (method == "getEpochInfo") {
        return json_ok(id, cbs_.get_epoch_info_json ? cbs_.get_epoch_info_json() : "{}");
    }
    if (method == "getClusterNodes") {
        return json_ok(id, cbs_.get_cluster_nodes_json ? cbs_.get_cluster_nodes_json() : "[]");
    }
    if (method == "sendTransaction") {
        auto bytes = parse_tx_payload(extract_param_string(req, 0), req);
        if (!bytes || !cbs_.send_transaction) return json_err(id, -32602, "Invalid transaction encoding (base64/base58/hex)");
        auto sig_str = cbs_.send_transaction(*bytes);
        if (!sig_str) return json_err(id, -32002, "Transaction rejected");
        return json_ok(id, "\"" + *sig_str + "\"");
    }
    if (method == "requestAirdrop") {
        auto pk  = parse_pubkey_any(extract_param_string(req, 0));
        auto lam = extract_param_u64(req, 1);
        if (!pk || !lam || !cbs_.request_airdrop) return json_err(id, -32602, "Invalid airdrop params");
        if (!cbs_.request_airdrop(*pk, *lam)) return json_err(id, -32000, "Airdrop disabled");
        return json_ok(id, "\"airdrop-ok\"");
    }

    return json_err(id, -32601, "Method not found: " + method);
}

void JsonRpcServer::serve_loop() {
    std::string req_buf;
    req_buf.resize(65536);

    while (running_.load(std::memory_order_acquire)) {
        int client = ::accept(listen_fd_, nullptr, nullptr);
        if (client < 0) continue;

        timeval tv{1, 0};
        ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        ssize_t n = ::recv(client, req_buf.data(), req_buf.size() - 1, 0);
        if (n > 0) {
            std::string_view raw(req_buf.data(), static_cast<std::size_t>(n));
            auto body_pos = raw.find("\r\n\r\n");
            std::string_view body = (body_pos != std::string_view::npos) ? raw.substr(body_pos + 4) : raw;
            std::string json_resp = handle_json_rpc(body);

            std::ostringstream http;
            http << "HTTP/1.1 200 OK\r\n"
                 << "Content-Type: application/json\r\n"
                 << "Content-Length: " << json_resp.size() << "\r\n"
                 << "Connection: close\r\n\r\n"
                 << json_resp;
            std::string wire = http.str();
            (void)::send(client, wire.data(), wire.size(), 0);
        }
        ::close(client);
    }
}

std::optional<std::string>
http_post_json_rpc(std::uint32_t ipv4, std::uint16_t port, std::string_view json_body) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return std::nullopt;
    timeval tv{2, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    sockaddr_in dst{};
    dst.sin_family      = AF_INET;
    dst.sin_port        = htons(port);
    dst.sin_addr.s_addr = htonl(ipv4);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) < 0) {
        ::close(fd);
        return std::nullopt;
    }

    std::ostringstream req;
    req << "POST / HTTP/1.1\r\n"
        << "Host: 127.0.0.1\r\n"
        << "Content-Type: application/json\r\n"
        << "Content-Length: " << json_body.size() << "\r\n"
        << "Connection: close\r\n\r\n"
        << json_body;
    std::string wire = req.str();
    if (::send(fd, wire.data(), wire.size(), 0) != static_cast<ssize_t>(wire.size())) {
        ::close(fd);
        return std::nullopt;
    }

    std::string resp;
    char tmp[4096];
    for (;;) {
        ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
        if (n <= 0) break;
        resp.append(tmp, static_cast<std::size_t>(n));
    }
    ::close(fd);

    auto body_pos = resp.find("\r\n\r\n");
    if (body_pos == std::string::npos) return resp;
    return resp.substr(body_pos + 4);
}

} // namespace solana::validator
