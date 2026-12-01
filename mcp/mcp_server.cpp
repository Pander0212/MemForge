#include "mcp/mcp_server.hpp"
#include "core/common/logger.hpp"

#include <algorithm>
#include <cstring>
#include <iomanip>
#include <random>
#include <sstream>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
using NativeSocket = SOCKET;
static constexpr NativeSocket kInvalidSock = INVALID_SOCKET;
static void close_native_socket(NativeSocket s) { closesocket(s); }
#define MEMFORGE_POLL WSAPoll
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#define MEMFORGE_POLL ::poll
using NativeSocket = int;
static constexpr NativeSocket kInvalidSock = -1;
static void close_native_socket(NativeSocket s) { ::close(s); }
#endif

namespace memforge::mcp {

namespace {
#ifdef _WIN32
struct WsaGuard {
    WsaGuard() {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
    }
    ~WsaGuard() { WSACleanup(); }
};
void ensure_wsa() {
    static WsaGuard guard;
}
#else
void ensure_wsa() {}
#endif

// Waits up to timeout_ms for the socket to become readable (incoming connection / data).
bool wait_readable(NativeSocket s, int timeout_ms) {
#ifdef _WIN32
    WSAPOLLFD pfd{};
#else
    pollfd pfd{};
#endif
    pfd.fd = s;
    pfd.events = POLLIN;
    int r = MEMFORGE_POLL(&pfd, 1, timeout_ms);
    return r > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR)) != 0;
}

void set_recv_timeout(NativeSocket s, int timeout_ms) {
#ifdef _WIN32
    DWORD tv = static_cast<DWORD>(timeout_ms);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
    timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#ifdef SO_NOSIGPIPE
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
#endif
}

int send_no_sigpipe(NativeSocket s, const char* data, int len) {
#ifdef MSG_NOSIGNAL
    return static_cast<int>(::send(s, data, static_cast<size_t>(len), MSG_NOSIGNAL));
#else
    return static_cast<int>(::send(s, data, len, 0));
#endif
}

bool constant_time_equals(const std::string& a, const std::string& b) {
    unsigned char diff = static_cast<unsigned char>(a.size() != b.size());
    const size_t n = std::min(a.size(), b.size());
    for (size_t i = 0; i < n; ++i) diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    return diff == 0;
}

std::string to_lower_copy(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string decode_chunked_body(const std::string& raw) {
    std::string out;
    size_t pos = 0;
    while (pos < raw.size()) {
        auto crlf = raw.find("\r\n", pos);
        if (crlf == std::string::npos) break;
        std::string size_hex = raw.substr(pos, crlf - pos);
        auto semi = size_hex.find(';');
        if (semi != std::string::npos) size_hex = size_hex.substr(0, semi);
        size_t chunk_sz = 0;
        try { chunk_sz = std::stoull(size_hex, nullptr, 16); } catch (...) { break; }
        pos = crlf + 2;
        if (chunk_sz == 0) break;
        if (pos + chunk_sz > raw.size()) break;
        out.append(raw, pos, chunk_sz);
        pos += chunk_sz;
        if (pos + 2 <= raw.size() && raw[pos] == '\r' && raw[pos + 1] == '\n') pos += 2;
    }
    return out;
}

std::string build_http_response(int status_code,
                                const std::string& status_text,
                                const std::string& content_type,
                                const std::string& body,
                                const std::string& extra_headers = "") {
    std::ostringstream oss;
    oss << "HTTP/1.1 " << status_code << " " << status_text << "\r\n"
        << "Content-Type: " << content_type << "\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Access-Control-Allow-Origin: *\r\n"
        << "Access-Control-Allow-Headers: Authorization, Content-Type, Accept, Mcp-Session-Id\r\n"
        << "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
        << "Connection: close\r\n"
        << extra_headers
        << "\r\n"
        << body;
    return oss.str();
}

} // namespace

McpServer::McpServer(MemForgeRuntime& runtime)
    : rt_(runtime), auth_token_(generate_random_token()) {
    register_all_tools();
    register_all_resources();
}

McpServer::~McpServer() {
    stop();
}

std::string McpServer::generate_random_token() {
    std::random_device rd;
    std::mt19937_64 gen(rd());
    std::uniform_int_distribution<uint64_t> dis;
    std::ostringstream oss;
    oss << std::hex << std::setfill('0') << std::setw(16) << dis(gen)
        << std::setw(16) << dis(gen);
    return oss.str();
}

void McpServer::set_write_confirmation_handler(
    std::function<bool(const std::string& tool, const nlohmann::json& args)> cb) {
    write_confirm_cb_ = std::move(cb);
}

void McpServer::add_tool(ToolSpec spec) {
    tool_index_[spec.name] = tools_.size();
    tools_.push_back(std::move(spec));
}

void McpServer::add_resource(ResourceSpec spec) {
    resource_index_[spec.uri] = resources_.size();
    resources_.push_back(std::move(spec));
}

std::vector<std::string> McpServer::tool_names() const {
    std::vector<std::string> out;
    out.reserve(tools_.size());
    for (const auto& t : tools_) out.push_back(t.name);
    return out;
}

std::vector<std::string> McpServer::resource_uris() const {
    std::vector<std::string> out;
    out.reserve(resources_.size());
    for (const auto& r : resources_) out.push_back(r.uri);
    return out;
}

bool McpServer::check_rate_limit() {
    std::lock_guard<std::mutex> lk(rate_mutex_);
    auto now = std::chrono::steady_clock::now();
    auto cutoff = now - std::chrono::seconds(60);
    while (!request_times_.empty() && request_times_.front() < cutoff) {
        request_times_.pop_front();
    }
    if (request_times_.size() >= rt_.config().mcp_rate_limit_per_min) {
        return false;
    }
    request_times_.push_back(now);
    return true;
}

Result<void> McpServer::start() {
    if (running_.load()) return Result<void>::ok();
    ensure_wsa();

    NativeSocket s = ::socket(AF_INET, SOCK_STREAM, 0);
    if (s == kInvalidSock) {
        return Result<void>::err("SOCKET_CREATE_FAILED", "Failed to create TCP socket");
    }

    int opt = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(rt_.config().mcp_port);
    std::string host = rt_.config().mcp_allow_lan ? "0.0.0.0" : rt_.config().mcp_bind_host;
    if (host == "0.0.0.0") {
        addr.sin_addr.s_addr = INADDR_ANY;
    } else {
        inet_pton(AF_INET, host.c_str(), &addr.sin_addr);
    }

    if (::bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        close_native_socket(s);
        return Result<void>::err("BIND_FAILED",
                                 "Failed to bind MCP server to " + host + ":" + std::to_string(rt_.config().mcp_port),
                                 "Choose another port in MemForge settings");
    }

    if (::listen(s, 16) != 0) {
        close_native_socket(s);
        return Result<void>::err("LISTEN_FAILED", "Failed to listen on MCP socket");
    }

    sockaddr_in bound{};
    socklen_t blen = sizeof(bound);
    if (getsockname(s, reinterpret_cast<sockaddr*>(&bound), &blen) == 0) {
        bound_port_.store(ntohs(bound.sin_port), std::memory_order_relaxed);
    } else {
        bound_port_.store(rt_.config().mcp_port, std::memory_order_relaxed);
    }

    listen_sock_ = static_cast<intptr_t>(s);
    running_.store(true);
    server_thread_ = std::thread([this]() { accept_loop(); });

    Logger::instance().info("mcp", "MCP Server listening on http://" + host + ":" +
                                       std::to_string(bound_port_.load()) + "/mcp (Bearer auth enabled)");
    return Result<void>::ok();
}

void McpServer::stop() {
    if (!running_.exchange(false)) return;

    // The accept loop polls with a short timeout and observes running_ == false, so joining is
    // reliable on every platform (closing a listening socket does not wake a blocked accept()).
    if (server_thread_.joinable()) {
        server_thread_.join();
    }
    if (listen_sock_ != -1) {
        close_native_socket(static_cast<NativeSocket>(listen_sock_));
        listen_sock_ = -1;
    }

    // Client handlers exit promptly: SSE loops check running_, blocking recv() has a timeout.
    std::unique_lock<std::mutex> lk(clients_mutex_);
    clients_cv_.wait(lk, [this]() { return active_clients_ == 0; });
}

void McpServer::accept_loop() {
    const NativeSocket ls = static_cast<NativeSocket>(listen_sock_);
    while (running_.load()) {
        if (!wait_readable(ls, 200)) continue;

        sockaddr_in client_addr{};
        socklen_t len = sizeof(client_addr);
        NativeSocket cs = ::accept(ls, reinterpret_cast<sockaddr*>(&client_addr), &len);
        if (cs == kInvalidSock) continue;

        set_recv_timeout(cs, 5000);
        {
            std::lock_guard<std::mutex> lk(clients_mutex_);
            ++active_clients_;
        }
        try {
            std::thread([this, cs]() {
                handle_client_socket(static_cast<intptr_t>(cs));
                std::lock_guard<std::mutex> lk(clients_mutex_);
                --active_clients_;
                clients_cv_.notify_all();
            }).detach();
        } catch (...) {
            close_native_socket(cs);
            std::lock_guard<std::mutex> lk(clients_mutex_);
            --active_clients_;
            clients_cv_.notify_all();
        }
    }
}

void McpServer::handle_client_socket(intptr_t raw_sock) {
    NativeSocket cs = static_cast<NativeSocket>(raw_sock);
    std::string request;
    request.reserve(4096);
    char buf[4096];

    size_t header_end = std::string::npos;
    size_t content_length = 0;
    bool is_chunked = false;

    while (true) {
        int n = static_cast<int>(::recv(cs, buf, sizeof(buf), 0));
        if (n <= 0) break;
        request.append(buf, static_cast<size_t>(n));
        if (header_end == std::string::npos) {
            header_end = request.find("\r\n\r\n");
            if (header_end != std::string::npos) {
                std::string hdrs = to_lower_copy(request.substr(0, header_end));
                if (hdrs.find("transfer-encoding:") != std::string::npos &&
                    hdrs.find("chunked") != std::string::npos) {
                    is_chunked = true;
                }
                auto cl_pos = hdrs.find("content-length:");
                if (cl_pos != std::string::npos) {
                    auto line_end = hdrs.find("\r\n", cl_pos);
                    std::string val = hdrs.substr(cl_pos + 15, line_end - (cl_pos + 15));
                    try { content_length = std::stoull(val); } catch (...) { content_length = 0; }
                }
            }
        }
        if (header_end != std::string::npos) {
            if (is_chunked) {
                if (request.find("0\r\n\r\n", header_end + 4) != std::string::npos) break;
            } else {
                size_t body_have = request.size() - (header_end + 4);
                if (body_have >= content_length) break;
            }
        }
        if (request.size() > 8 * 1024 * 1024) break;
    }

    if (header_end == std::string::npos) {
        close_native_socket(cs);
        return;
    }

    std::string header_block = request.substr(0, header_end);
    std::string body = is_chunked
                           ? decode_chunked_body(request.substr(header_end + 4))
                           : request.substr(header_end + 4, content_length);

    std::istringstream hss(header_block);
    std::string method, path, http_ver;
    hss >> method >> path >> http_ver;

    std::unordered_map<std::string, std::string> headers;
    std::string line;
    std::getline(hss, line);
    while (std::getline(hss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        auto colon = line.find(':');
        if (colon != std::string::npos) {
            std::string k = to_lower_copy(line.substr(0, colon));
            std::string v = line.substr(colon + 1);
            while (!v.empty() && v.front() == ' ') v.erase(v.begin());
            headers[k] = v;
        }
    }

    auto send_all = [&](const std::string& resp) {
        size_t sent = 0;
        while (sent < resp.size()) {
            int r = send_no_sigpipe(cs, resp.data() + sent, static_cast<int>(resp.size() - sent));
            if (r <= 0) break;
            sent += static_cast<size_t>(r);
        }
    };

    if (method == "OPTIONS") {
        send_all(build_http_response(204, "No Content", "text/plain", ""));
        close_native_socket(cs);
        return;
    }

    if (path == "/health") {
        nlohmann::json h = {
            {"status", "ok"},
            {"service", "MemForge MCP"},
            {"bundle_id", rt_.config().bundle_id},
            {"tools", tools_.size()},
            {"resources", resources_.size()}
        };
        send_all(build_http_response(200, "OK", "application/json", h.dump(2, ' ', false, nlohmann::json::error_handler_t::replace)));
        close_native_socket(cs);
        return;
    }

    // Bearer Auth Check
    bool authorized = false;
    auto auth_it = headers.find("authorization");
    if (auth_it != headers.end()) {
        std::string expected = "Bearer " + auth_token_;
        authorized = constant_time_equals(auth_it->second, expected);
    }

    if (!authorized) {
        nlohmann::json err = {{"error", "Unauthorized"}, {"message", "Valid 'Authorization: Bearer <token>' header required"}};
        send_all(build_http_response(401, "Unauthorized", "application/json", err.dump()));
        close_native_socket(cs);
        return;
    }

    if (!check_rate_limit()) {
        nlohmann::json err = {{"error", "Too Many Requests"}, {"message", "Rate limit exceeded"}};
        send_all(build_http_response(429, "Too Many Requests", "application/json", err.dump()));
        close_native_socket(cs);
        return;
    }

    // SSE endpoint (GET /sse or GET /mcp): keep stream alive with periodic heartbeats
    if (method == "GET" && (path == "/sse" || path == "/mcp")) {
        std::ostringstream sse;
        sse << "HTTP/1.1 200 OK\r\n"
            << "Content-Type: text/event-stream\r\n"
            << "Cache-Control: no-cache\r\n"
            << "Connection: keep-alive\r\n"
            << "Access-Control-Allow-Origin: *\r\n\r\n"
            << "event: endpoint\n"
            << "data: /mcp\n\n"
            << "event: ready\n"
            << "data: {\"server\":\"MemForge\",\"version\":\"1.0.0\"}\n\n";
        send_all(sse.str());

        // Stream periodic SSE keepalive comments until server stops or client disconnects
        const std::string ping = ": keepalive\n\n";
        while (running_.load(std::memory_order_relaxed)) {
            for (int i = 0; i < 50 && running_.load(std::memory_order_relaxed); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
            if (!running_.load(std::memory_order_relaxed)) break;
            int r = send_no_sigpipe(cs, ping.data(), static_cast<int>(ping.size()));
            if (r <= 0) break;
        }
        close_native_socket(cs);
        return;
    }

    // Streamable HTTP JSON-RPC endpoint (POST /mcp)
    if (method == "POST" && (path == "/mcp" || path == "/")) {
        try {
            nlohmann::json req = nlohmann::json::parse(body);
            nlohmann::json resp = handle_jsonrpc(req, true);
            bool wants_sse = headers.count("accept") &&
                             headers["accept"].find("text/event-stream") != std::string::npos &&
                             headers["accept"].find("application/json") == std::string::npos;
            if (wants_sse) {
                std::string ev = "event: message\ndata: " + resp.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) + "\n\n";
                send_all(build_http_response(200, "OK", "text/event-stream", ev));
            } else {
                send_all(build_http_response(200, "OK", "application/json", resp.dump(2, ' ', false, nlohmann::json::error_handler_t::replace)));
            }
        } catch (const std::exception& ex) {
            nlohmann::json err = {
                {"jsonrpc", "2.0"},
                {"id", nullptr},
                {"error", {{"code", -32700}, {"message", std::string("Parse error: ") + ex.what()}}}
            };
            send_all(build_http_response(400, "Bad Request", "application/json", err.dump()));
        }
        close_native_socket(cs);
        return;
    }

    send_all(build_http_response(404, "Not Found", "application/json", "{\"error\":\"Not found\"}"));
    close_native_socket(cs);
}

nlohmann::json McpServer::handle_jsonrpc(const nlohmann::json& request, bool authorized) {
    nlohmann::json id = request.contains("id") ? request["id"] : nlohmann::json(nullptr);
    if (!authorized) {
        return {{"jsonrpc", "2.0"}, {"id", id}, {"error", {{"code", -32001}, {"message", "Unauthorized: missing or invalid Bearer token"}}}};
    }

    std::string method = request.value("method", "");
    nlohmann::json params = request.contains("params") ? request["params"] : nlohmann::json::object();

    if (method == "initialize") {
        return {
            {"jsonrpc", "2.0"},
            {"id", id},
            {"result", {
                {"protocolVersion", "2025-03-26"},
                {"capabilities", {
                    {"tools", {{"listChanged", false}}},
                    {"resources", {{"subscribe", false}, {"listChanged", false}}},
                    {"prompts", {{"listChanged", false}}}
                }},
                {"serverInfo", {{"name", "MemForge"}, {"version", "1.0.0"}}}
            }}
        };
    }

    if (method == "notifications/initialized" || method == "ping") {
        return {{"jsonrpc", "2.0"}, {"id", id}, {"result", nlohmann::json::object()}};
    }

    if (method == "tools/list") {
        nlohmann::json list = nlohmann::json::array();
        for (const auto& t : tools_) {
            list.push_back({
                {"name", t.name},
                {"description", t.description},
                {"inputSchema", t.input_schema}
            });
        }
        return {{"jsonrpc", "2.0"}, {"id", id}, {"result", {{"tools", std::move(list)}}}};
    }

    if (method == "tools/call") {
        std::string tool_name = params.value("name", "");
        nlohmann::json args = params.contains("arguments") ? params["arguments"] : nlohmann::json::object();
        auto it = tool_index_.find(tool_name);
        if (it == tool_index_.end()) {
            return {
                {"jsonrpc", "2.0"},
                {"id", id},
                {"result", {
                    {"isError", true},
                    {"content", {{{"type", "text"}, {"text", nlohmann::json({
                        {"error", "UNKNOWN_TOOL"},
                        {"message", "Tool '" + tool_name + "' is not registered"},
                        {"suggestion", "Call tools/list to inspect available MemForge tools"}
                    }).dump()}}}}
                }}
            };
        }

        const auto& spec = tools_[it->second];
        if (spec.is_mutating && rt_.config().mcp_require_write_confirmation && write_confirm_cb_) {
            if (!write_confirm_cb_(spec.name, args)) {
                return {
                    {"jsonrpc", "2.0"},
                    {"id", id},
                    {"result", {
                        {"isError", true},
                        {"content", {{{"type", "text"}, {"text", nlohmann::json({
                            {"error", "USER_DENIED_WRITE"},
                            {"message", "User declined mutating operation '" + spec.name + "' in overlay dialog"},
                            {"suggestion", "Ask the user to approve write access or switch to read-only inspection"}
                        }).dump()}}}}
                    }}
                };
            }
        }

        auto res = spec.handler(args);
        if (!res) {
            nlohmann::json err_payload = {
                {"error", res.error().code},
                {"message", res.error().message},
                {"suggestion", res.error().suggestion}
            };
            return {
                {"jsonrpc", "2.0"},
                {"id", id},
                {"result", {
                    {"isError", true},
                    {"content", {{{"type", "text"}, {"text", err_payload.dump(2, ' ', false, nlohmann::json::error_handler_t::replace)}}}}
                }}
            };
        }

        return {
            {"jsonrpc", "2.0"},
            {"id", id},
            {"result", {
                {"isError", false},
                {"content", {{{"type", "text"}, {"text", res.value().dump(2, ' ', false, nlohmann::json::error_handler_t::replace)}}}},
                {"structuredContent", res.value()}
            }}
        };
    }

    if (method == "resources/list") {
        nlohmann::json list = nlohmann::json::array();
        for (const auto& r : resources_) {
            list.push_back({
                {"uri", r.uri},
                {"name", r.name},
                {"description", r.description},
                {"mimeType", r.mime_type}
            });
        }
        return {{"jsonrpc", "2.0"}, {"id", id}, {"result", {{"resources", std::move(list)}}}};
    }

    if (method == "resources/read") {
        std::string uri = params.value("uri", "");
        auto it = resource_index_.find(uri);
        if (it == resource_index_.end()) {
            return {{"jsonrpc", "2.0"}, {"id", id}, {"error", {{"code", -32002}, {"message", "Resource not found: " + uri}}}};
        }
        const auto& r = resources_[it->second];
        auto content = r.reader();
        if (!content) {
            return {{"jsonrpc", "2.0"}, {"id", id}, {"error", {{"code", -32003}, {"message", content.error().message}}}};
        }
        return {
            {"jsonrpc", "2.0"},
            {"id", id},
            {"result", {
                {"contents", {{
                    {"uri", r.uri},
                    {"mimeType", r.mime_type},
                    {"text", content.value()}
                }}}
            }}
        };
    }

    if (method == "prompts/list") {
        return {
            {"jsonrpc", "2.0"},
            {"id", id},
            {"result", {
                {"prompts", {{
                    {"name", "self_correction_workflow"},
                    {"description", "Recommended MemForge AI self-correction loop and IL2CPP verification workflow"}
                }}}
            }}
        };
    }

    if (method == "prompts/get") {
        std::string wf =
            "MemForge Recommended Agent Workflow:\n"
            "1. Read il2cpp_dump / dump_symbols (and lua_api_docs before writing Lua).\n"
            "2. Discover candidates via menu_suggest_cheats, read_all_fields, find_singletons, or find_value_by_description.\n"
            "3. Confirm exact full class name before any mutation; never patch UnityEngine.*/System.* runtime classes.\n"
            "4. Build cheat via cheat_create, then run cheat_safe_check + value_range_probe.\n"
            "5. Verify visible effect via cheat_test + find_ui_text / screenshot.\n"
            "6. On failure, read error reason + suggestion, choose alternate offset or write method (A-D), and retry from step 3.\n"
            "7. Run menu_validate and export with menu_package.";
        return {
            {"jsonrpc", "2.0"},
            {"id", id},
            {"result", {
                {"messages", {{
                    {"role", "user"},
                    {"content", {{"type", "text"}, {"text", wf}}}
                }}}
            }}
        };
    }

    return {{"jsonrpc", "2.0"}, {"id", id}, {"error", {{"code", -32601}, {"message", "Method not found: " + method}}}};
}

void McpServer::register_all_resources() {
    add_resource({"memforge://scan/results", "Current Scan Results",
                  "Latest memory scan hits (first 250 entries + total count)", "application/json",
                  [this]() -> Result<std::string> {
                      nlohmann::json arr = nlohmann::json::array();
                      for (const auto& h : rt_.scanner().get_results(0, 250)) {
                          arr.push_back({{"address", hex_address(h.address)}, {"hex", bytes_to_hex(h.value_bytes)}});
                      }
                      nlohmann::json out = {
                          {"total", rt_.scanner().result_count()},
                          {"spilled_to_disk", rt_.scanner().is_spilled_to_disk()},
                          {"hits", std::move(arr)}
                      };
                      return Result<std::string>::ok(out.dump(2));
                  }});

    add_resource({"memforge://cheat_table", "Active Cheat Table & Mod Menu",
                  "Current per-app JSON Cheat Table and declarative Mod Menu spec", "application/json",
                  [this]() -> Result<std::string> {
                      return Result<std::string>::ok(rt_.offsets().to_json(rt_.offsets().active_table()).dump(2));
                  }});

    add_resource({"memforge://offset_logbook", "Versioned Offset Logbook",
                  "Historical offsets and AOB signatures keyed by app bundle version", "application/json",
                  [this]() -> Result<std::string> {
                      return Result<std::string>::ok(rt_.offsets().export_logbook_json().dump(2));
                  }});

    add_resource({"memforge://logs", "MemForge Live Logs",
                  "Ring-buffer logs from Core, Lua, MCP, and redirected Titanox", "application/json",
                  []() -> Result<std::string> {
                      nlohmann::json arr = nlohmann::json::array();
                      for (const auto& e : Logger::instance().get_entries(0, 300)) {
                          arr.push_back({
                              {"seq", e.seq},
                              {"ts", e.timestamp_ms},
                              {"level", log_level_to_string(e.level)},
                              {"category", e.category},
                              {"message", e.message}
                          });
                      }
                      return Result<std::string>::ok(arr.dump(2));
                  }});

    add_resource({"memforge://lua/api_docs", "Lua 5.4 API Documentation",
                  "Complete MemForge Lua scripting API reference", "text/markdown",
                  [this]() -> Result<std::string> {
                      return Result<std::string>::ok(rt_.lua().api_docs());
                  }});

    add_resource({"memforge://il2cpp/dump", "IL2CPP Runtime Dump.cs",
                  "Latest generated C# declarations from IL2CPP runtime dumper", "text/plain",
                  [this]() -> Result<std::string> {
                      std::string content = rt_.il2cpp().latest_dump_cs();
                      if (content.empty()) {
                          return Result<std::string>::ok("// No IL2CPP dump generated yet. Invoke il2cpp_dump first.");
                      }
                      return Result<std::string>::ok(content);
                  }});
}

} // namespace memforge::mcp
