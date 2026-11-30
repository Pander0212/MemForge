#pragma once

#include "core/memforge_runtime.hpp"

#include <nlohmann/json.hpp>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace memforge::mcp {

struct ToolSpec {
    std::string    name;
    std::string    description;
    nlohmann::json input_schema;
    bool           is_mutating = false;
    std::function<Result<nlohmann::json>(const nlohmann::json& args)> handler;
};

struct ResourceSpec {
    std::string uri;
    std::string name;
    std::string description;
    std::string mime_type;
    std::function<Result<std::string>()> reader;
};

/// In-process Model Context Protocol (Streamable HTTP + SSE) Server.
/// Runs inside MemForge.dylib with Bearer auth, localhost-by-default binding,
/// rate limiting, and optional UI write confirmation.
class McpServer {
public:
    explicit McpServer(MemForgeRuntime& runtime);
    ~McpServer();

    /// Start background HTTP/SSE listener (binds to config.mcp_bind_host:mcp_port).
    Result<void> start();
    void stop();
    bool is_running() const { return running_.load(std::memory_order_relaxed); }

    /// Actual bound port (useful when passing port=0 in tests for ephemeral port).
    uint16_t bound_port() const { return bound_port_.load(std::memory_order_relaxed); }

    /// Random startup Bearer token displayed in the Overlay UI.
    std::string auth_token() const { return auth_token_; }
    void set_auth_token_for_testing(const std::string& token) { auth_token_ = token; }

    /// Optional UI confirmation callback for mutating tools (returns true if user approves).
    void set_write_confirmation_handler(std::function<bool(const std::string& tool, const nlohmann::json& args)> cb);

    /// Direct JSON-RPC 2.0 dispatch (used by HTTP server AND directly callable in unit tests).
    nlohmann::json handle_jsonrpc(const nlohmann::json& request, bool authorized = true);

    /// Enumerate registered tools/resources for inspection or UI display.
    std::vector<std::string> tool_names() const;
    std::vector<std::string> resource_uris() const;

private:
    void register_all_tools();
    void register_all_resources();
    void add_tool(ToolSpec spec);
    void add_resource(ResourceSpec spec);
    bool check_rate_limit();
    void accept_loop();
    void handle_client_socket(intptr_t client_sock);
    static std::string generate_random_token();

    MemForgeRuntime& rt_;
    std::string auth_token_;
    std::atomic<bool> running_{false};
    std::atomic<uint16_t> bound_port_{0};
    intptr_t listen_sock_ = -1;
    std::thread server_thread_;

    // Detached per-connection threads are tracked so stop()/~McpServer() can wait for them
    // and no handler ever touches a destroyed server instance.
    std::mutex clients_mutex_;
    std::condition_variable clients_cv_;
    size_t active_clients_ = 0;

    std::vector<ToolSpec> tools_;
    std::unordered_map<std::string, size_t> tool_index_;
    std::vector<ResourceSpec> resources_;
    std::unordered_map<std::string, size_t> resource_index_;

    std::function<bool(const std::string&, const nlohmann::json&)> write_confirm_cb_;

    mutable std::mutex rate_mutex_;
    std::deque<std::chrono::steady_clock::time_point> request_times_;
};

} // namespace memforge::mcp
