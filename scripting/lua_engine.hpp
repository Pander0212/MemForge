#pragma once

#include "core/common/config.hpp"
#include "core/common/types.hpp"
#include "core/hook/hook_manager.hpp"
#include "core/il2cpp/il2cpp_manager.hpp"
#include "core/mem/memory_manager.hpp"
#include "patcher/patch_manager.hpp"
#include "scanner/memory_scanner.hpp"

#include <nlohmann/json.hpp>
#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace memforge::scripting {

struct ScriptMeta {
    std::string name;
    int         version = 1;
    std::string path;
    int64_t     updated_ms = 0;
};

struct ScriptRunLog {
    uint64_t    seq = 0;
    int64_t     timestamp_ms = 0;
    std::string level; // "info", "error"
    std::string message;
};

struct ScriptRunStatus {
    std::string run_id;
    std::string script_name;
    std::string state; // "running", "completed", "stopped", "timeout", "error"
    std::string error_message;
    int         error_line = 0;
    int64_t     started_ms = 0;
    int64_t     finished_ms = 0;
};

struct LuaMenuControl {
    std::string id;
    std::string kind; // "toggle", "slider", "button"
    std::string label;
    double      min_val = 0.0;
    double      max_val = 100.0;
    double      current_val = 0.0;
    bool        toggled = false;
};

/// Platform hooks for touch/screen/toast actions called from Lua (implemented by UIKit bridge on iOS).
struct PlatformHooks {
    std::function<void(float, float)>                     tap;
    std::function<void(float, float, float, float, int)>  swipe;
    std::function<void(float, float, int)>                hold;
    std::function<uint32_t(int, int)>                     pixel;
    std::function<std::string()>                          capture_png_base64;
    std::function<void(const std::string&)>               toast;
};

/// Embedded Lua 5.4 + sol2 runtime with per-script threads, cooperative timeout/cancel,
/// line-numbered error traces, versioned per-app storage, and complete MemForge API bindings.
class LuaEngine {
public:
    LuaEngine(const MemForgeConfig& cfg,
              mem::MemoryManager& mem,
              scanner::MemoryScanner& scanner,
              patcher::PatchManager& patcher,
              hook::HookManager& hooks,
              il2cpp::Il2CppManager& il2cpp);
    ~LuaEngine();

    void set_platform_hooks(PlatformHooks hooks);

    /// Returns complete Markdown/JSON documentation for AI agents (MCP tool: lua_api_docs).
    std::string api_docs() const;

    // Versioned script storage (/Documents/MemForge/scripts/<bundle_id>/)
    Result<ScriptMeta> save_script(const std::string& name, const std::string& code);
    std::vector<ScriptMeta> list_scripts() const;
    Result<std::string> get_script(const std::string& name) const;
    Result<void> delete_script(const std::string& name);

    // Asynchronous script execution (each run gets its own Lua VM & worker thread)
    Result<std::string> run_code(const std::string& code,
                                 const std::string& script_name = "<inline>",
                                 const nlohmann::json& args = nlohmann::json::object(),
                                 uint32_t timeout_ms = 30000);
    Result<std::string> run_saved(const std::string& name,
                                  const nlohmann::json& args = nlohmann::json::object(),
                                  uint32_t timeout_ms = 30000);

    Result<ScriptRunStatus> status(const std::string& run_id) const;
    Result<std::vector<ScriptRunLog>> logs(const std::string& run_id, uint64_t since_seq = 0) const;
    Result<void> stop(const std::string& run_id);
    void stop_all();

    /// Synchronous single-expression evaluation returning JSON result or error with line number.
    Result<nlohmann::json> eval(const std::string& expr, uint32_t timeout_ms = 5000);

    /// Registered declarative Lua menu controls (exposed to SwiftUI overlay).
    std::vector<LuaMenuControl> list_menu_controls() const;

private:
    struct RunContext {
        ScriptRunStatus status;
        std::atomic<bool> cancel_requested{false};
        std::chrono::steady_clock::time_point deadline;
        mutable std::mutex log_mutex;
        std::vector<ScriptRunLog> logs;
        uint64_t next_log_seq = 1;
        std::thread worker;
    };

    void append_run_log(RunContext& ctx, const std::string& level, const std::string& msg);
    static int extract_lua_error_line(const std::string& err);
    std::string scripts_dir() const;

    MemForgeConfig cfg_;
    mem::MemoryManager& mem_;
    scanner::MemoryScanner& scanner_;
    patcher::PatchManager& patcher_;
    hook::HookManager& hooks_;
    il2cpp::Il2CppManager& il2cpp_;
    PlatformHooks platform_;

    mutable std::mutex runs_mutex_;
    std::unordered_map<std::string, std::shared_ptr<RunContext>> runs_;
    uint64_t next_run_seq_ = 1;

    mutable std::mutex menu_mutex_;
    std::vector<LuaMenuControl> menu_controls_;
};

} // namespace memforge::scripting
