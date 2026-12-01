#pragma once

#include "core/common/types.hpp"

#include <nlohmann/json.hpp>
#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace memforge::stealth {

/// Selectable per-app stealth / anti-tamper methods (Section 3h).
enum class StealthMethod {
    HideDyldImages,       ///< (1) Filter _dyld_image_count/_name/_header
    FilterDladdrDlsym,    ///< (1) Defuse dladdr/dlsym queries for tweak/dylib names
    ShadowFileRedirect,   ///< (2) Weg B: return backed-up original bytes on open/read/stat/mmap
    NeutralizeHashCheck,  ///< (2) Weg C: neutralize registered hash/comparison function
    HideTweakPaths,       ///< (3) Return ENOENT on stat/access/fopen/open/NSFileManager for tweak paths
    PreferGotHooks        ///< (4) Prefer GOT/lazy-pointer rebinding so function prologue bytes stay intact
};

inline std::string stealth_method_to_string(StealthMethod m) {
    switch (m) {
        case StealthMethod::HideDyldImages:      return "hide_dyld";
        case StealthMethod::FilterDladdrDlsym:   return "filter_dladdr";
        case StealthMethod::ShadowFileRedirect:  return "shadow_file";
        case StealthMethod::NeutralizeHashCheck: return "neutralize_hash";
        case StealthMethod::HideTweakPaths:      return "hide_paths";
        case StealthMethod::PreferGotHooks:      return "prefer_got";
    }
    return "unknown";
}

inline std::optional<StealthMethod> stealth_method_from_string(const std::string& s) {
    if (s == "hide_dyld" || s == "dyld")                     return StealthMethod::HideDyldImages;
    if (s == "filter_dladdr" || s == "dladdr" || s == "dlsym") return StealthMethod::FilterDladdrDlsym;
    if (s == "shadow_file" || s == "file_integrity" || s == "weg_b") return StealthMethod::ShadowFileRedirect;
    if (s == "neutralize_hash" || s == "weg_c")              return StealthMethod::NeutralizeHashCheck;
    if (s == "hide_paths" || s == "file_exists" || s == "tweak_paths") return StealthMethod::HideTweakPaths;
    if (s == "prefer_got" || s == "got_hooks" || s == "hook_detect") return StealthMethod::PreferGotHooks;
    return std::nullopt;
}

/// Persisted per-app stealth settings stored inside CheatTable JSON.
struct StealthConfig {
    bool                     enabled = false;
    std::vector<std::string> active_methods;       ///< Enabled StealthMethod string names
    std::vector<std::string> hidden_images;        ///< Extra image substrings to hide from dyld/dladdr
    std::vector<std::string> hidden_paths;         ///< Extra filesystem paths reported as ENOENT
    std::string              neutral_dylib_name = "libAppCoreSupport.dylib";
    std::string              injection_mode = "framework"; ///< "framework" (Weg A) or "executable" (with Weg B)
};

/// Virtual image descriptor used by cross-platform dyld filter (and iOS dyld hooks).
struct DyldImageEntry {
    std::string name;
    Address     header = 0;
    intptr_t    slide = 0;
};

/// Observed tamper-check telemetry logged whenever the target app runs a detection probe.
struct ObservedTamperCheck {
    int64_t     timestamp_ms = 0;
    std::string category;   ///< "dyld_scan", "binary_file_read", "tweak_path_stat", "hook_prologue_check", "dladdr_query"
    std::string target;     ///< Path, symbol, or image queried by the app
    bool        intercepted = false;
    std::string action_taken;
};

struct TamperTelemetrySummary {
    uint64_t dyld_scans = 0;
    uint64_t dladdr_dlsym_queries = 0;
    uint64_t binary_file_reads = 0;
    uint64_t tweak_path_checks = 0;
    uint64_t hook_prologue_checks = 0;
    uint64_t url_scheme_queries = 0;
    uint64_t env_queries = 0;
    std::vector<ObservedTamperCheck> recent_events;
};

/// Central Stealth & Anti-Tamper Coordinator (Section 3h).
/// Designed to initialize inside an early __attribute__((constructor(101))) before app startup checks.
class StealthManager {
public:
    StealthManager();
    ~StealthManager() = default;

    /// Global singleton pointer used by early C/ObjC constructor hooks on iOS.
    static StealthManager& global_instance();

    // Method activation & configuration
    Result<std::vector<std::string>> enable_methods(const std::vector<std::string>& methods);
    void disable_all();
    bool is_method_active(StealthMethod m) const;
    bool is_any_enabled() const;

    StealthConfig get_config() const;
    void apply_config(const StealthConfig& cfg);

    // (1) Injected Library & Symbol Hiding
    void hide_image(const std::string& name_or_substring);
    std::vector<std::string> hidden_images() const;
    bool should_hide_image(const std::string& image_path) const;

    /// Builds a filtered dyld image list removing hidden/tweak libraries while logging the scan.
    std::vector<DyldImageEntry> filter_dyld_images(const std::vector<DyldImageEntry>& raw_images);

    /// Evaluates whether a dladdr/dlsym lookup for an image or symbol should be masked.
    bool should_mask_symbol_lookup(const std::string& symbol_or_image);

    // (2) File Integrity Protection (Weg B: Shadow Original Bytes, Weg C: Neutralizer)
    /// Registers an original unmodified copy of a file (in-memory bytes or backup path on disk)
    /// so open/read/stat/mmap hooks return authentic original contents.
    void register_shadow_file_bytes(const std::string& virtual_path, std::vector<uint8_t> original_bytes);
    Result<void> register_shadow_file_backup(const std::string& target_path, const std::string& backup_path);
    std::optional<std::vector<uint8_t>> intercept_file_read(const std::string& path);
    std::optional<Size> intercept_file_size(const std::string& path);

    /// Weg C: Register a callback that neutralizes the app's integrity/hash check function.
    void register_hash_check_neutralizer(std::function<Result<void>()> fn);
    Result<void> run_hash_check_neutralizer();

    // (3) File Existence Check Filtering (stat/access/fopen/open/NSFileManager)
    void add_fake_file_checks(const std::vector<std::string>& paths);
    std::vector<std::string> hidden_paths() const;
    bool intercept_path_exists(const std::string& path);

    // (4) Hook / Memory Prologue Detection Telemetry & Policy
    bool prefer_got_hooks() const;
    void record_hook_prologue_check(const std::string& function_name, bool prologue_clean);

    // (5) URL-scheme probes (canOpenURL: cydia:// sileo:// zbra:// filza:// ...)
    /// Accepts a bare scheme ("cydia") or a full URL ("cydia://package/x").
    /// Returns true (report scheme as NOT installed) when HideTweakPaths is
    /// active and the scheme matches a known jailbreak/manager scheme.
    bool should_mask_url_scheme(const std::string& scheme_or_url);
    void add_fake_url_schemes(const std::vector<std::string>& schemes);
    std::vector<std::string> hidden_url_schemes() const;

    // (6) Environment-variable probes (getenv("DYLD_INSERT_LIBRARIES") ...)
    /// Returns true (report the variable as unset/empty) when HideDyldImages is
    /// active and the variable is one jailbreak checks inspect to spot injection.
    bool should_mask_env(const std::string& name);
    std::vector<std::string> masked_env_names() const;

    /// Activates the anti-detection methods required to hide the injected tool
    /// from a host app's jailbreak check. Intended to run from the earliest iOS
    /// constructor, BEFORE the app executes its own startup check, so image /
    /// symbol / path / scheme / env hiding is already live at that point.
    /// Returns the list of now-active method names.
    std::vector<std::string> enable_early_anti_detection();

    // Telemetry & Status (for detect_tamper_checks and stealth_status)
    TamperTelemetrySummary telemetry_summary(size_t max_recent = 100) const;
    nlohmann::json status_json() const;
    void reset_telemetry();

    // JSON serialization helpers for CheatTable persistence
    static nlohmann::json config_to_json(const StealthConfig& cfg);
    static StealthConfig  config_from_json(const nlohmann::json& j);

    /// Deterministic FNV-1a 64-bit hash helper used by tests & integrity comparisons.
    static uint64_t compute_fnv1a64(const uint8_t* data, size_t len);

private:
    void record_event(const std::string& category, const std::string& target,
                      bool intercepted, const std::string& action);

    mutable std::mutex mutex_;
    std::unordered_set<int> active_methods_;
    std::vector<std::string> hidden_images_;
    std::vector<std::string> hidden_paths_;
    std::vector<std::string> hidden_url_schemes_;
    std::vector<std::string> masked_env_names_;
    std::string neutral_dylib_name_ = "libAppCoreSupport.dylib";
    std::string injection_mode_ = "framework";

    // Weg B shadow files: normalized path -> original unmodified bytes
    std::unordered_map<std::string, std::vector<uint8_t>> shadow_files_;
    // Weg C neutralizer callback
    std::function<Result<void>()> hash_neutralizer_;
    bool hash_neutralized_ = false;

    // Telemetry counters & recent event log
    uint64_t dyld_scans_ = 0;
    uint64_t dladdr_queries_ = 0;
    uint64_t binary_reads_ = 0;
    uint64_t tweak_path_checks_ = 0;
    uint64_t hook_prologue_checks_ = 0;
    uint64_t url_scheme_checks_ = 0;
    uint64_t env_checks_ = 0;
    std::vector<ObservedTamperCheck> events_;
};

} // namespace memforge::stealth
