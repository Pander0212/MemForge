#include "core/stealth/stealth_manager.hpp"
#include "core/common/logger.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <fstream>

namespace memforge::stealth {

namespace {
int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

std::string to_lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool contains_ci(const std::string& haystack, const std::string& needle) {
    if (needle.empty()) return false;
    return to_lower(haystack).find(to_lower(needle)) != std::string::npos;
}

std::string normalize_path(std::string p) {
    for (char& c : p) {
        if (c == '\\') c = '/';
    }
    return p;
}
} // namespace

StealthManager& StealthManager::global_instance() {
    static StealthManager inst;
    return inst;
}

StealthManager::StealthManager() {
    // Default known tweak / injected library substrings to hide when HideDyldImages is active
    hidden_images_ = {
        "memforge",
        "libappcoresupport",
        "igamegod",
        "libtitanox",
        "substrate",
        "substitute",
        "ellekit",
        "libhooker",
        "frida",
        "cycript",
        "cynject",
        "shadow"
    };

    // Default tweak / instrumentation filesystem paths reported as ENOENT when HideTweakPaths is active.
    // Covers the canonical jailbreak file-existence probes (Cydia/Sileo/Zebra, the shells, sshd, apt,
    // MobileSubstrate, rootless /var/jb, cydia helper) so a clean device is never misreported as JB.
    hidden_paths_ = {
        // Package managers / stores
        "/Applications/Cydia.app",
        "/Applications/Sileo.app",
        "/Applications/Zebra.app",
        "/Applications/Installer.app",
        "/Applications/iGameGod.app",
        "/usr/libexec/cydia",
        "/usr/bin/cydia",
        "/private/var/lib/cydia",
        // Shells & remote access that only exist on a jailbroken device
        "/bin/bash",
        "/bin/sh",
        "/bin/su",
        "/usr/sbin/sshd",
        "/usr/bin/ssh",
        "/etc/ssh/sshd_config",
        // apt / dpkg
        "/etc/apt",
        "/private/var/lib/apt",
        "/var/cache/apt",
        "/private/var/lib/dpkg",
        // Substrate / hooking frameworks
        "/Library/MobileSubstrate",
        "/Library/MobileSubstrate/MobileSubstrate.dylib",
        "/Library/MobileSubstrate/DynamicLibraries",
        "/usr/lib/libsubstrate.dylib",
        "/usr/lib/substrate",
        "/usr/lib/TweakInject",
        "/usr/lib/libhooker.dylib",
        "/usr/lib/libellekit.dylib",
        // cycript / frida instrumentation
        "/usr/bin/cycript",
        "/usr/local/bin/cycript",
        "/usr/lib/libcycript.dylib",
        "/usr/sbin/frida-server",
        // Rootless (Dopamine/palera1n) prefix & jailbreak markers
        "/var/jb",
        "/private/var/jb",
        "/.installed_unc0ver",
        "/private/var/mobile/Library/Cydia"
    };

    // URL schemes a jailbreak check probes via -[UIApplication canOpenURL:].
    hidden_url_schemes_ = {
        "cydia", "sileo", "zbra", "zebra", "installer",
        "filza", "activator", "undecimus", "xina", "santander"
    };

    // Environment variables a jailbreak check reads to spot injected libraries.
    masked_env_names_ = {
        "DYLD_INSERT_LIBRARIES",
        "DYLD_FRAMEWORK_PATH",
        "DYLD_LIBRARY_PATH",
        "DYLD_FALLBACK_LIBRARY_PATH",
        "_MSSafeMode",
        "_SubstrateDisable"
    };
}

void StealthManager::record_event(const std::string& category, const std::string& target,
                                  bool intercepted, const std::string& action) {
    ObservedTamperCheck ev;
    ev.timestamp_ms = now_ms();
    ev.category = category;
    ev.target = target;
    ev.intercepted = intercepted;
    ev.action_taken = action;
    events_.push_back(std::move(ev));
    if (events_.size() > 512) {
        events_.erase(events_.begin(), events_.begin() + 128);
    }
    Logger::instance().info("stealth", "[" + category + "] target=" + target +
                                           " intercepted=" + (intercepted ? "true" : "false") +
                                           " action=" + action);
}

Result<std::vector<std::string>> StealthManager::enable_methods(const std::vector<std::string>& methods) {
    std::vector<std::string> enabled;
    std::unordered_set<int> parsed;

    for (const auto& m_str : methods) {
        if (m_str == "all") {
            for (int i = 0; i <= static_cast<int>(StealthMethod::PreferGotHooks); ++i) {
                parsed.insert(i);
            }
            continue;
        }
        auto m = stealth_method_from_string(m_str);
        if (!m) {
            return Result<std::vector<std::string>>::err(
                "INVALID_STEALTH_METHOD",
                "Unknown stealth method: '" + m_str + "'",
                "Use one or more of: hide_dyld, filter_dladdr, shadow_file, neutralize_hash, hide_paths, prefer_got, all");
        }
        parsed.insert(static_cast<int>(*m));
    }

    {
        std::lock_guard<std::mutex> lk(mutex_);
        for (int v : parsed) active_methods_.insert(v);
        for (int v : active_methods_) {
            enabled.push_back(stealth_method_to_string(static_cast<StealthMethod>(v)));
        }
    }

    // If NeutralizeHashCheck was requested and a neutralizer is registered, execute it early
    if (parsed.count(static_cast<int>(StealthMethod::NeutralizeHashCheck))) {
        run_hash_check_neutralizer();
    }

    std::sort(enabled.begin(), enabled.end());
    Logger::instance().info("stealth", "Enabled stealth methods count=" + std::to_string(enabled.size()));
    return Result<std::vector<std::string>>::ok(std::move(enabled));
}

void StealthManager::disable_all() {
    std::lock_guard<std::mutex> lk(mutex_);
    active_methods_.clear();
    hash_neutralized_ = false;
}

bool StealthManager::is_method_active(StealthMethod m) const {
    std::lock_guard<std::mutex> lk(mutex_);
    return active_methods_.count(static_cast<int>(m)) > 0;
}

bool StealthManager::is_any_enabled() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return !active_methods_.empty();
}

StealthConfig StealthManager::get_config() const {
    std::lock_guard<std::mutex> lk(mutex_);
    StealthConfig cfg;
    cfg.enabled = !active_methods_.empty();
    for (int v : active_methods_) {
        cfg.active_methods.push_back(stealth_method_to_string(static_cast<StealthMethod>(v)));
    }
    std::sort(cfg.active_methods.begin(), cfg.active_methods.end());
    cfg.hidden_images = hidden_images_;
    cfg.hidden_paths = hidden_paths_;
    cfg.neutral_dylib_name = neutral_dylib_name_;
    cfg.injection_mode = injection_mode_;
    return cfg;
}

void StealthManager::apply_config(const StealthConfig& cfg) {
    {
        std::lock_guard<std::mutex> lk(mutex_);
        active_methods_.clear();
        if (cfg.enabled) {
            for (const auto& s : cfg.active_methods) {
                if (auto m = stealth_method_from_string(s)) {
                    active_methods_.insert(static_cast<int>(*m));
                }
            }
        }
        if (!cfg.hidden_images.empty()) hidden_images_ = cfg.hidden_images;
        if (!cfg.hidden_paths.empty())  hidden_paths_ = cfg.hidden_paths;
        if (!cfg.neutral_dylib_name.empty()) neutral_dylib_name_ = cfg.neutral_dylib_name;
        if (!cfg.injection_mode.empty()) injection_mode_ = cfg.injection_mode;
    }
    if (is_method_active(StealthMethod::NeutralizeHashCheck)) {
        run_hash_check_neutralizer();
    }
}

void StealthManager::hide_image(const std::string& name_or_substring) {
    if (name_or_substring.empty()) return;
    std::lock_guard<std::mutex> lk(mutex_);
    std::string lower = to_lower(name_or_substring);
    for (const auto& existing : hidden_images_) {
        if (to_lower(existing) == lower) return;
    }
    hidden_images_.push_back(name_or_substring);
    Logger::instance().info("stealth", "Added hidden image filter: " + name_or_substring);
}

std::vector<std::string> StealthManager::hidden_images() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return hidden_images_;
}

bool StealthManager::should_hide_image(const std::string& image_path) const {
    std::lock_guard<std::mutex> lk(mutex_);
    if (active_methods_.count(static_cast<int>(StealthMethod::HideDyldImages)) == 0) {
        return false;
    }
    for (const auto& pat : hidden_images_) {
        if (contains_ci(image_path, pat)) return true;
    }
    return false;
}

std::vector<DyldImageEntry> StealthManager::filter_dyld_images(const std::vector<DyldImageEntry>& raw_images) {
    std::lock_guard<std::mutex> lk(mutex_);
    ++dyld_scans_;
    bool filtering = active_methods_.count(static_cast<int>(StealthMethod::HideDyldImages)) > 0;

    if (!filtering) {
        record_event("dyld_scan", "all_images(" + std::to_string(raw_images.size()) + ")", false, "passthrough");
        return raw_images;
    }

    std::vector<DyldImageEntry> visible;
    visible.reserve(raw_images.size());
    size_t hidden_count = 0;

    for (const auto& img : raw_images) {
        bool hide = false;
        for (const auto& pat : hidden_images_) {
            if (contains_ci(img.name, pat)) {
                hide = true;
                break;
            }
        }
        if (hide) {
            ++hidden_count;
        } else {
            visible.push_back(img);
        }
    }

    record_event("dyld_scan", "all_images(" + std::to_string(raw_images.size()) + ")",
                 hidden_count > 0,
                 "filtered_out=" + std::to_string(hidden_count));
    return visible;
}

bool StealthManager::should_mask_symbol_lookup(const std::string& symbol_or_image) {
    std::lock_guard<std::mutex> lk(mutex_);
    ++dladdr_queries_;
    bool active = active_methods_.count(static_cast<int>(StealthMethod::FilterDladdrDlsym)) > 0;
    bool matches = false;
    for (const auto& pat : hidden_images_) {
        if (contains_ci(symbol_or_image, pat)) {
            matches = true;
            break;
        }
    }
    bool mask = active && matches;
    record_event("dladdr_query", symbol_or_image, mask, mask ? "masked_null" : "passthrough");
    return mask;
}

void StealthManager::register_shadow_file_bytes(const std::string& virtual_path, std::vector<uint8_t> original_bytes) {
    std::lock_guard<std::mutex> lk(mutex_);
    shadow_files_[normalize_path(virtual_path)] = std::move(original_bytes);
}

Result<void> StealthManager::register_shadow_file_backup(const std::string& target_path, const std::string& backup_path) {
    std::ifstream ifs(backup_path, std::ios::binary);
    if (!ifs) {
        return Result<void>::err("BACKUP_NOT_FOUND", "Original backup file not readable: " + backup_path,
                                 "Run inject_and_sign.sh with --backup-orig or register shadow bytes first");
    }
    std::vector<uint8_t> data((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    register_shadow_file_bytes(target_path, std::move(data));
    return Result<void>::ok();
}

std::optional<std::vector<uint8_t>> StealthManager::intercept_file_read(const std::string& path) {
    std::lock_guard<std::mutex> lk(mutex_);
    ++binary_reads_;
    std::string norm = normalize_path(path);
    bool active = active_methods_.count(static_cast<int>(StealthMethod::ShadowFileRedirect)) > 0;
    if (!active) {
        record_event("binary_file_read", norm, false, "passthrough");
        return std::nullopt;
    }

    auto it = shadow_files_.find(norm);
    if (it == shadow_files_.end()) {
        // Also allow matching by suffix / basename for bundle executable paths
        for (const auto& kv : shadow_files_) {
            if (norm.size() >= kv.first.size() &&
                norm.compare(norm.size() - kv.first.size(), kv.first.size(), kv.first) == 0) {
                it = shadow_files_.find(kv.first);
                break;
            }
        }
    }

    if (it != shadow_files_.end()) {
        record_event("binary_file_read", norm, true,
                     "returned_shadow_original(" + std::to_string(it->second.size()) + "B)");
        return it->second;
    }

    record_event("binary_file_read", norm, false, "no_shadow_registered");
    return std::nullopt;
}

std::optional<Size> StealthManager::intercept_file_size(const std::string& path) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (active_methods_.count(static_cast<int>(StealthMethod::ShadowFileRedirect)) == 0) {
        return std::nullopt;
    }
    std::string norm = normalize_path(path);
    auto it = shadow_files_.find(norm);
    if (it != shadow_files_.end()) return it->second.size();
    return std::nullopt;
}

void StealthManager::register_hash_check_neutralizer(std::function<Result<void>()> fn) {
    std::lock_guard<std::mutex> lk(mutex_);
    hash_neutralizer_ = std::move(fn);
}

Result<void> StealthManager::run_hash_check_neutralizer() {
    std::function<Result<void>()> fn;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        fn = hash_neutralizer_;
    }
    if (!fn) {
        return Result<void>::err("NO_NEUTRALIZER", "No integrity check neutralizer registered",
                                 "Locate the hash/comparison function first or use Weg A / Weg B");
    }
    auto r = fn();
    if (r) {
        std::lock_guard<std::mutex> lk(mutex_);
        hash_neutralized_ = true;
        record_event("binary_file_read", "hash_check_function", true, "neutralized_weg_c");
    }
    return r;
}

void StealthManager::add_fake_file_checks(const std::vector<std::string>& paths) {
    std::lock_guard<std::mutex> lk(mutex_);
    for (const auto& p : paths) {
        if (p.empty()) continue;
        std::string norm = normalize_path(p);
        bool exists = false;
        for (const auto& cur : hidden_paths_) {
            if (to_lower(cur) == to_lower(norm)) {
                exists = true;
                break;
            }
        }
        if (!exists) hidden_paths_.push_back(norm);
    }
}

std::vector<std::string> StealthManager::hidden_paths() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return hidden_paths_;
}

bool StealthManager::intercept_path_exists(const std::string& path) {
    std::lock_guard<std::mutex> lk(mutex_);
    ++tweak_path_checks_;
    std::string norm = normalize_path(path);
    bool active = active_methods_.count(static_cast<int>(StealthMethod::HideTweakPaths)) > 0;
    bool matches = false;
    for (const auto& p : hidden_paths_) {
        if (contains_ci(norm, p)) {
            matches = true;
            break;
        }
    }
    bool hide = active && matches;
    record_event("tweak_path_stat", norm, hide, hide ? "returned_ENOENT" : "passthrough");
    return hide;
}

bool StealthManager::prefer_got_hooks() const {
    return is_method_active(StealthMethod::PreferGotHooks);
}

void StealthManager::record_hook_prologue_check(const std::string& function_name, bool prologue_clean) {
    std::lock_guard<std::mutex> lk(mutex_);
    ++hook_prologue_checks_;
    bool got_mode = active_methods_.count(static_cast<int>(StealthMethod::PreferGotHooks)) > 0;
    record_event("hook_prologue_check", function_name, got_mode && prologue_clean,
                 prologue_clean ? "prologue_clean_got_intact" : "prologue_modified_detected");
}

namespace {
std::string scheme_of(const std::string& scheme_or_url) {
    auto pos = scheme_or_url.find("://");
    std::string s = (pos == std::string::npos) ? scheme_or_url : scheme_or_url.substr(0, pos);
    // Trim trailing ':' if caller passed "cydia:"
    if (!s.empty() && s.back() == ':') s.pop_back();
    return s;
}
} // namespace

bool StealthManager::should_mask_url_scheme(const std::string& scheme_or_url) {
    std::lock_guard<std::mutex> lk(mutex_);
    ++url_scheme_checks_;
    std::string scheme = to_lower(scheme_of(scheme_or_url));
    bool active = active_methods_.count(static_cast<int>(StealthMethod::HideTweakPaths)) > 0;
    bool matches = false;
    for (const auto& s : hidden_url_schemes_) {
        if (to_lower(s) == scheme) { matches = true; break; }
    }
    bool mask = active && matches;
    record_event("url_scheme_query", scheme, mask, mask ? "reported_not_installed" : "passthrough");
    return mask;
}

void StealthManager::add_fake_url_schemes(const std::vector<std::string>& schemes) {
    std::lock_guard<std::mutex> lk(mutex_);
    for (const auto& s : schemes) {
        std::string scheme = scheme_of(s);
        if (scheme.empty()) continue;
        bool exists = false;
        for (const auto& cur : hidden_url_schemes_) {
            if (to_lower(cur) == to_lower(scheme)) { exists = true; break; }
        }
        if (!exists) hidden_url_schemes_.push_back(scheme);
    }
}

std::vector<std::string> StealthManager::hidden_url_schemes() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return hidden_url_schemes_;
}

bool StealthManager::should_mask_env(const std::string& name) {
    std::lock_guard<std::mutex> lk(mutex_);
    ++env_checks_;
    bool active = active_methods_.count(static_cast<int>(StealthMethod::HideDyldImages)) > 0;
    bool matches = false;
    for (const auto& n : masked_env_names_) {
        if (n == name) { matches = true; break; }
    }
    bool mask = active && matches;
    record_event("env_query", name, mask, mask ? "reported_empty" : "passthrough");
    return mask;
}

std::vector<std::string> StealthManager::masked_env_names() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return masked_env_names_;
}

std::vector<std::string> StealthManager::enable_early_anti_detection() {
    {
        std::lock_guard<std::mutex> lk(mutex_);
        active_methods_.insert(static_cast<int>(StealthMethod::HideDyldImages));
        active_methods_.insert(static_cast<int>(StealthMethod::FilterDladdrDlsym));
        active_methods_.insert(static_cast<int>(StealthMethod::HideTweakPaths));
        active_methods_.insert(static_cast<int>(StealthMethod::PreferGotHooks));
    }
    std::vector<std::string> enabled;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        for (int v : active_methods_) {
            enabled.push_back(stealth_method_to_string(static_cast<StealthMethod>(v)));
        }
    }
    std::sort(enabled.begin(), enabled.end());
    Logger::instance().info("stealth",
        "Early anti-jailbreak-detection stealth activated (" + std::to_string(enabled.size()) + " methods)");
    return enabled;
}

TamperTelemetrySummary StealthManager::telemetry_summary(size_t max_recent) const {
    std::lock_guard<std::mutex> lk(mutex_);
    TamperTelemetrySummary sum;
    sum.dyld_scans = dyld_scans_;
    sum.dladdr_dlsym_queries = dladdr_queries_;
    sum.binary_file_reads = binary_reads_;
    sum.tweak_path_checks = tweak_path_checks_;
    sum.hook_prologue_checks = hook_prologue_checks_;
    sum.url_scheme_queries = url_scheme_checks_;
    sum.env_queries = env_checks_;
    if (events_.size() <= max_recent) {
        sum.recent_events = events_;
    } else {
        sum.recent_events.assign(events_.end() - static_cast<ptrdiff_t>(max_recent), events_.end());
    }
    return sum;
}

nlohmann::json StealthManager::status_json() const {
    auto cfg = get_config();
    auto tel = telemetry_summary(50);
    nlohmann::json recent = nlohmann::json::array();
    for (const auto& ev : tel.recent_events) {
        recent.push_back({
            {"ts", ev.timestamp_ms},
            {"category", ev.category},
            {"target", ev.target},
            {"intercepted", ev.intercepted},
            {"action", ev.action_taken}
        });
    }
    std::lock_guard<std::mutex> lk(mutex_);
    return {
        {"enabled", cfg.enabled},
        {"active_methods", cfg.active_methods},
        {"hidden_images", cfg.hidden_images},
        {"hidden_paths", cfg.hidden_paths},
        {"neutral_dylib_name", cfg.neutral_dylib_name},
        {"injection_mode", cfg.injection_mode},
        {"hidden_url_schemes", hidden_url_schemes_},
        {"masked_env_names", masked_env_names_},
        {"shadow_files_registered", shadow_files_.size()},
        {"hash_check_neutralized", hash_neutralized_},
        {"telemetry", {
            {"dyld_scans", tel.dyld_scans},
            {"dladdr_dlsym_queries", tel.dladdr_dlsym_queries},
            {"binary_file_reads", tel.binary_file_reads},
            {"tweak_path_checks", tel.tweak_path_checks},
            {"hook_prologue_checks", tel.hook_prologue_checks},
            {"url_scheme_queries", tel.url_scheme_queries},
            {"env_queries", tel.env_queries},
            {"recent_events", std::move(recent)}
        }}
    };
}

void StealthManager::reset_telemetry() {
    std::lock_guard<std::mutex> lk(mutex_);
    dyld_scans_ = 0;
    dladdr_queries_ = 0;
    binary_reads_ = 0;
    tweak_path_checks_ = 0;
    hook_prologue_checks_ = 0;
    url_scheme_checks_ = 0;
    env_checks_ = 0;
    events_.clear();
}

nlohmann::json StealthManager::config_to_json(const StealthConfig& cfg) {
    return {
        {"enabled", cfg.enabled},
        {"active_methods", cfg.active_methods},
        {"hidden_images", cfg.hidden_images},
        {"hidden_paths", cfg.hidden_paths},
        {"neutral_dylib_name", cfg.neutral_dylib_name},
        {"injection_mode", cfg.injection_mode}
    };
}

StealthConfig StealthManager::config_from_json(const nlohmann::json& j) {
    StealthConfig cfg;
    if (!j.is_object()) return cfg;
    cfg.enabled = j.value("enabled", false);
    if (j.contains("active_methods") && j["active_methods"].is_array()) {
        cfg.active_methods = j["active_methods"].get<std::vector<std::string>>();
    }
    if (j.contains("hidden_images") && j["hidden_images"].is_array()) {
        cfg.hidden_images = j["hidden_images"].get<std::vector<std::string>>();
    }
    if (j.contains("hidden_paths") && j["hidden_paths"].is_array()) {
        cfg.hidden_paths = j["hidden_paths"].get<std::vector<std::string>>();
    }
    cfg.neutral_dylib_name = j.value("neutral_dylib_name", "libAppCoreSupport.dylib");
    cfg.injection_mode = j.value("injection_mode", "framework");
    return cfg;
}

uint64_t StealthManager::compute_fnv1a64(const uint8_t* data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint64_t>(data[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

} // namespace memforge::stealth
