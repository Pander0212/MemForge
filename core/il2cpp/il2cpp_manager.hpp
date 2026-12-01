#pragma once

#include "core/common/config.hpp"
#include "core/common/types.hpp"
#include "core/mem/memory_manager.hpp"

#include <nlohmann/json.hpp>
#include <atomic>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace memforge::il2cpp {

struct Il2CppFieldDesc {
    std::string name;
    std::string type_name;
    Offset      offset = 0;
    bool        is_static = false;
    std::string declaring_class;
    std::vector<std::pair<std::string, int64_t>> enum_values;
    std::string static_value_override;
    Address     static_address = 0;
};

struct Il2CppMethodDesc {
    std::string              name;
    std::string              return_type;
    std::vector<std::string> param_types;
    std::vector<std::string> param_names;
    Offset                   rva = 0;
    Address                  va = 0;
    bool                     is_static = false;
};

struct Il2CppClassDesc {
    std::string                   assembly_name;
    std::string                   namespace_name;
    std::string                   name;
    std::string                   full_name;
    std::string                   base_class;
    std::vector<std::string>      interfaces;
    std::vector<Il2CppFieldDesc>  fields;
    std::vector<Il2CppMethodDesc> methods;
};

struct Il2CppObjectInstance {
    Address     address = 0;
    std::string class_full_name;
    std::string game_object_name;
    bool        is_scene_root = false;
    std::string ui_text; // populated for UnityEngine.UI.Text / TMP_Text
};

struct Il2CppDumpOptions {
    std::string binary_name;
    std::string output_folder;
    int         wait_time_sec = 5;
    bool        debug_log = true;
    bool        gen_script = true;
};

struct Il2CppDumpResult {
    bool        success = false;
    std::string dump_cs_path;
    std::string assembly_dir;
    std::string script_json_path;
    std::string ida_py_path;
    std::string dump_cs_content;
    size_t      class_count = 0;
    size_t      method_count = 0;
    size_t      field_count = 0;
};

/// Unified IL2CPP wrapper encapsulating Batchhh/IOS-Il2cppResolver,
/// tien0246/IOS-Il2CppDumper, and all Section 4a-plus Smart Analysis Tools.
class Il2CppManager {
public:
    Il2CppManager(mem::MemoryManager& mem, const MemForgeConfig& cfg);
    ~Il2CppManager() = default;

    /// Detects UnityFramework / IL2CPP runtime; safely disables IL2CPP features if not a Unity app.
    bool detect_unity();
    bool is_available() const { return available_.load(std::memory_order_relaxed); }

    /// Ensures IL2CPP::Initialize runs at most once (on background thread on iOS).
    Result<void> initialize_once();

    /// Register metadata & live instances (populated from IOS-Il2cppResolver on iOS or test harness on host).
    void register_class(const Il2CppClassDesc& cls);
    void register_object(const Il2CppObjectInstance& obj);
    void clear_registry();

    // Core Resolver APIs (Section 3b)
    Result<std::vector<std::string>> list_assemblies() const;
    Result<std::vector<Il2CppClassDesc>> list_classes(const std::string& filter = "") const;
    Result<Il2CppClassDesc> find_class(const std::string& full_or_short_name) const;
    Result<nlohmann::json> get_field(const std::string& class_name, const std::string& field_name,
                                     Address object_addr = 0) const;
    Result<void> set_field(const std::string& class_name, const std::string& field_name,
                           const std::string& value, Address object_addr = 0);
    Result<std::vector<Il2CppObjectInstance>> find_objects(const std::string& class_name) const;
    Result<nlohmann::json> call_method(const std::string& class_name, const std::string& method_name,
                                       Address object_addr, const std::vector<std::string>& args);

    // Runtime Dumper APIs (Section 3b - IOS-Il2CppDumper)
    Result<Il2CppDumpResult> dump(const Il2CppDumpOptions& opts);
    Result<nlohmann::json>   search_dump(const std::string& query, size_t limit = 100) const;
    Result<nlohmann::json>   dump_to_offset(const std::string& class_name, const std::string& field_name) const;
    std::string              latest_dump_cs() const;

    // Smart IL2CPP Analysis Tools (Section 4a-plus)
    Result<nlohmann::json> read_all_fields(const std::string& class_name, Address object_addr,
                                           bool include_getters = false,
                                           bool group_by_declaring = true) const;
    Result<std::vector<std::string>> scan_classes_by_field_type(const std::string& type_name) const;
    Result<nlohmann::json> scan_classes_by_method_shape(const std::string& return_type,
                                                        const std::string& name_prefix = "",
                                                        int param_count = -1) const;
    Result<std::vector<std::string>> scan_classes_by_base(const std::string& base_type) const;
    Result<std::vector<std::string>> scan_classes_by_interface(const std::string& iface_name) const;
    Result<nlohmann::json> find_singletons() const;
    Result<nlohmann::json> sample_field(const std::string& class_name, const std::string& field_name,
                                        Address object_addr, size_t n = 5, uint32_t sleep_ms = 50) const;
    Result<nlohmann::json> scene_roots() const;
    Result<nlohmann::json> find_ui_text(const std::string& substring) const;
    Result<nlohmann::json> class_hierarchy(const std::string& class_name) const;

    // UnityEngine.PlayerPrefs persistent Save-State access
    Result<std::string> playerprefs_get(const std::string& key) const;
    Result<void>        playerprefs_set(const std::string& key, const std::string& value);

    /// Returns true if class belongs to UnityEngine/System runtime (should not be patched).
    static bool is_protected_runtime_class(const std::string& full_name);

    /// Replaces any invalid UTF-8 byte sequences with '?'. Live il2cpp metadata
    /// names can contain non-UTF-8 bytes; feeding those to nlohmann::json::dump()
    /// (strict by default) throws type_error.316 and aborts the host app.
    static std::string sanitize_utf8(const std::string& in);

    /// Classify field name into semantic analysisHints (currency, health, combat, speed).
    static std::vector<std::string> infer_analysis_hints(const std::string& field_name,
                                                         const std::string& type_name);

private:
    Result<void> require_available() const;
    std::vector<Il2CppFieldDesc> collect_inherited_fields(const std::string& full_name) const;

    mem::MemoryManager& mem_;
    MemForgeConfig cfg_;
    std::atomic<bool> available_{false};
    std::atomic<bool> initialized_{false};

    mutable std::mutex mutex_;
    std::unordered_map<std::string, Il2CppClassDesc> classes_;
    std::vector<Il2CppObjectInstance> objects_;
    std::unordered_map<std::string, std::string> player_prefs_;
    std::string latest_dump_cs_;
};

} // namespace memforge::il2cpp
