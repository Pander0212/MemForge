#pragma once

#include "core/common/types.hpp"
#include "core/mem/memory_manager.hpp"
#include "core/stealth/stealth_manager.hpp"
#include "scanner/memory_scanner.hpp"

#include <nlohmann/json.hpp>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace memforge::offsets {

struct ModuleOffset {
    std::string module_name;
    Offset      offset = 0;
    Address     resolved_address = 0;
};

struct PointerChainSpec {
    std::string         base_module;
    Offset              base_offset = 0;
    std::vector<Offset> offsets;
};

struct OffsetEntry {
    std::string      id;
    std::string      label;
    std::string      module_name;
    Offset           offset = 0;
    std::string      aob_signature;
    ValueType        value_type = ValueType::Int32;
    std::string      app_version;
    PointerChainSpec pointer_chain;
    bool             is_pointer_chain = false;
};

struct CheatTableEntry {
    std::string          id;
    std::string          label;
    std::string          category = "General";
    std::string          kind = "value"; // "value", "freeze", "toggle_patch", "slider", "hook", "lua_button"
    std::string          module_name;
    Offset               offset = 0;
    std::vector<Offset>  pointer_offsets;
    std::string          aob_signature;
    ValueType            value_type = ValueType::Int32;
    std::string          value_on;   // hex bytes for patch, numeric string for freeze/value
    std::string          value_off;  // original hex bytes for patch
    double               slider_min = 0.0;
    double               slider_max = 100.0;
    std::string          lua_code;
    std::string          hotkey_gesture;
    bool                 enabled = false;
};

struct ModMenuTheme {
    std::string name = "obsidian";
    std::string accent_hex = "#3B82F6";
    std::string position = "top_right"; // "top_left", "top_right", "bottom_left", "bottom_right"
    double      opacity = 0.92;
};

struct CheatTable {
    std::string                  bundle_id;
    std::string                  app_version;
    std::string                  menu_version = "1.0.0";
    WriteMethod                  write_method = WriteMethod::MethodA_NoProtect;
    stealth::StealthConfig       stealth;
    ModMenuTheme                 theme;
    std::vector<CheatTableEntry> entries;
};

struct OffsetHealthItem {
    std::string id;
    std::string label;
    bool        valid = false;
    bool        auto_updated = false;
    Offset      old_offset = 0;
    Offset      new_offset = 0;
    std::string detail;
};

struct MenuDiffEntry {
    std::string id;
    std::string change; // "added", "removed", "modified"
    std::string detail;
};

/// ASLR-safe offset calculator, pointer-chain resolver, versioned Offset Logbook,
/// JSON CheatTable & Declarative Mod-Menu Manager, and AOB Auto-Offset-Update engine.
class OffsetManager {
public:
    OffsetManager(mem::MemoryManager& mem, scanner::MemoryScanner& scanner);

    // ASLR-safe conversion: address <-> module+offset
    Result<ModuleOffset> offset_from_address(Address addr) const;
    Result<Address>      address_from_offset(const std::string& module_name, Offset offset) const;

    // Cheat-Engine-style pointer chain resolution
    Result<Address> resolve_chain(Address base_addr, const std::vector<Offset>& offsets) const;
    Result<Address> resolve_chain(const PointerChainSpec& spec) const;

    // Offset Logbook keyed by app bundle version
    void record_offset(const OffsetEntry& entry);
    std::vector<OffsetEntry> logbook_for_version(const std::string& app_version) const;
    nlohmann::json export_logbook_json() const;
    Result<void>   import_logbook_json(const nlohmann::json& j);

    // Auto-Offset-Update & Health Check via AOB signatures
    std::vector<OffsetHealthItem> offset_health_check(const std::string& current_app_version);

    // CheatTable & Declarative Mod-Menu management
    CheatTable& active_table() { return table_; }
    const CheatTable& active_table() const { return table_; }

    void set_table_metadata(const std::string& bundle_id, const std::string& app_version);
    void upsert_entry(const CheatTableEntry& entry);
    bool remove_entry(const std::string& id);
    std::optional<CheatTableEntry> get_entry(const std::string& id) const;

    // Mod-Menu Builder helpers (Section 4b)
    void group_cheats(const std::string& category_name, const std::vector<std::string>& ids);
    void reorder_entries(const std::vector<std::string>& ordered_ids);
    void set_theme(const ModMenuTheme& theme);
    bool set_hotkey(const std::string& cheat_id, const std::string& gesture);

    // JSON Serialization, Save/Load, Diff, Validate & Single-File Package
    nlohmann::json to_json(const CheatTable& tbl) const;
    Result<CheatTable> from_json(const nlohmann::json& j) const;

    Result<void> save_table_to_file(const std::string& path) const;
    Result<void> load_table_from_file(const std::string& path);

    std::vector<MenuDiffEntry> diff_tables(const CheatTable& a, const CheatTable& b) const;
    nlohmann::json validate_menu() const;
    nlohmann::json package_menu(const std::string& package_id) const;

private:
    mem::MemoryManager& mem_;
    scanner::MemoryScanner& scanner_;
    mutable std::mutex mutex_;
    CheatTable table_;
    std::unordered_map<std::string, std::vector<OffsetEntry>> logbook_; // app_version -> entries
};

} // namespace memforge::offsets
