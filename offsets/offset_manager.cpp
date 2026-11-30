#include "offsets/offset_manager.hpp"
#include "core/common/logger.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <unordered_set>

namespace memforge::offsets {

OffsetManager::OffsetManager(mem::MemoryManager& mem, scanner::MemoryScanner& scanner)
    : mem_(mem), scanner_(scanner) {}

Result<ModuleOffset> OffsetManager::offset_from_address(Address addr) const {
    auto mods = mem_.list_modules();
    for (const auto& m : mods) {
        if (addr >= m.base && addr < m.base + m.size) {
            ModuleOffset mo;
            mo.module_name = m.name;
            mo.offset = static_cast<Offset>(addr - m.base);
            mo.resolved_address = addr;
            return Result<ModuleOffset>::ok(std::move(mo));
        }
    }
    return Result<ModuleOffset>::err(
        "ADDRESS_NOT_IN_MODULE",
        "Address " + hex_address(addr) + " does not belong to any loaded module (likely heap/stack)",
        "Use pointer_scan to find a stable module+offset pointer chain instead of storing an absolute heap address");
}

Result<Address> OffsetManager::address_from_offset(const std::string& module_name, Offset offset) const {
    auto mod = mem_.get_module(module_name);
    if (!mod.has_value()) {
        return Result<Address>::err("MODULE_NOT_FOUND",
                                    "Module '" + module_name + "' not found",
                                    "Call list_modules to inspect loaded images");
    }
    return Result<Address>::ok(mod->base + static_cast<Address>(offset));
}

Result<Address> OffsetManager::resolve_chain(Address base_addr, const std::vector<Offset>& offsets) const {
    if (offsets.empty()) return Result<Address>::ok(base_addr);

    Address cur = base_addr;
    for (size_t i = 0; i < offsets.size(); ++i) {
        if (!mem_.is_valid_pointer(cur, sizeof(Address))) {
            return Result<Address>::err(
                "BROKEN_POINTER_CHAIN",
                "Invalid pointer at chain hop " + std::to_string(i) + " (" + hex_address(cur) + ")",
                "Re-run pointer_scan or confirm the game object is currently instantiated");
        }
        auto ptr_res = mem_.read<Address>(cur);
        if (!ptr_res) return Result<Address>::err(ptr_res.error());
        cur = ptr_res.value() + static_cast<Address>(offsets[i]);
    }
    return Result<Address>::ok(cur);
}

Result<Address> OffsetManager::resolve_chain(const PointerChainSpec& spec) const {
    auto base_res = address_from_offset(spec.base_module, spec.base_offset);
    if (!base_res) return base_res;
    return resolve_chain(base_res.value(), spec.offsets);
}

void OffsetManager::record_offset(const OffsetEntry& entry) {
    std::lock_guard<std::mutex> lk(mutex_);
    auto& vec = logbook_[entry.app_version];
    auto it = std::find_if(vec.begin(), vec.end(), [&](const OffsetEntry& e) { return e.id == entry.id; });
    if (it != vec.end()) {
        *it = entry;
    } else {
        vec.push_back(entry);
    }
}

std::vector<OffsetEntry> OffsetManager::logbook_for_version(const std::string& app_version) const {
    std::lock_guard<std::mutex> lk(mutex_);
    auto it = logbook_.find(app_version);
    if (it == logbook_.end()) return {};
    return it->second;
}

nlohmann::json OffsetManager::export_logbook_json() const {
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json root = nlohmann::json::object();
    for (const auto& [ver, list] : logbook_) {
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& e : list) {
            arr.push_back({
                {"id", e.id},
                {"label", e.label},
                {"module", e.module_name},
                {"offset", e.offset},
                {"aob_signature", e.aob_signature},
                {"type", value_type_to_string(e.value_type)},
                {"is_pointer_chain", e.is_pointer_chain},
                {"pointer_offsets", e.pointer_chain.offsets}
            });
        }
        root[ver] = std::move(arr);
    }
    return root;
}

Result<void> OffsetManager::import_logbook_json(const nlohmann::json& j) {
    if (!j.is_object()) {
        return Result<void>::err("INVALID_JSON", "Offset logbook JSON must be an object keyed by app version");
    }
    std::lock_guard<std::mutex> lk(mutex_);
    for (auto it = j.begin(); it != j.end(); ++it) {
        std::string ver = it.key();
        if (!it.value().is_array()) continue;
        std::vector<OffsetEntry> list;
        for (const auto& item : it.value()) {
            OffsetEntry e;
            e.app_version = ver;
            e.id = item.value("id", "");
            e.label = item.value("label", "");
            e.module_name = item.value("module", "");
            e.offset = item.value("offset", Offset{0});
            e.aob_signature = item.value("aob_signature", "");
            e.value_type = value_type_from_string(item.value("type", "int32")).value_or(ValueType::Int32);
            e.is_pointer_chain = item.value("is_pointer_chain", false);
            if (item.contains("pointer_offsets") && item["pointer_offsets"].is_array()) {
                e.pointer_chain.base_module = e.module_name;
                e.pointer_chain.base_offset = e.offset;
                e.pointer_chain.offsets = item["pointer_offsets"].get<std::vector<Offset>>();
            }
            list.push_back(std::move(e));
        }
        logbook_[ver] = std::move(list);
    }
    return Result<void>::ok();
}

std::vector<OffsetHealthItem> OffsetManager::offset_health_check(const std::string& current_app_version) {
    std::vector<OffsetHealthItem> report;
    std::lock_guard<std::mutex> lk(mutex_);

    for (auto& entry : table_.entries) {
        OffsetHealthItem item;
        item.id = entry.id;
        item.label = entry.label;
        item.old_offset = entry.offset;
        item.new_offset = entry.offset;

        if (entry.module_name.empty()) {
            item.valid = true;
            item.detail = "No module offset required (e.g. Lua button)";
            report.push_back(std::move(item));
            continue;
        }

        auto addr_res = address_from_offset(entry.module_name, entry.offset);
        bool resolved_ok = addr_res.is_ok() && mem_.is_valid_pointer(addr_res.value(), 4);

        // If an AOB signature is present, check whether bytes at current offset match; if not, auto-re-resolve
        if (!entry.aob_signature.empty()) {
            auto scan_res = scanner_.aob_scan(entry.aob_signature, false, 8);
            if (scan_res && !scan_res.value().empty()) {
                Address found_addr = scan_res.value().front();
                auto mo = offset_from_address(found_addr);
                if (mo) {
                    if (mo->offset != entry.offset || mo->module_name != entry.module_name) {
                        item.old_offset = entry.offset;
                        item.new_offset = mo->offset;
                        entry.module_name = mo->module_name;
                        entry.offset = mo->offset;
                        item.auto_updated = true;
                        item.valid = true;
                        item.detail = "Offset shifted after update; auto-updated via AOB signature to " +
                                      mo->module_name + "+" + hex_address(mo->offset);
                        // Record into logbook for current version
                        OffsetEntry le;
                        le.id = entry.id;
                        le.label = entry.label;
                        le.module_name = entry.module_name;
                        le.offset = entry.offset;
                        le.aob_signature = entry.aob_signature;
                        le.value_type = entry.value_type;
                        le.app_version = current_app_version;
                        logbook_[current_app_version].push_back(std::move(le));
                    } else {
                        item.valid = true;
                        item.detail = "Verified via AOB signature";
                    }
                    report.push_back(std::move(item));
                    continue;
                }
            }
        }

        if (resolved_ok && !entry.pointer_offsets.empty()) {
            auto ch = resolve_chain(addr_res.value(), entry.pointer_offsets);
            if (ch && mem_.is_valid_pointer(ch.value(), 4)) {
                item.valid = true;
                item.detail = "Pointer chain resolved to " + hex_address(ch.value());
            } else {
                item.valid = false;
                item.detail = ch ? "Chain leaf unreadable" : ch.error().message;
            }
        } else if (resolved_ok) {
            item.valid = true;
            item.detail = "Module+offset readable at " + hex_address(addr_res.value());
        } else {
            item.valid = false;
            item.detail = "Dead offset and AOB signature did not match";
        }
        report.push_back(std::move(item));
    }

    table_.app_version = current_app_version;
    return report;
}

void OffsetManager::set_table_metadata(const std::string& bundle_id, const std::string& app_version) {
    std::lock_guard<std::mutex> lk(mutex_);
    table_.bundle_id = bundle_id;
    table_.app_version = app_version;
}

void OffsetManager::upsert_entry(const CheatTableEntry& entry) {
    std::lock_guard<std::mutex> lk(mutex_);
    auto it = std::find_if(table_.entries.begin(), table_.entries.end(),
                           [&](const CheatTableEntry& e) { return e.id == entry.id; });
    if (it != table_.entries.end()) {
        *it = entry;
    } else {
        table_.entries.push_back(entry);
    }
}

bool OffsetManager::remove_entry(const std::string& id) {
    std::lock_guard<std::mutex> lk(mutex_);
    auto old_sz = table_.entries.size();
    table_.entries.erase(
        std::remove_if(table_.entries.begin(), table_.entries.end(),
                       [&](const CheatTableEntry& e) { return e.id == id; }),
        table_.entries.end());
    return table_.entries.size() != old_sz;
}

std::optional<CheatTableEntry> OffsetManager::get_entry(const std::string& id) const {
    std::lock_guard<std::mutex> lk(mutex_);
    for (const auto& e : table_.entries) {
        if (e.id == id) return e;
    }
    return std::nullopt;
}

void OffsetManager::group_cheats(const std::string& category_name, const std::vector<std::string>& ids) {
    std::lock_guard<std::mutex> lk(mutex_);
    std::unordered_set<std::string> set(ids.begin(), ids.end());
    for (auto& e : table_.entries) {
        if (set.count(e.id)) e.category = category_name;
    }
}

void OffsetManager::reorder_entries(const std::vector<std::string>& ordered_ids) {
    std::lock_guard<std::mutex> lk(mutex_);
    std::vector<CheatTableEntry> reordered;
    reordered.reserve(table_.entries.size());
    std::unordered_set<std::string> placed;
    for (const auto& id : ordered_ids) {
        for (const auto& e : table_.entries) {
            if (e.id == id && !placed.count(id)) {
                reordered.push_back(e);
                placed.insert(id);
                break;
            }
        }
    }
    for (const auto& e : table_.entries) {
        if (!placed.count(e.id)) reordered.push_back(e);
    }
    table_.entries = std::move(reordered);
}

void OffsetManager::set_theme(const ModMenuTheme& theme) {
    std::lock_guard<std::mutex> lk(mutex_);
    table_.theme = theme;
}

bool OffsetManager::set_hotkey(const std::string& cheat_id, const std::string& gesture) {
    std::lock_guard<std::mutex> lk(mutex_);
    for (auto& e : table_.entries) {
        if (e.id == cheat_id) {
            e.hotkey_gesture = gesture;
            return true;
        }
    }
    return false;
}

nlohmann::json OffsetManager::to_json(const CheatTable& tbl) const {
    nlohmann::json entries = nlohmann::json::array();
    for (const auto& e : tbl.entries) {
        entries.push_back({
            {"id", e.id},
            {"label", e.label},
            {"category", e.category},
            {"kind", e.kind},
            {"module", e.module_name},
            {"offset", e.offset},
            {"pointer_offsets", e.pointer_offsets},
            {"aob_signature", e.aob_signature},
            {"value_type", value_type_to_string(e.value_type)},
            {"value_on", e.value_on},
            {"value_off", e.value_off},
            {"slider_min", e.slider_min},
            {"slider_max", e.slider_max},
            {"lua_code", e.lua_code},
            {"hotkey_gesture", e.hotkey_gesture},
            {"enabled", e.enabled}
        });
    }
    return {
        {"schema", "memforge.cheat_table.v1"},
        {"bundle_id", tbl.bundle_id},
        {"app_version", tbl.app_version},
        {"menu_version", tbl.menu_version},
        {"write_method", write_method_to_string(tbl.write_method)},
        {"stealth", stealth::StealthManager::config_to_json(tbl.stealth)},
        {"theme", {
            {"name", tbl.theme.name},
            {"accent_hex", tbl.theme.accent_hex},
            {"position", tbl.theme.position},
            {"opacity", tbl.theme.opacity}
        }},
        {"entries", std::move(entries)}
    };
}

Result<CheatTable> OffsetManager::from_json(const nlohmann::json& j) const {
    if (!j.is_object()) {
        return Result<CheatTable>::err("INVALID_JSON", "Cheat table JSON must be an object");
    }
    CheatTable tbl;
    tbl.bundle_id = j.value("bundle_id", "");
    tbl.app_version = j.value("app_version", "");
    tbl.menu_version = j.value("menu_version", "1.0.0");
    tbl.write_method = write_method_from_string(j.value("write_method", "got"))
                           .value_or(WriteMethod::MethodA_NoProtect);
    if (j.contains("stealth") && j["stealth"].is_object()) {
        tbl.stealth = stealth::StealthManager::config_from_json(j["stealth"]);
    }
    if (j.contains("theme") && j["theme"].is_object()) {
        const auto& th = j["theme"];
        tbl.theme.name = th.value("name", "obsidian");
        tbl.theme.accent_hex = th.value("accent_hex", "#3B82F6");
        tbl.theme.position = th.value("position", "top_right");
        tbl.theme.opacity = th.value("opacity", 0.92);
    }
    if (j.contains("entries") && j["entries"].is_array()) {
        for (const auto& item : j["entries"]) {
            CheatTableEntry e;
            e.id = item.value("id", "");
            e.label = item.value("label", "");
            e.category = item.value("category", "General");
            e.kind = item.value("kind", "value");
            e.module_name = item.value("module", "");
            e.offset = item.value("offset", Offset{0});
            if (item.contains("pointer_offsets") && item["pointer_offsets"].is_array()) {
                e.pointer_offsets = item["pointer_offsets"].get<std::vector<Offset>>();
            }
            e.aob_signature = item.value("aob_signature", "");
            e.value_type = value_type_from_string(item.value("value_type", "int32")).value_or(ValueType::Int32);
            e.value_on = item.value("value_on", "");
            e.value_off = item.value("value_off", "");
            e.slider_min = item.value("slider_min", 0.0);
            e.slider_max = item.value("slider_max", 100.0);
            e.lua_code = item.value("lua_code", "");
            e.hotkey_gesture = item.value("hotkey_gesture", "");
            e.enabled = item.value("enabled", false);
            tbl.entries.push_back(std::move(e));
        }
    }
    return Result<CheatTable>::ok(std::move(tbl));
}

Result<void> OffsetManager::save_table_to_file(const std::string& path) const {
    nlohmann::json j;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        j = to_json(table_);
    }
    std::filesystem::path p(path);
    if (p.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(p.parent_path(), ec);
    }
    std::ofstream ofs(path, std::ios::trunc);
    if (!ofs) {
        return Result<void>::err("FILE_WRITE_FAILED", "Cannot open '" + path + "' for writing");
    }
    ofs << j.dump(2);
    return Result<void>::ok();
}

Result<void> OffsetManager::load_table_from_file(const std::string& path) {
    std::ifstream ifs(path);
    if (!ifs) {
        return Result<void>::err("FILE_READ_FAILED", "Cannot open '" + path + "' for reading");
    }
    try {
        nlohmann::json j;
        ifs >> j;
        auto tbl = from_json(j);
        if (!tbl) return Result<void>::err(tbl.error());
        std::lock_guard<std::mutex> lk(mutex_);
        table_ = std::move(tbl.value());
        return Result<void>::ok();
    } catch (const std::exception& ex) {
        return Result<void>::err("JSON_PARSE_ERROR", ex.what(), "Ensure the cheat table file is valid JSON");
    }
}

std::vector<MenuDiffEntry> OffsetManager::diff_tables(const CheatTable& a, const CheatTable& b) const {
    std::unordered_map<std::string, CheatTableEntry> map_a, map_b;
    for (const auto& e : a.entries) map_a[e.id] = e;
    for (const auto& e : b.entries) map_b[e.id] = e;

    std::vector<MenuDiffEntry> diffs;
    for (const auto& [id, eb] : map_b) {
        auto it = map_a.find(id);
        if (it == map_a.end()) {
            diffs.push_back(MenuDiffEntry{id, "added", "Added '" + eb.label + "'"});
        } else {
            const auto& ea = it->second;
            if (ea.offset != eb.offset || ea.value_on != eb.value_on || ea.label != eb.label ||
                ea.category != eb.category || ea.aob_signature != eb.aob_signature) {
                diffs.push_back(MenuDiffEntry{id, "modified",
                                              "Changed offset " + hex_address(ea.offset) + " -> " + hex_address(eb.offset)});
            }
        }
    }
    for (const auto& [id, ea] : map_a) {
        if (!map_b.count(id)) {
            diffs.push_back(MenuDiffEntry{id, "removed", "Removed '" + ea.label + "'"});
        }
    }
    return diffs;
}

nlohmann::json OffsetManager::validate_menu() const {
    std::lock_guard<std::mutex> lk(mutex_);
    std::unordered_set<std::string> seen_ids;
    nlohmann::json issues = nlohmann::json::array();
    size_t valid_count = 0;

    for (const auto& e : table_.entries) {
        if (seen_ids.count(e.id)) {
            issues.push_back({{"id", e.id}, {"type", "duplicate_id"}, {"message", "Duplicate entry ID"}});
            continue;
        }
        seen_ids.insert(e.id);
        if (!e.module_name.empty()) {
            auto addr = address_from_offset(e.module_name, e.offset);
            if (!addr || !mem_.is_valid_pointer(addr.value(), 4)) {
                issues.push_back({{"id", e.id}, {"type", "dead_offset"},
                                  {"message", "Offset " + e.module_name + "+" + hex_address(e.offset) + " is not readable"}});
                continue;
            }
            if (!e.pointer_offsets.empty()) {
                auto leaf = resolve_chain(addr.value(), e.pointer_offsets);
                if (!leaf || !mem_.is_valid_pointer(leaf.value(), 4)) {
                    issues.push_back({{"id", e.id}, {"type", "broken_chain"},
                                      {"message", "Pointer chain failed to resolve"}});
                    continue;
                }
            }
        }
        ++valid_count;
    }

    return {
        {"valid", issues.empty()},
        {"total_entries", table_.entries.size()},
        {"valid_entries", valid_count},
        {"issues", std::move(issues)}
    };
}

nlohmann::json OffsetManager::package_menu(const std::string& package_id) const {
    nlohmann::json lb = export_logbook_json();
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json sigs = nlohmann::json::object();
    for (const auto& e : table_.entries) {
        if (!e.aob_signature.empty()) {
            sigs[e.id] = {
                {"module", e.module_name},
                {"offset", e.offset},
                {"aob_signature", e.aob_signature}
            };
        }
    }
    return {
        {"schema", "memforge.menu_package.v1"},
        {"package_id", package_id},
        {"menu", to_json(table_)},
        {"signatures", std::move(sigs)},
        {"logbook", std::move(lb)}
    };
}

} // namespace memforge::offsets
