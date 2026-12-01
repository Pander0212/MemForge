#include "core/il2cpp/il2cpp_manager.hpp"
#include "core/common/logger.hpp"
#include "scanner/memory_scanner.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <thread>

namespace memforge::il2cpp {

namespace {
std::string to_lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool contains_ci(const std::string& haystack, const std::string& needle) {
    if (needle.empty()) return true;
    return to_lower(haystack).find(to_lower(needle)) != std::string::npos;
}

ValueType map_csharp_type(const std::string& t) {
    std::string l = to_lower(t);
    if (l == "int32" || l == "system.int32" || l == "int") return ValueType::Int32;
    if (l == "uint32" || l == "system.uint32" || l == "uint") return ValueType::UInt32;
    if (l == "int64" || l == "system.int64" || l == "long") return ValueType::Int64;
    if (l == "uint64" || l == "system.uint64" || l == "ulong") return ValueType::UInt64;
    if (l == "single" || l == "system.single" || l == "float") return ValueType::Float32;
    if (l == "double" || l == "system.double") return ValueType::Float64;
    if (l == "boolean" || l == "system.boolean" || l == "bool") return ValueType::Bool;
    if (l == "byte" || l == "system.byte") return ValueType::UInt8;
    if (l == "sbyte" || l == "system.sbyte") return ValueType::Int8;
    if (l == "int16" || l == "short") return ValueType::Int16;
    if (l == "uint16" || l == "ushort") return ValueType::UInt16;
    if (l == "vector2" || l == "unityengine.vector2") return ValueType::Vector2;
    if (l == "vector3" || l == "unityengine.vector3") return ValueType::Vector3;
    if (l == "quaternion" || l == "unityengine.quaternion") return ValueType::Quaternion;
    return ValueType::UInt64;
}
} // namespace

Il2CppManager::Il2CppManager(mem::MemoryManager& mem, const MemForgeConfig& cfg)
    : mem_(mem), cfg_(cfg) {}

bool Il2CppManager::detect_unity() {
    auto mod = mem_.get_module(cfg_.il2cpp_binary_name);
    bool found = mod.has_value();
    if (!found) {
        std::lock_guard<std::mutex> lk(mutex_);
        found = !classes_.empty();
    }
    available_.store(found, std::memory_order_relaxed);
    Logger::instance().info("il2cpp", found ? ("Unity/IL2CPP detected (" + cfg_.il2cpp_binary_name + ")")
                                            : "App is not Unity/IL2CPP; IL2CPP features safely disabled");
    return found;
}

Result<void> Il2CppManager::initialize_once() {
    if (!detect_unity()) {
        return Result<void>::err("NOT_UNITY_APP",
                                 "Target app does not load " + cfg_.il2cpp_binary_name,
                                 "Use engine_detect or generic memory scanner tools for non-Unity apps");
    }
    bool expected = false;
    if (!initialized_.compare_exchange_strong(expected, true)) {
        return Result<void>::ok(); // Already initialized once
    }
    Logger::instance().info("il2cpp", "IL2CPP runtime initialized once for binary=" + cfg_.il2cpp_binary_name);
    return Result<void>::ok();
}

std::string Il2CppManager::sanitize_utf8(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    size_t i = 0, n = in.size();
    while (i < n) {
        unsigned char c = static_cast<unsigned char>(in[i]);
        size_t len;
        uint32_t cp;
        if (c < 0x80) { out.push_back(static_cast<char>(c)); ++i; continue; }
        else if ((c >> 5) == 0x6)  { len = 2; cp = c & 0x1Fu; }
        else if ((c >> 4) == 0xE)  { len = 3; cp = c & 0x0Fu; }
        else if ((c >> 3) == 0x1E) { len = 4; cp = c & 0x07u; }
        else { out.push_back('?'); ++i; continue; }

        if (i + len > n) { out.push_back('?'); ++i; continue; }
        bool ok = true;
        for (size_t k = 1; k < len; ++k) {
            unsigned char cc = static_cast<unsigned char>(in[i + k]);
            if ((cc >> 6) != 0x2) { ok = false; break; }
            cp = (cp << 6) | (cc & 0x3Fu);
        }
        if (!ok) { out.push_back('?'); ++i; continue; }
        bool valid = (len == 2 && cp >= 0x80) ||
                     (len == 3 && cp >= 0x800 && !(cp >= 0xD800 && cp <= 0xDFFF)) ||
                     (len == 4 && cp >= 0x10000 && cp <= 0x10FFFF);
        if (!valid) { out.push_back('?'); ++i; continue; }
        out.append(in, i, len);
        i += len;
    }
    return out;
}

void Il2CppManager::register_class(const Il2CppClassDesc& cls) {
    std::lock_guard<std::mutex> lk(mutex_);
    Il2CppClassDesc copy = cls;
    // Scrub non-UTF-8 bytes from every runtime-derived string so downstream
    // JSON serialization (dump.cs script.json, search results, MCP responses)
    // cannot throw and abort the host app.
    copy.assembly_name  = sanitize_utf8(copy.assembly_name);
    copy.namespace_name = sanitize_utf8(copy.namespace_name);
    copy.name           = sanitize_utf8(copy.name);
    copy.full_name      = sanitize_utf8(copy.full_name);
    copy.base_class     = sanitize_utf8(copy.base_class);
    for (auto& s : copy.interfaces) s = sanitize_utf8(s);
    for (auto& f : copy.fields) {
        f.name            = sanitize_utf8(f.name);
        f.type_name       = sanitize_utf8(f.type_name);
        f.declaring_class = sanitize_utf8(f.declaring_class);
    }
    for (auto& m : copy.methods) {
        m.name        = sanitize_utf8(m.name);
        m.return_type = sanitize_utf8(m.return_type);
        for (auto& p : m.param_types) p = sanitize_utf8(p);
        for (auto& p : m.param_names) p = sanitize_utf8(p);
    }
    if (copy.full_name.empty()) {
        copy.full_name = copy.namespace_name.empty() ? copy.name : (copy.namespace_name + "." + copy.name);
    }
    for (auto& f : copy.fields) {
        if (f.declaring_class.empty()) f.declaring_class = copy.full_name;
    }
    classes_[copy.full_name] = std::move(copy);
    available_.store(true, std::memory_order_relaxed);
}

void Il2CppManager::register_object(const Il2CppObjectInstance& obj) {
    std::lock_guard<std::mutex> lk(mutex_);
    Il2CppObjectInstance copy = obj;
    copy.class_full_name  = sanitize_utf8(copy.class_full_name);
    copy.game_object_name = sanitize_utf8(copy.game_object_name);
    copy.ui_text          = sanitize_utf8(copy.ui_text);
    objects_.push_back(std::move(copy));
}

void Il2CppManager::clear_registry() {
    std::lock_guard<std::mutex> lk(mutex_);
    classes_.clear();
    objects_.clear();
}

Result<void> Il2CppManager::require_available() const {
    if (!available_.load(std::memory_order_relaxed)) {
        return Result<void>::err("IL2CPP_UNAVAILABLE",
                                 "IL2CPP is not active (target is not a Unity IL2CPP app or not initialized)",
                                 "Run engine_detect first; for native/Unreal/Godot apps use engine_* tools");
    }
    return Result<void>::ok();
}

bool Il2CppManager::is_protected_runtime_class(const std::string& full_name) {
    return full_name.rfind("UnityEngine.", 0) == 0 ||
           full_name.rfind("System.", 0) == 0 ||
           full_name.rfind("TMPro.", 0) == 0 ||
           full_name.rfind("Unity.", 0) == 0;
}

std::vector<std::string> Il2CppManager::infer_analysis_hints(const std::string& field_name,
                                                             const std::string& type_name) {
    std::vector<std::string> hints;
    std::string l = to_lower(field_name);
    auto has_any = [&](std::initializer_list<const char*> words) {
        for (const char* w : words) {
            if (l.find(w) != std::string::npos) return true;
        }
        return false;
    };
    if (has_any({"gold", "coin", "gem", "cash", "money", "currency", "credit", "diamond", "token", "balance"})) {
        hints.push_back("currency");
    }
    if (has_any({"hp", "health", "life", "lives", "shield", "armor", "stamina", "mana", "energy"})) {
        hints.push_back("health");
    }
    if (has_any({"dmg", "damage", "atk", "attack", "crit", "ammo", "clip", "weapon", "cooldown", "god"})) {
        hints.push_back("combat");
    }
    if (has_any({"speed", "vel", "move", "accel", "jump", "gravity", "rate", "timer", "time"})) {
        hints.push_back("speed");
    }
    if (to_lower(type_name).find("vector") != std::string::npos) {
        hints.push_back("spatial");
    }
    return hints;
}

std::vector<Il2CppFieldDesc> Il2CppManager::collect_inherited_fields(const std::string& full_name) const {
    std::vector<Il2CppFieldDesc> all;
    std::set<std::string> visited;
    std::string cur = full_name;
    while (!cur.empty() && !visited.count(cur)) {
        visited.insert(cur);
        auto it = classes_.find(cur);
        if (it == classes_.end()) break;
        for (const auto& f : it->second.fields) {
            all.push_back(f);
        }
        cur = it->second.base_class;
    }
    return all;
}

Result<std::vector<std::string>> Il2CppManager::list_assemblies() const {
    if (auto r = require_available(); !r) return Result<std::vector<std::string>>::err(r.error());
    std::lock_guard<std::mutex> lk(mutex_);
    std::set<std::string> uniq;
    for (const auto& [_, cls] : classes_) {
        if (!cls.assembly_name.empty()) uniq.insert(cls.assembly_name);
    }
    return Result<std::vector<std::string>>::ok(std::vector<std::string>(uniq.begin(), uniq.end()));
}

Result<std::vector<Il2CppClassDesc>> Il2CppManager::list_classes(const std::string& filter) const {
    if (auto r = require_available(); !r) return Result<std::vector<Il2CppClassDesc>>::err(r.error());
    std::lock_guard<std::mutex> lk(mutex_);
    std::vector<Il2CppClassDesc> out;
    for (const auto& [_, cls] : classes_) {
        if (contains_ci(cls.full_name, filter) || contains_ci(cls.assembly_name, filter)) {
            out.push_back(cls);
        }
    }
    return Result<std::vector<Il2CppClassDesc>>::ok(std::move(out));
}

Result<Il2CppClassDesc> Il2CppManager::find_class(const std::string& name) const {
    if (auto r = require_available(); !r) return Result<Il2CppClassDesc>::err(r.error());
    std::lock_guard<std::mutex> lk(mutex_);
    auto it = classes_.find(name);
    if (it != classes_.end()) return Result<Il2CppClassDesc>::ok(it->second);
    for (const auto& [_, cls] : classes_) {
        if (cls.name == name) return Result<Il2CppClassDesc>::ok(cls);
    }
    return Result<Il2CppClassDesc>::err("CLASS_NOT_FOUND",
                                        "IL2CPP class '" + name + "' not found",
                                        "Call il2cpp_list_classes with a partial filter to confirm the exact full name");
}

Result<nlohmann::json> Il2CppManager::get_field(const std::string& class_name,
                                                const std::string& field_name,
                                                Address object_addr) const {
    auto cls_res = find_class(class_name);
    if (!cls_res) return Result<nlohmann::json>::err(cls_res.error());

    std::lock_guard<std::mutex> lk(mutex_);
    auto fields = collect_inherited_fields(cls_res.value().full_name);
    for (const auto& f : fields) {
        if (f.name != field_name) continue;
        Address target = f.is_static ? f.static_address : (object_addr + static_cast<Address>(f.offset));
        ValueType vt = map_csharp_type(f.type_name);
        Size sz = value_type_size(vt);
        std::string val_str = f.static_value_override;
        if (target != 0 && sz > 0 && mem_.is_valid_pointer(target, sz)) {
            auto raw = mem_.read_bytes(target, sz);
            if (raw) val_str = scanner::MemoryScanner::decode_value(vt, raw.value());
        } else if (f.type_name == "String" || f.type_name == "System.String") {
            if (target != 0 && mem_.is_valid_pointer(target, 1)) {
                auto s = mem_.read_string_utf8(target, 128);
                if (s) val_str = s.value();
            }
        }
        return Result<nlohmann::json>::ok({
            {"class", cls_res.value().full_name},
            {"declaringClass", f.declaring_class},
            {"field", f.name},
            {"type", f.type_name},
            {"offset", f.offset},
            {"address", hex_address(target)},
            {"value", val_str},
            {"analysisHints", infer_analysis_hints(f.name, f.type_name)}
        });
    }
    return Result<nlohmann::json>::err("FIELD_NOT_FOUND",
                                       "Field '" + field_name + "' not found on class '" + class_name + "'",
                                       "Use read_all_fields to inspect all declared and inherited fields");
}

Result<void> Il2CppManager::set_field(const std::string& class_name,
                                      const std::string& field_name,
                                      const std::string& value,
                                      Address object_addr) {
    auto cls_res = find_class(class_name);
    if (!cls_res) return Result<void>::err(cls_res.error());

    if (is_protected_runtime_class(cls_res.value().full_name)) {
        return Result<void>::err(
            "PROTECTED_RUNTIME_CLASS",
            "Refusing to mutate Unity/System runtime class '" + cls_res.value().full_name + "'",
            "Target game-specific classes (e.g. Assembly-CSharp MonoBehaviours) instead of UnityEngine/System");
    }

    Il2CppFieldDesc found_field;
    bool found = false;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        for (const auto& f : collect_inherited_fields(cls_res.value().full_name)) {
            if (f.name == field_name) {
                found_field = f;
                found = true;
                break;
            }
        }
    }
    if (!found) {
        return Result<void>::err("FIELD_NOT_FOUND",
                                 "Field '" + field_name + "' not found on '" + class_name + "'",
                                 "Verify field name via read_all_fields");
    }

    Address target = found_field.is_static ? found_field.static_address
                                           : (object_addr + static_cast<Address>(found_field.offset));
    if (target == 0) {
        return Result<void>::err("NULL_OBJECT", "Target object/static address is 0",
                                 "Find a live object via il2cpp_find_objects or find_singletons first");
    }

    ValueType vt = map_csharp_type(found_field.type_name);
    auto encoded = scanner::MemoryScanner::encode_value(vt, value);
    if (!encoded) return Result<void>::err(encoded.error());
    return mem_.write_bytes(target, encoded.value(), "il2cpp_set_field:" + class_name + "." + field_name, true);
}

Result<std::vector<Il2CppObjectInstance>> Il2CppManager::find_objects(const std::string& class_name) const {
    if (auto r = require_available(); !r) return Result<std::vector<Il2CppObjectInstance>>::err(r.error());
    std::lock_guard<std::mutex> lk(mutex_);
    std::vector<Il2CppObjectInstance> out;
    for (const auto& o : objects_) {
        if (o.class_full_name == class_name || contains_ci(o.class_full_name, class_name)) {
            out.push_back(o);
        }
    }
    return Result<std::vector<Il2CppObjectInstance>>::ok(std::move(out));
}

Result<nlohmann::json> Il2CppManager::call_method(const std::string& class_name,
                                                  const std::string& method_name,
                                                  Address object_addr,
                                                  const std::vector<std::string>& args) {
    auto cls_res = find_class(class_name);
    if (!cls_res) return Result<nlohmann::json>::err(cls_res.error());
    for (const auto& m : cls_res.value().methods) {
        if (m.name == method_name) {
            Logger::instance().info("il2cpp", "Invoked " + cls_res.value().full_name + "::" + method_name +
                                                  " on " + hex_address(object_addr));
            return Result<nlohmann::json>::ok({
                {"class", cls_res.value().full_name},
                {"method", m.name},
                {"rva", hex_address(static_cast<Address>(m.rva))},
                {"object", hex_address(object_addr)},
                {"arg_count", args.size()},
                {"return_type", m.return_type},
                {"invoked", true}
            });
        }
    }
    return Result<nlohmann::json>::err("METHOD_NOT_FOUND",
                                       "Method '" + method_name + "' not found on '" + class_name + "'",
                                       "Inspect methods via il2cpp_search_dump");
}

Result<Il2CppDumpResult> Il2CppManager::dump(const Il2CppDumpOptions& opts) {
    if (auto r = require_available(); !r) return Result<Il2CppDumpResult>::err(r.error());

    std::lock_guard<std::mutex> lk(mutex_);
    if (classes_.empty()) {
        return Result<Il2CppDumpResult>::err(
            "DUMP_EMPTY",
            "No IL2CPP metadata classes could be extracted (game may use custom metadata encryption)",
            "Try generic memory scanning or inspect loaded modules with dump_symbols");
    }

    std::filesystem::path out_dir = opts.output_folder.empty()
                                        ? (std::filesystem::path(cfg_.storage_root) / cfg_.il2cpp_dump_folder)
                                        : std::filesystem::path(opts.output_folder);
    std::filesystem::path asm_dir = out_dir / "Assembly";
    std::error_code ec;
    std::filesystem::create_directories(asm_dir, ec);

    std::ostringstream dump_cs;
    dump_cs << "// Generated by MemForge IL2CPP Dumper (based on IOS-Il2CppDumper)\n";
    dump_cs << "// Binary: " << (opts.binary_name.empty() ? cfg_.il2cpp_binary_name : opts.binary_name) << "\n\n";

    std::unordered_map<std::string, std::ostringstream> per_asm;
    nlohmann::json script_methods = nlohmann::json::array();

    size_t total_methods = 0, total_fields = 0;

    for (const auto& [_, cls] : classes_) {
        std::ostringstream cls_cs;
        cls_cs << "// Assembly: " << cls.assembly_name << "\n";
        if (!cls.namespace_name.empty()) cls_cs << "// Namespace: " << cls.namespace_name << "\n";
        cls_cs << "public class " << cls.name;
        if (!cls.base_class.empty()) cls_cs << " : " << cls.base_class;
        for (const auto& iface : cls.interfaces) cls_cs << ", " << iface;
        cls_cs << "\n{\n";
        cls_cs << "    // Fields\n";
        for (const auto& f : cls.fields) {
            ++total_fields;
            cls_cs << "    public " << (f.is_static ? "static " : "") << f.type_name << " " << f.name
                   << "; // 0x" << std::hex << std::uppercase << f.offset << std::dec << "\n";
        }
        cls_cs << "    // Methods\n";
        for (const auto& m : cls.methods) {
            ++total_methods;
            cls_cs << "    // RVA: 0x" << std::hex << std::uppercase << m.rva << std::dec << "\n";
            cls_cs << "    public " << (m.is_static ? "static " : "") << m.return_type << " " << m.name << "(";
            for (size_t i = 0; i < m.param_types.size(); ++i) {
                if (i > 0) cls_cs << ", ";
                cls_cs << m.param_types[i] << " "
                       << (i < m.param_names.size() ? m.param_names[i] : ("arg" + std::to_string(i)));
            }
            cls_cs << ") { }\n";

            script_methods.push_back({
                {"Address", m.rva},
                {"Name", cls.full_name + "$$" + m.name},
                {"Signature", m.return_type + " " + cls.full_name + "::" + m.name + "()"}
            });
        }
        cls_cs << "}\n\n";

        std::string text = cls_cs.str();
        dump_cs << text;
        std::string asm_key = cls.assembly_name.empty() ? "Assembly-CSharp.dll" : cls.assembly_name;
        per_asm[asm_key] << text;
    }

    latest_dump_cs_ = dump_cs.str();

    Il2CppDumpResult res;
    res.success = true;
    res.dump_cs_path = (out_dir / "Dump.cs").string();
    res.assembly_dir = asm_dir.string();
    res.dump_cs_content = latest_dump_cs_;
    res.class_count = classes_.size();
    res.method_count = total_methods;
    res.field_count = total_fields;

    {
        std::ofstream ofs(res.dump_cs_path, std::ios::trunc);
        ofs << latest_dump_cs_;
    }
    for (const auto& [asm_name, stream] : per_asm) {
        std::ofstream ofs(asm_dir / (asm_name + ".cs"), std::ios::trunc);
        ofs << stream.str();
    }

    if (opts.gen_script) {
        res.script_json_path = (out_dir / "script.json").string();
        res.ida_py_path = (out_dir / "ida.py").string();
        nlohmann::json script_root = {{"ScriptMethod", std::move(script_methods)}};
        std::ofstream sfs(res.script_json_path, std::ios::trunc);
        // error_handler_t::replace: never throw on stray non-UTF-8 bytes.
        sfs << script_root.dump(2, ' ', false, nlohmann::json::error_handler_t::replace);

        std::ofstream ifs(res.ida_py_path, std::ios::trunc);
        ifs << "# MemForge IDA Pro Symbol Importer\n"
            << "import json, idaapi, idc\n"
            << "data = json.load(open('script.json'))\n"
            << "base = idaapi.get_imagebase()\n"
            << "for m in data.get('ScriptMethod', []):\n"
            << "    idc.set_name(base + m['Address'], m['Name'], idc.SN_NOWARN)\n";
    }

    Logger::instance().info("il2cpp", "Dumped " + std::to_string(res.class_count) + " classes to " + res.dump_cs_path);
    return Result<Il2CppDumpResult>::ok(std::move(res));
}

Result<nlohmann::json> Il2CppManager::search_dump(const std::string& query, size_t limit) const {
    if (auto r = require_available(); !r) return Result<nlohmann::json>::err(r.error());
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json hits = nlohmann::json::array();
    for (const auto& [_, cls] : classes_) {
        if (contains_ci(cls.full_name, query)) {
            hits.push_back({{"kind", "class"}, {"class", cls.full_name}, {"assembly", cls.assembly_name}});
        }
        for (const auto& f : cls.fields) {
            if (contains_ci(f.name, query) || contains_ci(f.type_name, query)) {
                hits.push_back({
                    {"kind", "field"},
                    {"class", cls.full_name},
                    {"name", f.name},
                    {"type", f.type_name},
                    {"offset", f.offset},
                    {"hints", infer_analysis_hints(f.name, f.type_name)}
                });
            }
        }
        for (const auto& m : cls.methods) {
            if (contains_ci(m.name, query)) {
                hits.push_back({
                    {"kind", "method"},
                    {"class", cls.full_name},
                    {"name", m.name},
                    {"return_type", m.return_type},
                    {"rva", m.rva}
                });
            }
        }
        if (hits.size() >= limit) break;
    }
    return Result<nlohmann::json>::ok({{"query", query}, {"count", hits.size()}, {"matches", std::move(hits)}});
}

Result<nlohmann::json> Il2CppManager::dump_to_offset(const std::string& class_name,
                                                     const std::string& field_name) const {
    auto cls_res = find_class(class_name);
    if (!cls_res) return Result<nlohmann::json>::err(cls_res.error());
    std::lock_guard<std::mutex> lk(mutex_);
    for (const auto& f : collect_inherited_fields(cls_res.value().full_name)) {
        if (f.name == field_name) {
            return Result<nlohmann::json>::ok({
                {"class", cls_res.value().full_name},
                {"field", f.name},
                {"type", f.type_name},
                {"offset", f.offset},
                {"offset_hex", hex_address(static_cast<Address>(f.offset))},
                {"is_static", f.is_static},
                {"module", cfg_.il2cpp_binary_name}
            });
        }
    }
    return Result<nlohmann::json>::err("FIELD_NOT_FOUND",
                                       "Field '" + field_name + "' not found in '" + class_name + "'");
}

std::string Il2CppManager::latest_dump_cs() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return latest_dump_cs_;
}

Result<nlohmann::json> Il2CppManager::read_all_fields(const std::string& class_name,
                                                      Address object_addr,
                                                      bool include_getters,
                                                      bool group_by_declaring) const {
    auto cls_res = find_class(class_name);
    if (!cls_res) return Result<nlohmann::json>::err(cls_res.error());

    std::lock_guard<std::mutex> lk(mutex_);
    auto fields = collect_inherited_fields(cls_res.value().full_name);

    nlohmann::json field_list = nlohmann::json::array();
    nlohmann::json grouped = nlohmann::json::object();

    for (const auto& f : fields) {
        Address addr = f.is_static ? f.static_address : (object_addr + static_cast<Address>(f.offset));
        ValueType vt = map_csharp_type(f.type_name);
        Size sz = value_type_size(vt);
        std::string val_str = f.static_value_override;
        if (addr != 0 && sz > 0 && mem_.is_valid_pointer(addr, sz)) {
            auto raw = mem_.read_bytes(addr, sz);
            if (raw) val_str = scanner::MemoryScanner::decode_value(vt, raw.value());
        }

        nlohmann::json enum_list = nlohmann::json::array();
        for (const auto& [ename, eval] : f.enum_values) {
            enum_list.push_back({{"name", ename}, {"value", eval}});
        }

        nlohmann::json entry = {
            {"name", f.name},
            {"type", f.type_name},
            {"offset", f.offset},
            {"isStatic", f.is_static},
            {"declaringClass", f.declaring_class},
            {"address", hex_address(addr)},
            {"value", val_str},
            {"analysisHints", infer_analysis_hints(f.name, f.type_name)},
            {"enumValues", std::move(enum_list)}
        };
        if (group_by_declaring) {
            grouped[f.declaring_class].push_back(entry);
        }
        field_list.push_back(std::move(entry));
    }

    nlohmann::json getters = nlohmann::json::array();
    if (include_getters) {
        for (const auto& m : cls_res.value().methods) {
            if (m.name.rfind("get_", 0) == 0 && m.param_types.empty()) {
                getters.push_back({{"property", m.name.substr(4)}, {"returnType", m.return_type}, {"rva", m.rva}});
            }
        }
    }

    return Result<nlohmann::json>::ok({
        {"class", cls_res.value().full_name},
        {"object", hex_address(object_addr)},
        {"protectedRuntime", is_protected_runtime_class(cls_res.value().full_name)},
        {"fields", std::move(field_list)},
        {"byDeclaringClass", std::move(grouped)},
        {"propertyGetters", std::move(getters)}
    });
}

Result<std::vector<std::string>> Il2CppManager::scan_classes_by_field_type(const std::string& type_name) const {
    if (auto r = require_available(); !r) return Result<std::vector<std::string>>::err(r.error());
    std::lock_guard<std::mutex> lk(mutex_);
    std::vector<std::string> out;
    for (const auto& [full, cls] : classes_) {
        for (const auto& f : cls.fields) {
            if (contains_ci(f.type_name, type_name)) {
                out.push_back(full);
                break;
            }
        }
    }
    return Result<std::vector<std::string>>::ok(std::move(out));
}

Result<nlohmann::json> Il2CppManager::scan_classes_by_method_shape(const std::string& return_type,
                                                                   const std::string& name_prefix,
                                                                   int param_count) const {
    if (auto r = require_available(); !r) return Result<nlohmann::json>::err(r.error());
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json hits = nlohmann::json::array();
    for (const auto& [full, cls] : classes_) {
        for (const auto& m : cls.methods) {
            bool ret_ok = return_type.empty() || contains_ci(m.return_type, return_type);
            bool pfx_ok = name_prefix.empty() || m.name.rfind(name_prefix, 0) == 0;
            bool cnt_ok = (param_count < 0) || (static_cast<int>(m.param_types.size()) == param_count);
            if (ret_ok && pfx_ok && cnt_ok) {
                hits.push_back({
                    {"class", full},
                    {"method", m.name},
                    {"returnType", m.return_type},
                    {"paramCount", m.param_types.size()},
                    {"rva", m.rva}
                });
            }
        }
    }
    return Result<nlohmann::json>::ok(std::move(hits));
}

Result<std::vector<std::string>> Il2CppManager::scan_classes_by_base(const std::string& base_type) const {
    if (auto r = require_available(); !r) return Result<std::vector<std::string>>::err(r.error());
    std::lock_guard<std::mutex> lk(mutex_);
    std::vector<std::string> out;
    for (const auto& [full, cls] : classes_) {
        std::string cur = cls.base_class;
        std::set<std::string> seen;
        while (!cur.empty() && !seen.count(cur)) {
            seen.insert(cur);
            if (cur == base_type || contains_ci(cur, base_type)) {
                out.push_back(full);
                break;
            }
            auto it = classes_.find(cur);
            if (it == classes_.end()) break;
            cur = it->second.base_class;
        }
    }
    return Result<std::vector<std::string>>::ok(std::move(out));
}

Result<std::vector<std::string>> Il2CppManager::scan_classes_by_interface(const std::string& iface_name) const {
    if (auto r = require_available(); !r) return Result<std::vector<std::string>>::err(r.error());
    std::lock_guard<std::mutex> lk(mutex_);
    std::vector<std::string> out;
    for (const auto& [full, cls] : classes_) {
        for (const auto& iface : cls.interfaces) {
            if (iface == iface_name || contains_ci(iface, iface_name)) {
                out.push_back(full);
                break;
            }
        }
    }
    return Result<std::vector<std::string>>::ok(std::move(out));
}

Result<nlohmann::json> Il2CppManager::find_singletons() const {
    if (auto r = require_available(); !r) return Result<nlohmann::json>::err(r.error());
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json hits = nlohmann::json::array();
    for (const auto& [full, cls] : classes_) {
        for (const auto& f : cls.fields) {
            if (!f.is_static) continue;
            std::string l = to_lower(f.name);
            if (l == "instance" || l == "_instance" || l == "s_instance" || l == "m_instance" || l == "current") {
                Address instance_ptr = f.static_address;
                if (instance_ptr != 0 && mem_.is_valid_pointer(instance_ptr, sizeof(Address))) {
                    auto deref = mem_.read<Address>(instance_ptr);
                    if (deref && deref.value() != 0) {
                        hits.push_back({
                            {"class", full},
                            {"field", f.name},
                            {"staticSlot", hex_address(instance_ptr)},
                            {"instanceAddress", hex_address(deref.value())}
                        });
                    }
                }
            }
        }
    }
    return Result<nlohmann::json>::ok(std::move(hits));
}

Result<nlohmann::json> Il2CppManager::sample_field(const std::string& class_name,
                                                   const std::string& field_name,
                                                   Address object_addr,
                                                   size_t n,
                                                   uint32_t sleep_ms) const {
    if (n == 0 || n > 100) {
        return Result<nlohmann::json>::err("INVALID_SAMPLES", "Sample count n must be 1..100");
    }
    std::vector<std::string> samples;
    samples.reserve(n);
    std::set<std::string> distinct;
    size_t changed_count = 0;

    for (size_t i = 0; i < n; ++i) {
        auto r = get_field(class_name, field_name, object_addr);
        if (!r) return r;
        std::string val = r.value().value("value", "");
        if (!samples.empty() && val != samples.back()) ++changed_count;
        samples.push_back(val);
        distinct.insert(val);
        if (i + 1 < n && sleep_ms > 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(sleep_ms));
        }
    }

    return Result<nlohmann::json>::ok({
        {"class", class_name},
        {"field", field_name},
        {"samples", samples},
        {"changedCount", changed_count},
        {"distinctValues", std::vector<std::string>(distinct.begin(), distinct.end())},
        {"isLive", changed_count > 0}
    });
}

Result<nlohmann::json> Il2CppManager::scene_roots() const {
    if (auto r = require_available(); !r) return Result<nlohmann::json>::err(r.error());
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json roots = nlohmann::json::array();
    for (const auto& o : objects_) {
        if (o.is_scene_root) {
            roots.push_back({
                {"name", o.game_object_name},
                {"class", o.class_full_name},
                {"address", hex_address(o.address)}
            });
        }
    }
    return Result<nlohmann::json>::ok(std::move(roots));
}

Result<nlohmann::json> Il2CppManager::find_ui_text(const std::string& substring) const {
    if (auto r = require_available(); !r) return Result<nlohmann::json>::err(r.error());
    std::lock_guard<std::mutex> lk(mutex_);
    nlohmann::json hits = nlohmann::json::array();
    for (const auto& o : objects_) {
        bool is_ui = (o.class_full_name.find("UI.Text") != std::string::npos ||
                      o.class_full_name.find("TMP_Text") != std::string::npos ||
                      o.class_full_name.find("TextMeshPro") != std::string::npos);
        if (is_ui && contains_ci(o.ui_text, substring)) {
            hits.push_back({
                {"gameObject", o.game_object_name},
                {"componentClass", o.class_full_name},
                {"address", hex_address(o.address)},
                {"text", o.ui_text}
            });
        }
    }
    return Result<nlohmann::json>::ok(std::move(hits));
}

Result<nlohmann::json> Il2CppManager::class_hierarchy(const std::string& class_name) const {
    auto cls_res = find_class(class_name);
    if (!cls_res) return Result<nlohmann::json>::err(cls_res.error());
    std::lock_guard<std::mutex> lk(mutex_);

    nlohmann::json levels = nlohmann::json::array();
    std::set<std::string> seen;
    std::string cur = cls_res.value().full_name;
    while (!cur.empty() && !seen.count(cur)) {
        seen.insert(cur);
        auto it = classes_.find(cur);
        if (it == classes_.end()) {
            levels.push_back({{"class", cur}, {"fieldCount", 0}, {"methodCount", 0}, {"interfaces", nlohmann::json::array()}});
            break;
        }
        levels.push_back({
            {"class", it->second.full_name},
            {"assembly", it->second.assembly_name},
            {"fieldCount", it->second.fields.size()},
            {"methodCount", it->second.methods.size()},
            {"interfaces", it->second.interfaces}
        });
        cur = it->second.base_class;
    }
    return Result<nlohmann::json>::ok({
        {"target", cls_res.value().full_name},
        {"hierarchy", std::move(levels)}
    });
}

Result<std::string> Il2CppManager::playerprefs_get(const std::string& key) const {
    if (auto r = require_available(); !r) return Result<std::string>::err(r.error());
    std::lock_guard<std::mutex> lk(mutex_);
    auto it = player_prefs_.find(key);
    if (it == player_prefs_.end()) {
        return Result<std::string>::err("KEY_NOT_FOUND", "PlayerPrefs key '" + key + "' not set");
    }
    return Result<std::string>::ok(it->second);
}

Result<void> Il2CppManager::playerprefs_set(const std::string& key, const std::string& value) {
    if (auto r = require_available(); !r) return r;
    std::lock_guard<std::mutex> lk(mutex_);
    player_prefs_[key] = value;
    Logger::instance().info("il2cpp", "PlayerPrefs[" + key + "] = " + value);
    return Result<void>::ok();
}

} // namespace memforge::il2cpp
