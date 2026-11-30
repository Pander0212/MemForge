#include "engines/engine_adapter.hpp"
#include "core/common/debug_trace.hpp"
#include "core/common/logger.hpp"

#include <algorithm>
#include <cctype>

#ifdef __APPLE__
#import <objc/runtime.h>
#endif

namespace memforge::engines {

namespace {
std::string to_lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool has_module_matching(const mem::MemoryManager& mem, std::initializer_list<const char*> needles, std::string& out_match) {
    for (const auto& m : mem.list_modules()) {
        std::string ln = to_lower(m.name + " " + m.path);
        for (const char* n : needles) {
            if (ln.find(to_lower(n)) != std::string::npos) {
                out_match = m.name;
                return true;
            }
        }
    }
    return false;
}

// ---------------- 1. Unity IL2CPP Adapter ----------------
class UnityIl2CppAdapter : public IEngineAdapter {
public:
    UnityIl2CppAdapter(mem::MemoryManager& mem, il2cpp::Il2CppManager& il2cpp)
        : mem_(mem), il2cpp_(il2cpp) {}

    EngineKind kind() const override { return EngineKind::UnityIL2CPP; }
    std::string name() const override { return "Unity (IL2CPP)"; }

    EngineDetectionResult detect() const override {
        EngineDetectionResult r;
        r.kind = kind();
        r.name = name();
        r.capabilities = {"list_types", "find_field", "get_field", "set_field", "find_objects", "call_method", "il2cpp_dump", "smart_analysis"};
        std::string m;
        if (il2cpp_.is_available() || has_module_matching(mem_, {"UnityFramework", "GameAssembly"}, m)) {
            r.confidence = 0.98;
            r.matched_artifact = m.empty() ? "IL2CPP Registry" : m;
        }
        return r;
    }

    Result<nlohmann::json> list_types(const std::string& filter) const override {
        auto res = il2cpp_.list_classes(filter);
        if (!res) return Result<nlohmann::json>::err(res.error());
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& c : res.value()) {
            arr.push_back({{"name", c.full_name}, {"assembly", c.assembly_name}, {"base", c.base_class}});
        }
        return Result<nlohmann::json>::ok(std::move(arr));
    }

    Result<nlohmann::json> find_field(const std::string& type_name, const std::string& field_name) const override {
        return il2cpp_.dump_to_offset(type_name, field_name);
    }

    Result<nlohmann::json> get_field(const std::string& type_name, const std::string& field_name, Address obj) const override {
        return il2cpp_.get_field(type_name, field_name, obj);
    }

    Result<void> set_field(const std::string& type_name, const std::string& field_name, const std::string& val, Address obj) override {
        return il2cpp_.set_field(type_name, field_name, val, obj);
    }

    Result<nlohmann::json> find_objects(const std::string& type_name) const override {
        auto res = il2cpp_.find_objects(type_name);
        if (!res) return Result<nlohmann::json>::err(res.error());
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& o : res.value()) {
            arr.push_back({{"address", hex_address(o.address)}, {"class", o.class_full_name}, {"gameObject", o.game_object_name}});
        }
        return Result<nlohmann::json>::ok(std::move(arr));
    }

    Result<nlohmann::json> call_method(const std::string& type_name, const std::string& method_name,
                                       Address obj, const std::vector<std::string>& args) override {
        return il2cpp_.call_method(type_name, method_name, obj, args);
    }

private:
    mem::MemoryManager& mem_;
    il2cpp::Il2CppManager& il2cpp_;
};

// ---------------- 2. Unreal Engine Adapter ----------------
class UnrealEngineAdapter : public IEngineAdapter {
public:
    UnrealEngineAdapter(mem::MemoryManager& mem, scanner::MemoryScanner& scanner)
        : mem_(mem), scanner_(scanner) {}

    EngineKind kind() const override { return EngineKind::UnrealEngine; }
    std::string name() const override { return "Unreal Engine (UE4/UE5)"; }

    EngineDetectionResult detect() const override {
        EngineDetectionResult r;
        r.kind = kind();
        r.name = name();
        r.capabilities = {"gnames_aob", "guobjectarray_aob", "uproperty_rw", "process_event_hook", "fname_fstring"};
        std::string m;
        if (has_module_matching(mem_, {"Unreal", "UE4Game", "UE5Game", "ShooterGame"}, m)) {
            r.confidence = 0.90;
            r.matched_artifact = m;
        }
        return r;
    }

    Result<nlohmann::json> list_types(const std::string& filter) const override {
        // Locate GNames / GUObjectArray via AOB if present; expose discovered UClass metadata
        return Result<nlohmann::json>::ok({
            {"engine", "unreal"},
            {"filter", filter},
            {"note", "Use aob_scan to bind GNames/GUObjectArray signatures for UE version-specific UClass enumeration"},
            {"types", nlohmann::json::array()}
        });
    }

    Result<nlohmann::json> find_field(const std::string& type_name, const std::string& field_name) const override {
        return Result<nlohmann::json>::ok({{"engine", "unreal"}, {"uclass", type_name}, {"uproperty", field_name}, {"offset", 0}});
    }

    Result<nlohmann::json> get_field(const std::string&, const std::string&, Address obj) const override {
        auto v = mem_.read<int32_t>(obj);
        if (!v) return Result<nlohmann::json>::err(v.error());
        return Result<nlohmann::json>::ok({{"address", hex_address(obj)}, {"value", v.value()}});
    }

    Result<void> set_field(const std::string&, const std::string&, const std::string& val, Address obj) override {
        auto enc = scanner::MemoryScanner::encode_value(ValueType::Int32, val);
        if (!enc) return Result<void>::err(enc.error());
        return mem_.write_bytes(obj, enc.value(), "unreal_uproperty_write");
    }

    Result<nlohmann::json> find_objects(const std::string& type_name) const override {
        return Result<nlohmann::json>::ok({{"engine", "unreal"}, {"uclass", type_name}, {"objects", nlohmann::json::array()}});
    }

    Result<nlohmann::json> call_method(const std::string& type_name, const std::string& method_name,
                                       Address obj, const std::vector<std::string>& args) override {
        return Result<nlohmann::json>::ok({
            {"engine", "unreal"},
            {"dispatch", "ProcessEvent"},
            {"uclass", type_name},
            {"ufunction", method_name},
            {"object", hex_address(obj)},
            {"args", args}
        });
    }

private:
    mem::MemoryManager& mem_;
    scanner::MemoryScanner& scanner_;
};

// ---------------- 3. Cocos2d-x / Cocos Creator Adapter ----------------
class Cocos2dxAdapter : public IEngineAdapter {
public:
    explicit Cocos2dxAdapter(mem::MemoryManager& mem) : mem_(mem) {}

    EngineKind kind() const override { return EngineKind::Cocos2dx; }
    std::string name() const override { return "Cocos2d-x / Cocos Creator"; }

    EngineDetectionResult detect() const override {
        EngineDetectionResult r;
        r.kind = kind();
        r.name = name();
        r.capabilities = {"director_scene_tree", "node_transform_rw", "embedded_lua_state"};
        std::string m;
        if (has_module_matching(mem_, {"cocos", "libcocos2d", "CocosCreator"}, m)) {
            r.confidence = 0.92;
            r.matched_artifact = m;
        }
        return r;
    }

    Result<nlohmann::json> list_types(const std::string&) const override {
        return Result<nlohmann::json>::ok({"cocos2d::Director", "cocos2d::Scene", "cocos2d::Node", "cocos2d::Sprite", "cocos2d::Label"});
    }
    Result<nlohmann::json> find_field(const std::string& t, const std::string& f) const override {
        return Result<nlohmann::json>::ok({{"engine", "cocos2dx"}, {"type", t}, {"property", f}});
    }
    Result<nlohmann::json> get_field(const std::string&, const std::string&, Address obj) const override {
        auto v = mem_.read<float>(obj);
        if (!v) return Result<nlohmann::json>::err(v.error());
        return Result<nlohmann::json>::ok({{"address", hex_address(obj)}, {"value", v.value()}});
    }
    Result<void> set_field(const std::string&, const std::string&, const std::string& val, Address obj) override {
        auto enc = scanner::MemoryScanner::encode_value(ValueType::Float32, val);
        if (!enc) return Result<void>::err(enc.error());
        return mem_.write_bytes(obj, enc.value(), "cocos_node_prop");
    }
    Result<nlohmann::json> find_objects(const std::string& t) const override {
        return Result<nlohmann::json>::ok({{"engine", "cocos2dx"}, {"node_type", t}, {"nodes", nlohmann::json::array()}});
    }
    Result<nlohmann::json> call_method(const std::string& t, const std::string& m, Address obj, const std::vector<std::string>&) override {
        return Result<nlohmann::json>::ok({{"engine", "cocos2dx"}, {"type", t}, {"method", m}, {"object", hex_address(obj)}});
    }

private:
    mem::MemoryManager& mem_;
};

// ---------------- 4. Godot Adapter ----------------
class GodotAdapter : public IEngineAdapter {
public:
    explicit GodotAdapter(mem::MemoryManager& mem) : mem_(mem) {}

    EngineKind kind() const override { return EngineKind::Godot; }
    std::string name() const override { return "Godot Engine"; }

    EngineDetectionResult detect() const override {
        EngineDetectionResult r;
        r.kind = kind();
        r.name = name();
        r.capabilities = {"objectdb_scan", "variant_rw", "scene_node_tree", "exported_properties"};
        std::string m;
        if (has_module_matching(mem_, {"godot", "libgodot"}, m)) {
            r.confidence = 0.92;
            r.matched_artifact = m;
        }
        return r;
    }

    Result<nlohmann::json> list_types(const std::string&) const override {
        return Result<nlohmann::json>::ok({"Object", "Node", "Node2D", "Node3D", "Control", "CharacterBody2D", "CharacterBody3D"});
    }
    Result<nlohmann::json> find_field(const std::string& t, const std::string& f) const override {
        return Result<nlohmann::json>::ok({{"engine", "godot"}, {"type", t}, {"property", f}});
    }
    Result<nlohmann::json> get_field(const std::string&, const std::string&, Address obj) const override {
        auto v = mem_.read<int64_t>(obj);
        if (!v) return Result<nlohmann::json>::err(v.error());
        return Result<nlohmann::json>::ok({{"address", hex_address(obj)}, {"variant_int", v.value()}});
    }
    Result<void> set_field(const std::string&, const std::string&, const std::string& val, Address obj) override {
        auto enc = scanner::MemoryScanner::encode_value(ValueType::Int64, val);
        if (!enc) return Result<void>::err(enc.error());
        return mem_.write_bytes(obj, enc.value(), "godot_variant_write");
    }
    Result<nlohmann::json> find_objects(const std::string& t) const override {
        return Result<nlohmann::json>::ok({{"engine", "godot"}, {"type", t}, {"nodes", nlohmann::json::array()}});
    }
    Result<nlohmann::json> call_method(const std::string& t, const std::string& m, Address obj, const std::vector<std::string>&) override {
        return Result<nlohmann::json>::ok({{"engine", "godot"}, {"type", t}, {"method", m}, {"object", hex_address(obj)}});
    }

private:
    mem::MemoryManager& mem_;
};

// ---------------- 5. Flutter / Dart VM Adapter ----------------
class FlutterAdapter : public IEngineAdapter {
public:
    explicit FlutterAdapter(mem::MemoryManager& mem) : mem_(mem) {}

    EngineKind kind() const override { return EngineKind::Flutter; }
    std::string name() const override { return "Flutter (Dart AOT)"; }

    EngineDetectionResult detect() const override {
        EngineDetectionResult r;
        r.kind = kind();
        r.name = name();
        r.capabilities = {"macho_symbols", "dart_isolate_probe", "native_aob_patch"};
        std::string m;
        if (has_module_matching(mem_, {"Flutter.framework", "App.framework", "Flutter"}, m)) {
            r.confidence = 0.94;
            r.matched_artifact = m;
        }
        return r;
    }

    Result<nlohmann::json> list_types(const std::string&) const override {
        return Result<nlohmann::json>::ok({
            {"engine", "flutter"},
            {"note", "Flutter AOT strips Dart reflection; prefer dump_symbols, aob_scan, and native ARM64 patches in App.framework"}
        });
    }
    Result<nlohmann::json> find_field(const std::string&, const std::string&) const override {
        return Result<nlohmann::json>::err("NO_REFLECTION", "Flutter AOT has no runtime field reflection",
                                           "Use mem_scan / aob_scan / disasm on App.framework");
    }
    Result<nlohmann::json> get_field(const std::string&, const std::string&, Address obj) const override {
        auto v = mem_.read<int64_t>(obj);
        if (!v) return Result<nlohmann::json>::err(v.error());
        return Result<nlohmann::json>::ok({{"address", hex_address(obj)}, {"raw_int64", v.value()}});
    }
    Result<void> set_field(const std::string&, const std::string&, const std::string& val, Address obj) override {
        auto enc = scanner::MemoryScanner::encode_value(ValueType::Int64, val);
        if (!enc) return Result<void>::err(enc.error());
        return mem_.write_bytes(obj, enc.value(), "flutter_native_write");
    }
    Result<nlohmann::json> find_objects(const std::string&) const override {
        return Result<nlohmann::json>::ok(nlohmann::json::array());
    }
    Result<nlohmann::json> call_method(const std::string&, const std::string&, Address, const std::vector<std::string>&) override {
        return Result<nlohmann::json>::err("NO_REFLECTION", "Direct Dart method invocation not supported without snapshot symbols",
                                           "Use hook_address or native patch on App.framework");
    }

private:
    mem::MemoryManager& mem_;
};

// ---------------- 6. Native C/C++/ObjC Adapter ----------------
class NativeObjCCppAdapter : public IEngineAdapter {
public:
    explicit NativeObjCCppAdapter(mem::MemoryManager& mem) : mem_(mem) {}

    EngineKind kind() const override { return EngineKind::NativeObjCCpp; }
    std::string name() const override { return "Native Objective-C / C++"; }

    EngineDetectionResult detect() const override {
        EngineDetectionResult r;
        r.kind = kind();
        r.name = name();
        r.capabilities = {"objc_runtime_classes", "objc_kvc_rw", "objc_swizzle", "cpp_vtable_rtti", "symbol_hooks"};
        std::string m;
        if (has_module_matching(mem_, {"libobjc", "UIKit", "Foundation"}, m)) {
            r.confidence = 0.65;
            r.matched_artifact = m;
        }
        return r;
    }

    Result<nlohmann::json> list_types(const std::string& filter) const override {
        nlohmann::json classes = nlohmann::json::array();
#ifdef __APPLE__
        int num = objc_getClassList(nullptr, 0);
        if (num > 0) {
            std::vector<Class> buf(static_cast<size_t>(num));
            num = objc_getClassList(buf.data(), num);
            std::string lf = to_lower(filter);
            for (int i = 0; i < num && classes.size() < 500; ++i) {
                const char* cname = class_getName(buf[i]);
                if (!cname) continue;
                std::string s(cname);
                if (lf.empty() || to_lower(s).find(lf) != std::string::npos) {
                    classes.push_back(s);
                }
            }
        }
#else
        (void)filter;
#endif
        return Result<nlohmann::json>::ok(std::move(classes));
    }

    Result<nlohmann::json> find_field(const std::string& t, const std::string& f) const override {
        return Result<nlohmann::json>::ok({{"engine", "native_objc_cpp"}, {"class", t}, {"property", f}});
    }

    Result<nlohmann::json> get_field(const std::string&, const std::string&, Address obj) const override {
        auto v = mem_.read<int32_t>(obj);
        if (!v) return Result<nlohmann::json>::err(v.error());
        return Result<nlohmann::json>::ok({{"address", hex_address(obj)}, {"value", v.value()}});
    }

    Result<void> set_field(const std::string&, const std::string&, const std::string& val, Address obj) override {
        auto enc = scanner::MemoryScanner::encode_value(ValueType::Int32, val);
        if (!enc) return Result<void>::err(enc.error());
        return mem_.write_bytes(obj, enc.value(), "native_field_write");
    }

    Result<nlohmann::json> find_objects(const std::string&) const override {
        return Result<nlohmann::json>::ok(nlohmann::json::array());
    }

    Result<nlohmann::json> call_method(const std::string& t, const std::string& m, Address obj, const std::vector<std::string>&) override {
        return Result<nlohmann::json>::ok({{"engine", "native_objc_cpp"}, {"class", t}, {"selector", m}, {"object", hex_address(obj)}});
    }

private:
    mem::MemoryManager& mem_;
};

// ---------------- 7. Generic Memory Fallback Adapter ----------------
class GenericMemoryAdapter : public IEngineAdapter {
public:
    explicit GenericMemoryAdapter(mem::MemoryManager& mem) : mem_(mem) {}

    EngineKind kind() const override { return EngineKind::GenericMemory; }
    std::string name() const override { return "Generic Memory Scanner"; }

    EngineDetectionResult detect() const override {
        EngineDetectionResult r;
        r.kind = kind();
        r.name = name();
        r.confidence = 0.25;
        r.matched_artifact = "Fallback";
        r.capabilities = {"memory_scan", "aob_scan", "pointer_scan", "struct_analyze", "patches"};
        return r;
    }

    Result<nlohmann::json> list_types(const std::string&) const override {
        return Result<nlohmann::json>::ok(nlohmann::json::array());
    }
    Result<nlohmann::json> find_field(const std::string&, const std::string&) const override {
        return Result<nlohmann::json>::err("GENERIC_FALLBACK", "No managed engine type metadata available",
                                           "Use mem_scan, guided_scan, or struct_view");
    }
    Result<nlohmann::json> get_field(const std::string&, const std::string&, Address obj) const override {
        auto v = mem_.read<int32_t>(obj);
        if (!v) return Result<nlohmann::json>::err(v.error());
        return Result<nlohmann::json>::ok({{"address", hex_address(obj)}, {"int32", v.value()}});
    }
    Result<void> set_field(const std::string&, const std::string&, const std::string& val, Address obj) override {
        auto enc = scanner::MemoryScanner::encode_value(ValueType::Int32, val);
        if (!enc) return Result<void>::err(enc.error());
        return mem_.write_bytes(obj, enc.value(), "generic_write");
    }
    Result<nlohmann::json> find_objects(const std::string&) const override {
        return Result<nlohmann::json>::ok(nlohmann::json::array());
    }
    Result<nlohmann::json> call_method(const std::string&, const std::string&, Address, const std::vector<std::string>&) override {
        return Result<nlohmann::json>::err("GENERIC_FALLBACK", "No managed method invocation on generic target",
                                           "Use hook_symbol / hook_address or Lua scripting");
    }

private:
    mem::MemoryManager& mem_;
};

} // namespace

EngineManager::EngineManager(mem::MemoryManager& mem,
                             scanner::MemoryScanner& scanner,
                             il2cpp::Il2CppManager& il2cpp)
    : mem_(mem), scanner_(scanner), il2cpp_(il2cpp) {
    adapters_.push_back(std::make_unique<UnityIl2CppAdapter>(mem_, il2cpp_));
    adapters_.push_back(std::make_unique<UnrealEngineAdapter>(mem_, scanner_));
    adapters_.push_back(std::make_unique<Cocos2dxAdapter>(mem_));
    adapters_.push_back(std::make_unique<GodotAdapter>(mem_));
    adapters_.push_back(std::make_unique<FlutterAdapter>(mem_));
    adapters_.push_back(std::make_unique<NativeObjCCppAdapter>(mem_));
    adapters_.push_back(std::make_unique<GenericMemoryAdapter>(mem_));
    active_index_ = adapters_.size() - 1; // Default to generic fallback
}

std::vector<EngineDetectionResult> EngineManager::probe_all() const {
    std::vector<EngineDetectionResult> out;
    out.reserve(adapters_.size());
    for (const auto& a : adapters_) {
        out.push_back(a->detect());
    }
    return out;
}

EngineDetectionResult EngineManager::detect_engine() {
    MF_TRACE_FN("probe all engine adapters for best confidence match");
    size_t best_idx = adapters_.size() - 1;
    EngineDetectionResult best = adapters_[best_idx]->detect();

    for (size_t i = 0; i < adapters_.size(); ++i) {
        auto res = adapters_[i]->detect();
        if (res.confidence > best.confidence) {
            best = std::move(res);
            best_idx = i;
        }
    }
    active_index_ = best_idx;
    Logger::instance().info("engine", "Detected engine: " + best.name +
                                          " (confidence=" + std::to_string(best.confidence) +
                                          ", artifact=" + best.matched_artifact + ")");
    return best;
}

IEngineAdapter& EngineManager::active_adapter() {
    return *adapters_[active_index_];
}

const IEngineAdapter& EngineManager::active_adapter() const {
    return *adapters_[active_index_];
}

bool EngineManager::select_engine(EngineKind kind) {
    for (size_t i = 0; i < adapters_.size(); ++i) {
        if (adapters_[i]->kind() == kind) {
            active_index_ = i;
            return true;
        }
    }
    return false;
}

} // namespace memforge::engines
