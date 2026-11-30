#pragma once

#include "core/common/types.hpp"
#include "core/il2cpp/il2cpp_manager.hpp"
#include "core/mem/memory_manager.hpp"
#include "scanner/memory_scanner.hpp"

#include <nlohmann/json.hpp>
#include <memory>
#include <string>
#include <vector>

namespace memforge::engines {

enum class EngineKind {
    Unknown,
    UnityIL2CPP,
    UnrealEngine,
    Cocos2dx,
    Godot,
    Flutter,
    NativeObjCCpp,
    GenericMemory
};

inline std::string engine_kind_to_string(EngineKind k) {
    switch (k) {
        case EngineKind::UnityIL2CPP:   return "unity_il2cpp";
        case EngineKind::UnrealEngine:  return "unreal";
        case EngineKind::Cocos2dx:      return "cocos2dx";
        case EngineKind::Godot:         return "godot";
        case EngineKind::Flutter:       return "flutter";
        case EngineKind::NativeObjCCpp: return "native_objc_cpp";
        case EngineKind::GenericMemory: return "generic_memory";
        default:                        return "unknown";
    }
}

struct EngineDetectionResult {
    EngineKind               kind = EngineKind::GenericMemory;
    std::string              name;
    double                   confidence = 0.0;
    std::string              matched_artifact;
    std::vector<std::string> capabilities;
};

/// Common interface implemented by every game-engine adapter (Section 3g).
class IEngineAdapter {
public:
    virtual ~IEngineAdapter() = default;

    virtual EngineKind kind() const = 0;
    virtual std::string name() const = 0;
    virtual EngineDetectionResult detect() const = 0;

    virtual Result<nlohmann::json> list_types(const std::string& filter = "") const = 0;
    virtual Result<nlohmann::json> find_field(const std::string& type_name, const std::string& field_name) const = 0;
    virtual Result<nlohmann::json> get_field(const std::string& type_name, const std::string& field_name, Address obj) const = 0;
    virtual Result<void>           set_field(const std::string& type_name, const std::string& field_name, const std::string& val, Address obj) = 0;
    virtual Result<nlohmann::json> find_objects(const std::string& type_name) const = 0;
    virtual Result<nlohmann::json> call_method(const std::string& type_name, const std::string& method_name,
                                               Address obj, const std::vector<std::string>& args) = 0;
};

/// Auto-detects loaded game engine from frameworks/symbols and dispatches
/// unified engine_* MCP queries (falling back cleanly to generic memory scanner).
class EngineManager {
public:
    EngineManager(mem::MemoryManager& mem,
                  scanner::MemoryScanner& scanner,
                  il2cpp::Il2CppManager& il2cpp);

    EngineDetectionResult detect_engine();
    IEngineAdapter& active_adapter();
    const IEngineAdapter& active_adapter() const;
    std::vector<EngineDetectionResult> probe_all() const;

    /// Helper: force a specific adapter (useful for testing or manual override).
    bool select_engine(EngineKind kind);

private:
    mem::MemoryManager& mem_;
    scanner::MemoryScanner& scanner_;
    il2cpp::Il2CppManager& il2cpp_;
    std::vector<std::unique_ptr<IEngineAdapter>> adapters_;
    size_t active_index_ = 0;
};

} // namespace memforge::engines
