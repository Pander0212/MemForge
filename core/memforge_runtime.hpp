#pragma once

#include "core/common/config.hpp"
#include "core/common/logger.hpp"
#include "core/disasm/disasm_engine.hpp"
#include "core/hook/hook_manager.hpp"
#include "core/il2cpp/il2cpp_manager.hpp"
#include "core/mem/memory_backend.hpp"
#include "core/mem/memory_manager.hpp"
#include "core/stealth/stealth_manager.hpp"
#include "engines/engine_adapter.hpp"
#include "offsets/offset_manager.hpp"
#include "patcher/patch_manager.hpp"
#include "scanner/memory_scanner.hpp"
#include "scripting/lua_engine.hpp"

#include <functional>
#include <memory>
#include <string>

namespace memforge {

/// Top-level in-process runtime uniting all MemForge subsystems.
/// Owned as a singleton by the iOS dylib entrypoint or instantiated directly in unit tests.
class MemForgeRuntime {
public:
    MemForgeRuntime(std::shared_ptr<mem::IMemoryBackend> backend,
                    MemForgeConfig cfg = {},
                    std::shared_ptr<stealth::StealthManager> stealth_mgr = nullptr)
        : config_(std::move(cfg)),
          mem_(std::move(backend)),
          stealth_(stealth_mgr ? std::move(stealth_mgr) : std::make_shared<stealth::StealthManager>()),
          hooks_(mem_),
          disasm_(mem_),
          scanner_(mem_, config_),
          patcher_(mem_),
          offsets_(mem_, scanner_),
          il2cpp_(mem_, config_),
          engines_(mem_, scanner_, il2cpp_),
          lua_(config_, mem_, scanner_, patcher_, hooks_, il2cpp_) {
        offsets_.set_table_metadata(config_.bundle_id, config_.app_version);
    }

    MemForgeConfig& config() { return config_; }
    const MemForgeConfig& config() const { return config_; }

    mem::MemoryManager&      memory()  { return mem_; }
    stealth::StealthManager& stealth() { return *stealth_; }
    hook::HookManager&       hooks()   { return hooks_; }
    disasm::DisasmEngine&   disasm()  { return disasm_; }
    scanner::MemoryScanner& scanner() { return scanner_; }
    patcher::PatchManager&  patcher() { return patcher_; }
    offsets::OffsetManager& offsets() { return offsets_; }
    il2cpp::Il2CppManager&  il2cpp()  { return il2cpp_; }
    engines::EngineManager& engines() { return engines_; }
    scripting::LuaEngine&   lua()     { return lua_; }

    /// Optional platform screenshot/OCR provider (supplied by UIKit/Vision bridge on iOS).
    void set_screenshot_provider(std::function<std::string()> fn) { screenshot_fn_ = std::move(fn); }
    std::string capture_screenshot_base64() const { return screenshot_fn_ ? screenshot_fn_() : ""; }

    void set_ocr_provider(std::function<std::vector<std::pair<std::string, std::string>>()> fn) { ocr_fn_ = std::move(fn); }
    std::vector<std::pair<std::string, std::string>> run_ocr() const { return ocr_fn_ ? ocr_fn_() : std::vector<std::pair<std::string, std::string>>{}; }

private:
    MemForgeConfig                           config_;
    mem::MemoryManager                       mem_;
    std::shared_ptr<stealth::StealthManager> stealth_;
    hook::HookManager                        hooks_;
    disasm::DisasmEngine    disasm_;
    scanner::MemoryScanner  scanner_;
    patcher::PatchManager   patcher_;
    offsets::OffsetManager  offsets_;
    il2cpp::Il2CppManager   il2cpp_;
    engines::EngineManager  engines_;
    scripting::LuaEngine    lua_;

    std::function<std::string()> screenshot_fn_;
    std::function<std::vector<std::pair<std::string, std::string>>()> ocr_fn_;
};

} // namespace memforge
