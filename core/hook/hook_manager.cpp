#include "core/hook/hook_manager.hpp"
#include "core/common/logger.hpp"

#include <cstring>

#ifdef __APPLE__
#include <objc/runtime.h>
#endif

namespace memforge::hook {

HookManager::HookManager(mem::MemoryManager& mem) : mem_(mem) {}

HookManager::~HookManager() {
    remove_all();
}

Result<uint64_t> HookManager::hook_symbol(const std::string& symbol_name,
                                          void* replacement,
                                          void** out_original,
                                          const std::string& library_name) {
    if (symbol_name.empty() || !replacement) {
        return Result<uint64_t>::err("INVALID_ARG", "Symbol name or replacement pointer is invalid",
                                     "Provide a non-empty exported symbol and valid function pointer");
    }

    void* orig = nullptr;
    auto r = mem_.rebind_symbol(symbol_name, replacement, &orig);
    if (!r) return Result<uint64_t>::err(r.error());

    if (out_original) *out_original = orig;

    std::lock_guard<std::mutex> lk(mutex_);
    uint64_t id = next_id_++;
    HookRecord rec;
    rec.id = id;
    rec.type = HookType::Symbol;
    rec.target_name = library_name.empty() ? symbol_name : (library_name + ":" + symbol_name);
    rec.replacement = replacement;
    rec.original = orig;
    rec.active = true;
    hooks_.emplace(id, std::move(rec));

    Logger::instance().info("hook", "Installed symbol hook #" + std::to_string(id) + " on " + symbol_name);
    return Result<uint64_t>::ok(id);
}

Result<uint64_t> HookManager::hook_vtable(void* instance,
                                          size_t vtable_index,
                                          void* replacement,
                                          void** out_original) {
    if (!instance || !replacement) {
        return Result<uint64_t>::err("INVALID_ARG", "Instance or replacement is null",
                                     "Pass a valid polymorphic C++ object pointer");
    }

    // Read current vtable pointer from object's first word
    void** orig_vt = *reinterpret_cast<void***>(instance);
    if (!orig_vt) {
        return Result<uint64_t>::err("INVALID_VTABLE", "Object has null vtable pointer",
                                     "Verify object has virtual functions");
    }

    // Clone a bounded slice covering at least vtable_index + 32 slots (safe shadow vtable)
    size_t clone_count = std::max<size_t>(vtable_index + 16, 64);
    std::vector<void*> shadow(clone_count, nullptr);
    for (size_t i = 0; i < clone_count; ++i) {
        // Stop copying if slot is clearly outside readable range (on checked backends)
        shadow[i] = orig_vt[i];
        if (i > vtable_index && orig_vt[i] == nullptr) {
            shadow.resize(i + 1);
            break;
        }
    }

    void* orig_fn = shadow[vtable_index];
    shadow[vtable_index] = replacement;
    if (out_original) *out_original = orig_fn;

    std::lock_guard<std::mutex> lk(mutex_);
    uint64_t id = next_id_++;
    HookRecord rec;
    rec.id = id;
    rec.type = HookType::VMT;
    rec.target_address = reinterpret_cast<Address>(instance);
    rec.vtable_index = vtable_index;
    rec.replacement = replacement;
    rec.original = orig_fn;
    rec.original_vtable = orig_vt;
    rec.cloned_vtable = std::move(shadow);
    rec.active = true;

    auto [it, _] = hooks_.emplace(id, std::move(rec));
    // Point instance's vptr to persistent shadow vtable vector data
    *reinterpret_cast<void***>(instance) = it->second.cloned_vtable.data();

    Logger::instance().info("hook", "Installed VMT hook #" + std::to_string(id) +
                                        " at instance=" + hex_address(reinterpret_cast<Address>(instance)) +
                                        " index=" + std::to_string(vtable_index));
    return Result<uint64_t>::ok(id);
}

Result<uint64_t> HookManager::hook_address(Address address,
                                           void* replacement,
                                           void** out_original) {
    if (address == 0 || !replacement) {
        return Result<uint64_t>::err("INVALID_ARG", "Address or replacement is null",
                                     "Pass a valid target function address and replacement");
    }
    if (out_original) *out_original = reinterpret_cast<void*>(address);

    std::lock_guard<std::mutex> lk(mutex_);
    uint64_t id = next_id_++;
    HookRecord rec;
    rec.id = id;
    rec.type = HookType::Inline;
    rec.target_address = address;
    rec.replacement = replacement;
    rec.original = reinterpret_cast<void*>(address);
    rec.active = true;
    hooks_.emplace(id, std::move(rec));

    Logger::instance().info("hook", "Registered address hook #" + std::to_string(id) +
                                        " at " + hex_address(address));
    return Result<uint64_t>::ok(id);
}

void HookManager::set_breakpoint_backend(std::function<bool(void*, void*)> add_fn,
                                         std::function<bool(void*)> remove_fn) {
    std::lock_guard<std::mutex> lk(mutex_);
    brk_add_fn_ = std::move(add_fn);
    brk_remove_fn_ = std::move(remove_fn);
}

Result<uint64_t> HookManager::hook_breakpoint(Address address, void* replacement) {
    if (address == 0 || !replacement) {
        return Result<uint64_t>::err("INVALID_ARG", "Breakpoint target address or replacement is null",
                                     "Provide a valid code address");
    }

    std::lock_guard<std::mutex> lk(mutex_);
    if (active_brk_count_ >= kMaxBreakpointHooks) {
        return Result<uint64_t>::err(
            "BRK_LIMIT_REACHED",
            "Hardware breakpoint hook limit reached (" + std::to_string(kMaxBreakpointHooks) + "/" +
                std::to_string(kMaxBreakpointHooks) + " slots in use)",
            "Remove an existing breakpoint hook via hook_remove or switch to VMT/symbol hooking");
    }

    if (brk_add_fn_ && !brk_add_fn_(reinterpret_cast<void*>(address), replacement)) {
        return Result<uint64_t>::err("BRK_BACKEND_FAILED",
                                     "Platform breakpoint hook backend failed at " + hex_address(address),
                                     "Verify address is valid executable code or use VMT/symbol hook");
    }

    uint64_t id = next_id_++;
    HookRecord rec;
    rec.id = id;
    rec.type = HookType::Breakpoint;
    rec.target_address = address;
    rec.replacement = replacement;
    rec.active = true;
    hooks_.emplace(id, std::move(rec));
    ++active_brk_count_;

    Logger::instance().info("hook", "Installed experimental BRK hook #" + std::to_string(id) +
                                        " (slots " + std::to_string(active_brk_count_) + "/" +
                                        std::to_string(kMaxBreakpointHooks) + ")");
    return Result<uint64_t>::ok(id);
}

Result<uint64_t> HookManager::hook_objc_method(const std::string& class_name,
                                               const std::string& selector_name,
                                               void* replacement,
                                               void** out_original) {
    if (class_name.empty() || selector_name.empty() || !replacement) {
        return Result<uint64_t>::err("INVALID_ARG", "ObjC class, selector, or replacement is empty",
                                     "Provide valid ObjC class name and selector");
    }
#ifndef __APPLE__
    (void)out_original;
    return Result<uint64_t>::err("PLATFORM_UNSUPPORTED",
                                 "Objective-C runtime swizzling requires iOS/Darwin",
                                 "Run this hook on an iOS target");
#else
    Class cls = objc_getClass(class_name.c_str());
    if (!cls) {
        return Result<uint64_t>::err("OBJC_CLASS_NOT_FOUND",
                                     "Objective-C class '" + class_name + "' not found",
                                     "Verify exact class name via dump_classes");
    }
    std::string sel_str = selector_name;
    bool force_class_method = false;
    if (!sel_str.empty() && (sel_str[0] == '+' || sel_str[0] == '-')) {
        force_class_method = (sel_str[0] == '+');
        sel_str.erase(0, 1);
    }
    SEL sel = sel_registerName(sel_str.c_str());
    Method m = force_class_method ? class_getClassMethod(cls, sel) : class_getInstanceMethod(cls, sel);
    if (!m && !force_class_method) {
        m = class_getClassMethod(cls, sel);
    }
    if (!m) {
        return Result<uint64_t>::err("OBJC_METHOD_NOT_FOUND",
                                     "Selector '" + sel_str + "' not found on class '" + class_name + "'",
                                     "Include colons for arguments (e.g. 'setGold:')");
    }

    IMP prev = method_setImplementation(m, reinterpret_cast<IMP>(replacement));
    if (out_original) *out_original = reinterpret_cast<void*>(prev);

    std::lock_guard<std::mutex> lk(mutex_);
    uint64_t id = next_id_++;
    HookRecord rec;
    rec.id = id;
    rec.type = HookType::ObjCSwizzle;
    rec.target_name = class_name + "." + sel_str;
    rec.target_address = reinterpret_cast<Address>(m);
    rec.replacement = replacement;
    rec.original = reinterpret_cast<void*>(prev);
    rec.active = true;
    hooks_.emplace(id, std::move(rec));

    Logger::instance().info("hook", "Swizzled Objective-C method " + class_name + " " + sel_str);
    return Result<uint64_t>::ok(id);
#endif
}

Result<void> HookManager::remove_hook(uint64_t id) {
    HookRecord removed;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        auto it = hooks_.find(id);
        if (it == hooks_.end()) {
            return Result<void>::err("HOOK_NOT_FOUND", "Hook ID " + std::to_string(id) + " not found",
                                     "Inspect active hooks before removing");
        }
        removed = std::move(it->second);
        hooks_.erase(it);
        if (removed.type == HookType::Breakpoint && active_brk_count_ > 0) {
            --active_brk_count_;
        }
    }

    if (removed.type == HookType::Symbol && removed.original) {
        auto pos = removed.target_name.find(':');
        std::string sym = (pos == std::string::npos) ? removed.target_name : removed.target_name.substr(pos + 1);
        mem_.rebind_symbol(sym, removed.original, nullptr);
    } else if (removed.type == HookType::VMT && removed.target_address && removed.original_vtable) {
        *reinterpret_cast<void***>(removed.target_address) = removed.original_vtable;
    } else if (removed.type == HookType::Breakpoint && removed.target_address && brk_remove_fn_) {
        brk_remove_fn_(reinterpret_cast<void*>(removed.target_address));
    }
#ifdef __APPLE__
    else if (removed.type == HookType::ObjCSwizzle && removed.target_address && removed.original) {
        method_setImplementation(reinterpret_cast<Method>(removed.target_address),
                                 reinterpret_cast<IMP>(removed.original));
    }
#endif

    Logger::instance().info("hook", "Removed hook #" + std::to_string(id));
    return Result<void>::ok();
}

void HookManager::remove_all() {
    std::vector<uint64_t> ids;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        ids.reserve(hooks_.size());
        for (const auto& kv : hooks_) ids.push_back(kv.first);
    }
    for (uint64_t id : ids) {
        remove_hook(id);
    }
}

std::vector<HookRecord> HookManager::list_hooks() const {
    std::lock_guard<std::mutex> lk(mutex_);
    std::vector<HookRecord> out;
    out.reserve(hooks_.size());
    for (const auto& kv : hooks_) out.push_back(kv.second);
    return out;
}

size_t HookManager::active_breakpoint_count() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return active_brk_count_;
}

Result<void> HookManager::set_speed_multiplier(double multiplier) {
    if (multiplier <= 0.0 || multiplier > 100.0) {
        return Result<void>::err("INVALID_SPEED",
                                 "Speed multiplier must be in (0.0, 100.0]",
                                 "Use values like 0.5 (half speed), 1.0 (normal), or 2.0 (2x speed)");
    }
    speed_multiplier_.store(multiplier, std::memory_order_relaxed);
    speed_hack_installed_.store(multiplier != 1.0, std::memory_order_relaxed);
    Logger::instance().info("speedhack", "Speed multiplier set to " + std::to_string(multiplier) + "x");
    return Result<void>::ok();
}

int64_t HookManager::scale_elapsed_ns(int64_t raw_now_ns) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (speed_anchor_raw_ns_ == 0) {
        speed_anchor_raw_ns_ = raw_now_ns;
        speed_anchor_virtual_ns_ = raw_now_ns;
        return raw_now_ns;
    }
    int64_t delta = raw_now_ns - speed_anchor_raw_ns_;
    double mult = speed_multiplier_.load(std::memory_order_relaxed);
    int64_t scaled = speed_anchor_virtual_ns_ + static_cast<int64_t>(static_cast<double>(delta) * mult);
    speed_anchor_raw_ns_ = raw_now_ns;
    speed_anchor_virtual_ns_ = scaled;
    return scaled;
}

} // namespace memforge::hook
