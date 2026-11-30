#pragma once

#include "core/common/types.hpp"
#include "core/mem/memory_manager.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace memforge::hook {

enum class HookType {
    Symbol,      ///< fishhook / GOT symbol rebind
    Inline,      ///< address-based inline hook (Titanox StaticInlineHook)
    VMT,         ///< C++ Virtual Method Table swap
    ObjCSwizzle, ///< Objective-C runtime method swizzle
    Breakpoint   ///< Experimental ARM64 hardware breakpoint hook (max 6)
};

struct HookRecord {
    uint64_t    id = 0;
    HookType    type = HookType::Symbol;
    std::string target_name;
    Address     target_address = 0;
    size_t      vtable_index = 0;
    void*       replacement = nullptr;
    void*       original = nullptr;
    bool        active = false;
    // VMT backup storage
    void**      original_vtable = nullptr;
    std::vector<void*> cloned_vtable;
};

/// Unified hooking layer wrapping Titanox (on iOS) and clean-room VMT/GOT hooks (cross-platform),
/// plus SpeedHack time scaling and hard-enforced 6-slot Breakpoint Hook counter.
class HookManager {
public:
    static constexpr size_t kMaxBreakpointHooks = 6;

    explicit HookManager(mem::MemoryManager& mem);
    ~HookManager();

    /// Hook exported C/C++ symbol via fishhook / GOT rebinding.
    Result<uint64_t> hook_symbol(const std::string& symbol_name,
                                 void* replacement,
                                 void** out_original = nullptr,
                                 const std::string& library_name = "");

    /// Hook C++ virtual method on a specific object instance by vtable index.
    Result<uint64_t> hook_vtable(void* instance,
                                 size_t vtable_index,
                                 void* replacement,
                                 void** out_original = nullptr);

    /// Hook function at address (inline / static-inline via Titanox on iOS).
    Result<uint64_t> hook_address(Address address,
                                  void* replacement,
                                  void** out_original = nullptr);

    /// Register experimental hardware breakpoint hook (enforces max 6 active slots).
    Result<uint64_t> hook_breakpoint(Address address, void* replacement);

    /// Optional platform backend for hardware breakpoints (wired to TitanoxHook on iOS).
    void set_breakpoint_backend(std::function<bool(void*, void*)> add_fn,
                                std::function<bool(void*)> remove_fn);

    /// Swizzle an Objective-C selector (iOS runtime; returns graceful error on non-Apple host).
    Result<uint64_t> hook_objc_method(const std::string& class_name,
                                      const std::string& selector_name,
                                      void* replacement,
                                      void** out_original = nullptr);

    /// Remove any active hook by ID and restore original target / free breakpoint slot.
    Result<void> remove_hook(uint64_t id);
    void remove_all();

    std::vector<HookRecord> list_hooks() const;
    size_t active_breakpoint_count() const;

    // Speed-Hack controller (mach_absolute_time, CACurrentMediaTime, gettimeofday, CADisplayLink)
    Result<void> set_speed_multiplier(double multiplier);
    double speed_multiplier() const { return speed_multiplier_.load(std::memory_order_relaxed); }
    bool is_speed_hack_active() const { return speed_hack_installed_.load(std::memory_order_relaxed); }

    /// Helper used by time hooks to transform real elapsed delta by multiplier.
    int64_t scale_elapsed_ns(int64_t raw_now_ns);

private:
    mem::MemoryManager& mem_;
    mutable std::mutex mutex_;
    std::unordered_map<uint64_t, HookRecord> hooks_;
    uint64_t next_id_ = 1;
    size_t active_brk_count_ = 0;
    std::function<bool(void*, void*)> brk_add_fn_;
    std::function<bool(void*)>        brk_remove_fn_;

    std::atomic<double> speed_multiplier_{1.0};
    std::atomic<bool>   speed_hack_installed_{false};
    int64_t             speed_anchor_raw_ns_ = 0;
    int64_t             speed_anchor_virtual_ns_ = 0;
};

} // namespace memforge::hook
