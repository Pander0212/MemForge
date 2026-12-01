#pragma once

#include <atomic>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "core/stealth/stealth_manager.hpp"
#include "core/il2cpp/il2cpp_thread_scope.hpp"

namespace memforge::dummy {

/// Minimal IL2CPP-like runtime that reproduces the real il2cpp contract used by
/// games such as Idle Miner Tycoon: a metadata/GC call (FetchFields, field
/// scan, ...) from a thread that was never registered with the il2cpp domain
/// calls abort() -> SIGABRT. Lets us exercise the "IL2CPP-artiger Pfad" and the
/// Il2CppThreadScope RAII guard on the host without a real device.
class FakeIl2CppRuntime {
public:
    /// Installs this runtime as the active il2cpp hook table used by
    /// Il2CppThreadScope. Returns the previous table (restore via uninstall()).
    static il2cpp::Il2CppRuntimeHooks install();
    static void uninstall(const il2cpp::Il2CppRuntimeHooks& prev);

    /// A worker-thread field fetch. Aborts (SIGABRT) when the calling thread is
    /// not attached to the domain, exactly like IL2CPP::Class::FetchFields.
    /// Returns a simulated field count on success.
    static int fetch_fields_or_abort();

    /// True if the *calling* thread is currently attached to the fake domain.
    static bool current_thread_attached();
};

/// Virtual C++ class used to test VMT hooking and invokers.
class DummyWeapon {
public:
    virtual ~DummyWeapon() = default;
    virtual int32_t get_damage() const { return base_damage_; }
    virtual float   get_fire_rate() const { return fire_rate_; }

    int32_t base_damage_ = 25;
    float   fire_rate_   = 1.5f;
};

/// Contiguous stats struct for testing Scanner, Group Scan, Struct Analyzer & find_related.
struct PlayerStats {
    int32_t gold = 500;
    int32_t gems = 10;
    float   hp = 100.0f;
    float   max_hp = 100.0f;
    int32_t ammo = 30;
    int32_t level = 1;
    float   pos_x = 12.5f;
    float   pos_y = 0.0f;
    float   pos_z = -4.25f;
    uint8_t god_mode = 0;
    uint8_t pad[3] = {0, 0, 0};
    char    player_name[32] = "MemForgeHero";
};

struct PlayerManager {
    uint32_t     magic = 0x504C5952; // 'PLYR'
    uint32_t     active_slot = 0;
    PlayerStats* stats = nullptr;
    DummyWeapon* weapon = nullptr;
};

struct GameWorld {
    uint32_t       version = 1;
    double         timer_seconds = 0.0;
    PlayerManager* player_mgr = nullptr;
};

struct StartupTamperReport {
    bool                     app_started_ok = true;
    bool                     tamper_triggered = false;
    std::string              status_banner = "OK"; // "OK" or "app tampered"
    std::vector<std::string> triggered_checks;
};

/// Simulates an offline game's Mach-API and Startup anti-tamper checks (Sections 3e & 3h):
/// - Counts intercepted vm_protect / vm_write calls and periodic region polls (3e)
/// - Runs startup dyld-image scan, binary file-hash check, tweak-path stat check,
///   dladdr lookup, and function-prologue check (3h)
class FakeTamperDetector {
public:
    FakeTamperDetector() = default;

    /// Called by intercepted/monitored protect path.
    void on_vm_protect_called() {
        if (!neutralized_.load(std::memory_order_relaxed)) {
            vm_protect_count_.fetch_add(1, std::memory_order_relaxed);
        }
    }

    void on_vm_write_called() {
        if (!neutralized_.load(std::memory_order_relaxed)) {
            vm_write_count_.fetch_add(1, std::memory_order_relaxed);
        }
    }

    /// Simulates periodic vm_region_recurse polling for RWX code pages.
    bool poll_region_check(bool any_code_page_writable) {
        if (neutralized_.load(std::memory_order_relaxed)) {
            return true; // Detector neutralized -> reports clean
        }
        if (any_code_page_writable) {
            region_violation_count_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        return true;
    }

    /// Runs the full simulated offline-game startup check suite (3h):
    /// dyld scan + main-binary hash + dladdr check + tweak-path stat + prologue check.
    StartupTamperReport run_startup_checks(
        const std::vector<stealth::DyldImageEntry>& loaded_images,
        const std::string& main_binary_path,
        const std::vector<uint8_t>& on_disk_binary_bytes,
        uint64_t expected_binary_hash,
        const std::vector<std::string>& present_tweak_paths,
        const std::vector<uint8_t>& current_prologue,
        const std::vector<uint8_t>& expected_prologue,
        stealth::StealthManager* stealth_layer = nullptr);

    /// Weg C target: neutralizes the startup binary-hash comparator.
    void neutralize_hash_check() { hash_check_neutralized_.store(true, std::memory_order_relaxed); }
    void restore_hash_check()    { hash_check_neutralized_.store(false, std::memory_order_relaxed); }

    /// Target function pointer that Method C (3e) can neutralize.
    void neutralize() { neutralized_.store(true, std::memory_order_relaxed); }
    void restore()    { neutralized_.store(false, std::memory_order_relaxed); }
    bool is_neutralized() const { return neutralized_.load(std::memory_order_relaxed); }

    uint64_t vm_protect_calls() const { return vm_protect_count_.load(std::memory_order_relaxed); }
    uint64_t vm_write_calls() const { return vm_write_count_.load(std::memory_order_relaxed); }
    uint64_t region_violations() const { return region_violation_count_.load(std::memory_order_relaxed); }

    void reset_counters() {
        vm_protect_count_.store(0);
        vm_write_count_.store(0);
        region_violation_count_.store(0);
    }

private:
    std::atomic<uint64_t> vm_protect_count_{0};
    std::atomic<uint64_t> vm_write_count_{0};
    std::atomic<uint64_t> region_violation_count_{0};
    std::atomic<bool>     neutralized_{false};
    std::atomic<bool>     hash_check_neutralized_{false};
};

/// Complete in-process dummy game instance with stable multi-level pointer chain,
/// simulated code buffer (for AOB / patch / code-cave tests), and FakeTamperDetector.
class DummyGame {
public:
    DummyGame();
    ~DummyGame();

    void tick(double dt_seconds);
    void earn_gold(int32_t delta);
    void take_damage(float amount);
    void fire_weapon();

    GameWorld*   world() { return world_.get(); }
    PlayerStats* stats() { return stats_.get(); }
    DummyWeapon* weapon() { return weapon_.get(); }
    FakeTamperDetector& detector() { return detector_; }

    /// Simulated executable code page containing ARM64 instructions + a NOP code cave.
    uint8_t* code_buffer() { return code_buf_.data(); }
    size_t   code_buffer_size() const { return code_buf_.size(); }

    /// Simulated GOT/lazy-pointer table slot pointing to target_fn_.
    using TargetFn = int32_t(*)(int32_t);
    TargetFn* got_slot() { return &got_fn_slot_; }
    int32_t   invoke_got(int32_t x) const { return got_fn_slot_(x); }

    static int32_t default_calc_reward(int32_t base) { return base * 2; }

private:
    std::unique_ptr<PlayerStats>   stats_;
    std::unique_ptr<DummyWeapon>   weapon_;
    std::unique_ptr<PlayerManager> mgr_;
    std::unique_ptr<GameWorld>     world_;
    FakeTamperDetector             detector_;
    std::vector<uint8_t>           code_buf_;
    TargetFn                       got_fn_slot_ = &DummyGame::default_calc_reward;
};

} // namespace memforge::dummy
