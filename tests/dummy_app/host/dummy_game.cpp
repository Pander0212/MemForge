#include "tests/dummy_app/host/dummy_game.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <vector>

namespace memforge::dummy {

namespace {
std::string to_lower_copy(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// --- IL2CPP-like runtime simulator (per-thread attach state) ---
thread_local bool tls_il2cpp_attached = false;
void* const kFakeDomain = reinterpret_cast<void*>(0xD0A1A1A1);
void* const kFakeThread = reinterpret_cast<void*>(0x7EAD7EAD);

void* fake_domain_get() { return kFakeDomain; }
void* fake_thread_current() { return tls_il2cpp_attached ? kFakeThread : nullptr; }
void* fake_thread_attach(void* domain) {
    if (domain != kFakeDomain) return nullptr;
    tls_il2cpp_attached = true;
    return kFakeThread;
}
void fake_thread_detach(void* /*thread*/) { tls_il2cpp_attached = false; }
void fake_class_init(void* /*klass*/) { /* no-op: class now "initialized" */ }
} // namespace

il2cpp::Il2CppRuntimeHooks FakeIl2CppRuntime::install() {
    il2cpp::Il2CppRuntimeHooks h;
    h.domain_get     = &fake_domain_get;
    h.thread_current = &fake_thread_current;
    h.thread_attach  = &fake_thread_attach;
    h.thread_detach  = &fake_thread_detach;
    h.class_init     = &fake_class_init;
    return il2cpp::set_runtime_hooks(h);
}

void FakeIl2CppRuntime::uninstall(const il2cpp::Il2CppRuntimeHooks& prev) {
    il2cpp::set_runtime_hooks(prev);
}

bool FakeIl2CppRuntime::current_thread_attached() { return tls_il2cpp_attached; }

int FakeIl2CppRuntime::fetch_fields_or_abort() {
    if (!tls_il2cpp_attached) {
        // Faithful to il2cpp: a metadata call from an unregistered thread aborts.
        std::fprintf(stderr, "[FakeIl2Cpp] FetchFields on non-attached thread -> abort()\n");
        std::abort();
    }
    return 4; // simulated field count
}

StartupTamperReport FakeTamperDetector::run_startup_checks(
    const std::vector<stealth::DyldImageEntry>& loaded_images,
    const std::string& main_binary_path,
    const std::vector<uint8_t>& on_disk_binary_bytes,
    uint64_t expected_binary_hash,
    const std::vector<std::string>& present_tweak_paths,
    const std::vector<uint8_t>& current_prologue,
    const std::vector<uint8_t>& expected_prologue,
    stealth::StealthManager* stealth_layer) {
    StartupTamperReport rep;

    // (1a) dyld image scan
    std::vector<stealth::DyldImageEntry> visible =
        stealth_layer ? stealth_layer->filter_dyld_images(loaded_images) : loaded_images;
    const char* flagged_libs[] = {"memforge", "igamegod", "substrate", "libappcoresupport", "titanox", "frida"};
    for (const auto& img : visible) {
        std::string low = to_lower_copy(img.name);
        for (const char* bad : flagged_libs) {
            if (low.find(bad) != std::string::npos) {
                rep.triggered_checks.push_back("dyld_injected_library:" + img.name);
                break;
            }
        }
    }

    // (1b) dladdr / dlsym symbol check for known tweak symbol
    const std::string probe_sym = "MemForgeInstallOverlayWindow";
    bool sym_masked = stealth_layer && stealth_layer->should_mask_symbol_lookup(probe_sym);
    if (!sym_masked) {
        // Without stealth masking, symbol resolves inside process
        rep.triggered_checks.push_back("dladdr_dlsym_tweak_symbol:" + probe_sym);
    }

    // (2) File integrity hash check on main executable
    if (!hash_check_neutralized_.load(std::memory_order_relaxed)) {
        std::vector<uint8_t> read_bytes = on_disk_binary_bytes;
        if (stealth_layer) {
            if (auto shadow = stealth_layer->intercept_file_read(main_binary_path)) {
                read_bytes = std::move(*shadow);
            }
        }
        uint64_t actual_hash = stealth::StealthManager::compute_fnv1a64(read_bytes.data(), read_bytes.size());
        if (actual_hash != expected_binary_hash) {
            rep.triggered_checks.push_back("binary_file_hash_mismatch");
        }
    }

    // (3) File existence checks (stat/access/NSFileManager) for tweak paths
    for (const auto& p : present_tweak_paths) {
        bool hidden = stealth_layer && stealth_layer->intercept_path_exists(p);
        if (!hidden) {
            rep.triggered_checks.push_back("tweak_path_exists:" + p);
        }
    }

    // (4) Function prologue byte check (detects inline patches vs GOT hooks)
    bool prologue_clean = (current_prologue == expected_prologue);
    if (stealth_layer) {
        stealth_layer->record_hook_prologue_check("_dummy_calc_reward", prologue_clean);
    }
    if (!prologue_clean) {
        rep.triggered_checks.push_back("function_prologue_modified");
    }

    if (!rep.triggered_checks.empty()) {
        rep.app_started_ok = false;
        rep.tamper_triggered = true;
        rep.status_banner = "app tampered";
    } else {
        rep.app_started_ok = true;
        rep.tamper_triggered = false;
        rep.status_banner = "OK";
    }
    return rep;
}

DummyGame::DummyGame()
    : stats_(std::make_unique<PlayerStats>()),
      weapon_(std::make_unique<DummyWeapon>()),
      mgr_(std::make_unique<PlayerManager>()),
      world_(std::make_unique<GameWorld>()),
      code_buf_(4096, 0x00) {
    mgr_->stats = stats_.get();
    mgr_->weapon = weapon_.get();
    world_->player_mgr = mgr_.get();

    // Populate simulated ARM64 code buffer:
    // 0x00: STP X29, X30, [SP, #-16]!  (FD 7B BF A9)
    // 0x04: MOV X29, SP                (FD 03 00 91)
    // 0x08: MOV W0, #100               (80 0C 80 52)
    // 0x0C: ADD W0, W0, W1             (00 00 01 0B)
    // 0x10: LDP X29, X30, [SP], #16    (FD 7B C1 A8)
    // 0x14: RET                        (C0 03 5F D6)
    const uint8_t sample_arm64[] = {
        0xFD, 0x7B, 0xBF, 0xA9,
        0xFD, 0x03, 0x00, 0x91,
        0x80, 0x0C, 0x80, 0x52,
        0x00, 0x00, 0x01, 0x0B,
        0xFD, 0x7B, 0xC1, 0xA8,
        0xC0, 0x03, 0x5F, 0xD6
    };
    std::memcpy(code_buf_.data(), sample_arm64, sizeof(sample_arm64));

    // Place a 128-byte ARM64 NOP cave at offset 0x200 (1F 20 03 D5 repeated)
    const uint8_t arm64_nop[4] = {0x1F, 0x20, 0x03, 0xD5};
    for (size_t off = 0x200; off < 0x280; off += 4) {
        std::memcpy(code_buf_.data() + off, arm64_nop, 4);
    }
}

DummyGame::~DummyGame() = default;

void DummyGame::tick(double dt_seconds) {
    world_->timer_seconds += dt_seconds;
}

void DummyGame::earn_gold(int32_t delta) {
    stats_->gold += delta;
}

void DummyGame::take_damage(float amount) {
    if (stats_->god_mode != 0) return;
    stats_->hp = std::max(0.0f, stats_->hp - amount);
}

void DummyGame::fire_weapon() {
    if (stats_->ammo > 0) {
        stats_->ammo -= 1;
    }
}

} // namespace memforge::dummy
