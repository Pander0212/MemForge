#ifdef __APPLE__

#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>
#include <dlfcn.h>
#include <mach/mach_time.h>

#include "core/common/debug_trace.hpp"
#include "core/common/logger.hpp"
#include "core/hook/hook_manager.hpp"
#include "core/il2cpp/il2cpp_thread_scope.hpp"

#include <atomic>
#include <cmath>

#if __has_include("third_party/titanox/libtitanox/libtitanox/libtitanox.h")
#import "third_party/titanox/libtitanox/libtitanox.h"
#define MEMFORGE_HAS_TITANOX 1
#endif

namespace memforge::hook {

namespace {

uint64_t (*orig_mach_absolute_time)(void) = nullptr;
CFTimeInterval (*orig_CACurrentMediaTime)(void) = nullptr;

using Il2CppResolveICallFn = void* (*)(const char*);
using UnitySetTimeScaleFn  = void (*)(float);
using UnityGetTimeScaleFn  = float (*)(void);

UnitySetTimeScaleFn g_unity_set_timescale = nullptr;
UnityGetTimeScaleFn g_unity_get_timescale = nullptr;
std::atomic<bool>   g_using_unity_timescale{false};
std::atomic<double> g_target_speed{1.0};

// Prevent double-scaling when CACurrentMediaTime internally calls mach_absolute_time.
thread_local int tl_time_hook_depth = 0;

/// 100% wait-free reader / seqlock piecewise-linear clock scaler.
///
/// Readers (hooked_mach_absolute_time / hooked_CACurrentMediaTime) NEVER take a
/// pthread_mutex or modify memory — they only read (anchor_raw, anchor_virt, mult)
/// optimistically. This eliminates pthread_mutex recursion inside mach_absolute_time,
/// CoreAudio RT-thread priority-inversion kills, and floating-point drift.
struct LockFreeClockScaler {
    std::atomic<uint64_t> seq{0}; // even = stable, odd = writer updating
    std::atomic_flag      writer_lock = ATOMIC_FLAG_INIT;
    bool                  initialized = false;
    double                anchor_raw  = 0.0;
    double                anchor_virt = 0.0;
    double                mult        = 1.0;

    void set_multiplier(double new_mult, double raw_now) noexcept {
        while (writer_lock.test_and_set(std::memory_order_acquire)) {}
        uint64_t s = seq.load(std::memory_order_relaxed);
        seq.store(s + 1, std::memory_order_release);

        if (!initialized) {
            initialized = true;
            anchor_raw  = raw_now;
            anchor_virt = raw_now;
        } else {
            double delta = raw_now - anchor_raw;
            if (delta < 0.0) delta = 0.0;
            anchor_virt = anchor_virt + delta * mult;
            anchor_raw  = raw_now;
        }
        mult = new_mult;

        seq.store(s + 2, std::memory_order_release);
        writer_lock.clear(std::memory_order_release);
    }

    double read_scaled(double raw_now) const noexcept {
        double a_raw = 0.0, a_virt = 0.0, m = 1.0;
        bool init = false;
        for (int tries = 0; tries < 8; ++tries) {
            uint64_t s1 = seq.load(std::memory_order_acquire);
            if (s1 & 1ULL) continue;
            init   = initialized;
            a_raw  = anchor_raw;
            a_virt = anchor_virt;
            m      = mult;
            uint64_t s2 = seq.load(std::memory_order_acquire);
            if (s1 == s2) break;
        }
        if (!init || m == 1.0) {
            return init ? (a_virt + (raw_now >= a_raw ? (raw_now - a_raw) : 0.0)) : raw_now;
        }
        double delta = raw_now - a_raw;
        if (delta < 0.0) delta = 0.0;
        return a_virt + delta * m;
    }
};

LockFreeClockScaler g_mach_scaler;
LockFreeClockScaler g_cac_scaler;

uint64_t hooked_mach_absolute_time(void) {
    uint64_t raw = orig_mach_absolute_time ? orig_mach_absolute_time() : 0;
    if (tl_time_hook_depth > 0 || g_using_unity_timescale.load(std::memory_order_relaxed)) {
        return raw;
    }
    ++tl_time_hook_depth;
    double scaled = g_mach_scaler.read_scaled(static_cast<double>(raw));
    --tl_time_hook_depth;
    return scaled > 0.0 ? static_cast<uint64_t>(scaled) : raw;
}

CFTimeInterval hooked_CACurrentMediaTime(void) {
    ++tl_time_hook_depth;
    CFTimeInterval raw = orig_CACurrentMediaTime ? orig_CACurrentMediaTime() : 0.0;
    --tl_time_hook_depth;
    if (tl_time_hook_depth > 0 || g_using_unity_timescale.load(std::memory_order_relaxed)) {
        return raw;
    }
    return static_cast<CFTimeInterval>(g_cac_scaler.read_scaled(static_cast<double>(raw)));
}

bool try_resolve_unity_timescale() {
    if (g_unity_set_timescale) return true;
    auto resolve_icall = reinterpret_cast<Il2CppResolveICallFn>(dlsym(RTLD_DEFAULT, "il2cpp_resolve_icall"));
    if (!resolve_icall) return false;
    void* set_fn = resolve_icall("UnityEngine.Time::set_timeScale(System.Single)");
    if (!set_fn) set_fn = resolve_icall("UnityEngine.Time::set_timeScale");
    if (!set_fn) return false;

    void* get_fn = resolve_icall("UnityEngine.Time::get_timeScale()");
    if (!get_fn) get_fn = resolve_icall("UnityEngine.Time::get_timeScale");

    g_unity_set_timescale = reinterpret_cast<UnitySetTimeScaleFn>(set_fn);
    g_unity_get_timescale = reinterpret_cast<UnityGetTimeScaleFn>(get_fn);
    return true;
}

void apply_unity_timescale_on_main(float scale) {
    void (^block)(void) = ^{
        if (!g_unity_set_timescale) return;
        memforge::il2cpp::Il2CppThreadScope scope;
        g_unity_set_timescale(scale);
    };
    if ([NSThread isMainThread]) {
        block();
    } else {
        dispatch_async(dispatch_get_main_queue(), block);
    }
}

void ensure_unity_timescale_watchdog() {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
        dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 300 * NSEC_PER_MSEC),
                                  300 * NSEC_PER_MSEC, 50 * NSEC_PER_MSEC);
        dispatch_source_set_event_handler(timer, ^{
            if (!g_using_unity_timescale.load(std::memory_order_relaxed) || !g_unity_set_timescale) return;
            double want = g_target_speed.load(std::memory_order_relaxed);
            if (std::fabs(want - 1.0) < 1e-4) return;
            memforge::il2cpp::Il2CppThreadScope scope;
            if (g_unity_get_timescale) {
                float cur = g_unity_get_timescale();
                if (std::fabs(static_cast<double>(cur) - want) > 0.02) {
                    g_unity_set_timescale(static_cast<float>(want));
                }
            } else {
                g_unity_set_timescale(static_cast<float>(want));
            }
        });
        dispatch_resume(timer);
        static dispatch_source_t s_keepAlive;
        s_keepAlive = timer;
    });
}

} // namespace

void poll_titanox_log_file() {
    static NSUInteger s_last_offset = 0;
    NSArray<NSString*>* dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    if (dirs.count == 0) return;
    NSString* path = [dirs.firstObject stringByAppendingPathComponent:@"TITANOX_LOGS.TXT"];
    NSFileHandle* fh = [NSFileHandle fileHandleForReadingAtPath:path];
    if (!fh) return;
    @try {
        [fh seekToFileOffset:s_last_offset];
        NSData* data = [fh readDataToEndOfFile];
        s_last_offset = [fh offsetInFile];
        if (data.length > 0) {
            NSString* text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
            for (NSString* line in [text componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
                if (line.length > 0) {
                    Logger::instance().ingest_external("titanox", line.UTF8String);
                }
            }
        }
    } @catch (NSException*) {}
    [fh closeFile];
}

void install_ios_titanox_backend(HookManager& mgr) {
    MF_TRACE_FN("resolve TitanoxHook class and wire breakpoint backend");
#ifdef MEMFORGE_HAS_TITANOX
    Class titanox_cls = NSClassFromString(@"TitanoxHook");
    if (titanox_cls) {
        mgr.set_breakpoint_backend(
            [titanox_cls](void* target, void* replacement) -> bool {
                return [titanox_cls addBreakpointAtAddress:target withHook:replacement] == YES;
            },
            [titanox_cls](void* target) -> bool {
                return [titanox_cls removeBreakpointAtAddress:target] == YES;
            });
        Logger::instance().info("titanox", "Wired TitanoxHook breakpoint backend into HookManager");
    }
#else
    (void)mgr;
#endif
}

Result<void> install_ios_speed_hack(HookManager& mgr) {
    MF_TRACE_FN("install crash-safe iOS speed changer");

    // 1. Prefer Unity's native Time.set_timeScale icall when running inside a Unity IL2CPP game:
    //    zero low-level clock hooks, zero audio/Metal interference, zero crash risk.
    if (try_resolve_unity_timescale()) {
        g_using_unity_timescale.store(true, std::memory_order_relaxed);
        ensure_unity_timescale_watchdog();
        Logger::instance().info("speedhack", "Using native UnityEngine.Time::set_timeScale speed backend");
        return Result<void>::ok();
    }

    // 2. Native / non-Unity fallback: pre-resolve genuine Apple clock functions first, then
    //    rebind ONLY app-bundle Mach-O images (never gettimeofday / pthread_cond_timedwait).
    if (!orig_mach_absolute_time) {
        orig_mach_absolute_time = reinterpret_cast<decltype(orig_mach_absolute_time)>(
            dlsym(RTLD_DEFAULT, "mach_absolute_time"));
    }
    if (!orig_CACurrentMediaTime) {
        orig_CACurrentMediaTime = reinterpret_cast<decltype(orig_CACurrentMediaTime)>(
            dlsym(RTLD_DEFAULT, "CACurrentMediaTime"));
    }

    if (orig_mach_absolute_time) {
        g_mach_scaler.set_multiplier(1.0, static_cast<double>(orig_mach_absolute_time()));
    }
    if (orig_CACurrentMediaTime) {
        g_cac_scaler.set_multiplier(1.0, static_cast<double>(orig_CACurrentMediaTime()));
    }

    auto r1 = orig_mach_absolute_time
                  ? mgr.hook_symbol("mach_absolute_time",
                                    reinterpret_cast<void*>(&hooked_mach_absolute_time),
                                    reinterpret_cast<void**>(&orig_mach_absolute_time))
                  : Result<uint64_t>::err("NO_SYM", "mach_absolute_time missing");
    auto r2 = orig_CACurrentMediaTime
                  ? mgr.hook_symbol("CACurrentMediaTime",
                                    reinterpret_cast<void*>(&hooked_CACurrentMediaTime),
                                    reinterpret_cast<void**>(&orig_CACurrentMediaTime))
                  : Result<uint64_t>::err("NO_SYM", "CACurrentMediaTime missing");

    if (!r1 && !r2) {
        return Result<void>::err("SPEEDHACK_INSTALL_FAILED", "Failed to hook iOS clock functions",
                                 "Ensure fishhook is linked");
    }
    Logger::instance().info("speedhack", "Installed lock-free mach_absolute_time + CACurrentMediaTime speed hooks");
    return Result<void>::ok();
}

void apply_ios_speed_multiplier(HookManager& mgr, double multiplier) {
    double clamped = std::max(0.1, std::min(50.0, multiplier));
    g_target_speed.store(clamped, std::memory_order_relaxed);
    mgr.set_speed_multiplier(clamped);

    // Re-check Unity icall in case UnityFramework finished loading after first call
    if (!g_using_unity_timescale.load(std::memory_order_relaxed) && try_resolve_unity_timescale()) {
        g_using_unity_timescale.store(true, std::memory_order_relaxed);
        ensure_unity_timescale_watchdog();
    }

    if (g_using_unity_timescale.load(std::memory_order_relaxed) && g_unity_set_timescale) {
        apply_unity_timescale_on_main(static_cast<float>(clamped));
        MF_TRACE("speedhack", "Applied Unity Time.timeScale=" + std::to_string(clamped));
        return;
    }

    if (orig_mach_absolute_time) {
        g_mach_scaler.set_multiplier(clamped, static_cast<double>(orig_mach_absolute_time()));
    }
    if (orig_CACurrentMediaTime) {
        ++tl_time_hook_depth;
        double now_cac = static_cast<double>(orig_CACurrentMediaTime());
        --tl_time_hook_depth;
        g_cac_scaler.set_multiplier(clamped, now_cac);
    }
    MF_TRACE("speedhack", "Applied lock-free clock speed multiplier=" + std::to_string(clamped));
}

} // namespace memforge::hook

#endif // __APPLE__
