#ifdef __APPLE__

#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>
#import <mach/mach_time.h>
#import <sys/time.h>

#include "core/hook/hook_manager.hpp"
#include "core/common/logger.hpp"

#include <cmath>
#include <mutex>

#if __has_include("third_party/titanox/libtitanox/libtitanox/libtitanox.h")
#import "third_party/titanox/libtitanox/libtitanox/libtitanox.h"
#define MEMFORGE_HAS_TITANOX 1
#endif

namespace memforge::hook {

namespace {
HookManager* g_speed_hook_mgr = nullptr;

uint64_t (*orig_mach_absolute_time)(void) = nullptr;
CFTimeInterval (*orig_CACurrentMediaTime)(void) = nullptr;
int (*orig_gettimeofday)(struct timeval*, void*) = nullptr;

/// Per-clock-source monotonic time scaler. Each clock source (mach ticks, Quartz
/// seconds, wall-clock) has its OWN epoch and unit, so each needs its own anchor.
/// The previous code funnelled all three into one shared anchor in HookManager,
/// mixing e.g. wall-clock nanoseconds (~1.8e18) with raw mach ticks (~1e10); the
/// resulting virtual time jumped by astronomical amounts between calls and froze
/// the game. Keeping anchors per source — and always advancing at 1x while the
/// hack is off — yields a continuous, monotonic virtual clock in native units.
struct TimeScaler {
    std::mutex  m;
    bool        init = false;
    long double anchor_raw = 0.0L;
    long double anchor_virtual = 0.0L;

    long double scale(long double raw, double mult) {
        std::lock_guard<std::mutex> lk(m);
        if (!init) {
            init = true;
            anchor_raw = raw;
            anchor_virtual = raw;
            return raw;
        }
        long double delta = raw - anchor_raw;
        if (delta < 0.0L) delta = 0.0L; // never let the virtual clock run backwards
        long double virt = anchor_virtual + delta * static_cast<long double>(mult);
        anchor_raw = raw;
        anchor_virtual = virt;
        return virt;
    }
};

TimeScaler g_mach_scaler;
TimeScaler g_cac_scaler;
TimeScaler g_gtod_scaler;

inline double current_mult() {
    if (!g_speed_hook_mgr) return 1.0;
    return g_speed_hook_mgr->is_speed_hack_active() ? g_speed_hook_mgr->speed_multiplier() : 1.0;
}

uint64_t hooked_mach_absolute_time(void) {
    uint64_t raw = orig_mach_absolute_time ? orig_mach_absolute_time() : 0;
    if (!g_speed_hook_mgr) return raw;
    // Scaling raw ticks by a dimensionless multiplier is unit-correct (the
    // timebase ratio cancels), so no mach_timebase conversion is needed.
    return static_cast<uint64_t>(g_mach_scaler.scale(static_cast<long double>(raw), current_mult()));
}

CFTimeInterval hooked_CACurrentMediaTime(void) {
    CFTimeInterval raw = orig_CACurrentMediaTime ? orig_CACurrentMediaTime() : 0.0;
    if (!g_speed_hook_mgr) return raw;
    return static_cast<CFTimeInterval>(g_cac_scaler.scale(static_cast<long double>(raw), current_mult()));
}

int hooked_gettimeofday(struct timeval* tv, void* tz) {
    int rc = orig_gettimeofday ? orig_gettimeofday(tv, tz) : -1;
    if (rc == 0 && tv && g_speed_hook_mgr) {
        long double raw_ns = static_cast<long double>(tv->tv_sec) * 1000000000.0L +
                             static_cast<long double>(tv->tv_usec) * 1000.0L;
        long double scaled = g_gtod_scaler.scale(raw_ns, current_mult());
        tv->tv_sec  = static_cast<time_t>(scaled / 1000000000.0L);
        tv->tv_usec = static_cast<suseconds_t>(fmodl(scaled, 1000000000.0L) / 1000.0L);
    }
    return rc;
}
} // namespace

/// Redirects Titanox's Documents/TITANOX_LOGS.TXT tail into MemForge's Logger for MCP inspection.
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

/// Wires TitanoxHook's hardware breakpoint backend into HookManager when linked.
void install_ios_titanox_backend(HookManager& mgr) {
#ifdef MEMFORGE_HAS_TITANOX
    Class titanox_cls = NSClassFromString(@"TitanoxHook");
    if (titanox_cls) {
        mgr.set_breakpoint_backend(
            // Messages go through the runtime-resolved Class so there is no hard link-time
            // reference to _OBJC_CLASS_$_TitanoxHook (Titanox is optional and not linked into the dylib).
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

/// Installs iOS Speed-Hack hooks across mach_absolute_time, CACurrentMediaTime, and gettimeofday.
Result<void> install_ios_speed_hack(HookManager& mgr) {
    g_speed_hook_mgr = &mgr;
    auto r1 = mgr.hook_symbol("mach_absolute_time",
                              reinterpret_cast<void*>(&hooked_mach_absolute_time),
                              reinterpret_cast<void**>(&orig_mach_absolute_time));
    auto r2 = mgr.hook_symbol("CACurrentMediaTime",
                              reinterpret_cast<void*>(&hooked_CACurrentMediaTime),
                              reinterpret_cast<void**>(&orig_CACurrentMediaTime));
    auto r3 = mgr.hook_symbol("gettimeofday",
                              reinterpret_cast<void*>(&hooked_gettimeofday),
                              reinterpret_cast<void**>(&orig_gettimeofday));
    if (!r1 && !r2 && !r3) {
        return Result<void>::err("SPEEDHACK_INSTALL_FAILED", "Failed to hook any iOS time functions",
                                 "Ensure fishhook / Titanox is linked");
    }
    Logger::instance().info("speedhack", "iOS time hooks installed");
    return Result<void>::ok();
}

} // namespace memforge::hook

#endif // __APPLE__
