#ifdef __APPLE__

#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>
#import <mach/mach_time.h>
#import <sys/time.h>

#include "core/hook/hook_manager.hpp"
#include "core/common/debug_trace.hpp"
#include "core/common/logger.hpp"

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

uint64_t hooked_mach_absolute_time(void) {
    uint64_t raw = orig_mach_absolute_time ? orig_mach_absolute_time() : 0;
    if (!g_speed_hook_mgr || !g_speed_hook_mgr->is_speed_hack_active()) return raw;
    return static_cast<uint64_t>(g_speed_hook_mgr->scale_elapsed_ns(static_cast<int64_t>(raw)));
}

CFTimeInterval hooked_CACurrentMediaTime(void) {
    CFTimeInterval raw = orig_CACurrentMediaTime ? orig_CACurrentMediaTime() : 0.0;
    if (!g_speed_hook_mgr || !g_speed_hook_mgr->is_speed_hack_active()) return raw;
    int64_t ns = static_cast<int64_t>(raw * 1e9);
    return static_cast<CFTimeInterval>(g_speed_hook_mgr->scale_elapsed_ns(ns)) / 1e9;
}

int hooked_gettimeofday(struct timeval* tv, void* tz) {
    int rc = orig_gettimeofday ? orig_gettimeofday(tv, tz) : -1;
    if (rc == 0 && tv && g_speed_hook_mgr && g_speed_hook_mgr->is_speed_hack_active()) {
        int64_t raw_ns = static_cast<int64_t>(tv->tv_sec) * 1000000000LL + static_cast<int64_t>(tv->tv_usec) * 1000LL;
        int64_t scaled = g_speed_hook_mgr->scale_elapsed_ns(raw_ns);
        tv->tv_sec = static_cast<time_t>(scaled / 1000000000LL);
        tv->tv_usec = static_cast<suseconds_t>((scaled % 1000000000LL) / 1000LL);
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
    MF_TRACE_FN("resolve TitanoxHook class and wire breakpoint backend");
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
    MF_TRACE_FN("hook mach_absolute_time / CACurrentMediaTime / gettimeofday");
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
