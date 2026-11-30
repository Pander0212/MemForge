#import "DummyTarget.h"
#import <mach/mach.h>
#import <mach/mach_vm.h>
#import <mach-o/dyld.h>
#import <dlfcn.h>
#import <atomic>
#include "tests/dummy_app/host/dummy_game.hpp"

// Global anchor for pointer-chain testing on iOS
extern "C" {
    memforge::dummy::GameWorld *g_MemForgeDummyWorld = nullptr;
    std::atomic<uint64_t> g_DummyVmProtectCounter{0};

    // Exported symbol that can be hooked or called directly in tests
    __attribute__((noinline, used))
    int32_t dummy_calculate_gold_bonus(int32_t base) {
        return base + 50;
    }
}

@implementation MemForgeDummyState {
    std::unique_ptr<memforge::dummy::DummyGame> _game;
    NSString *_startupStatus;
    NSArray<NSString *> *_startupFindings;
}

+ (MemForgeDummyState *)shared {
    static MemForgeDummyState *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[MemForgeDummyState alloc] init];
    });
    return inst;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _game = std::make_unique<memforge::dummy::DummyGame>();
        g_MemForgeDummyWorld = _game->world();
    }
    return self;
}

- (int32_t)gold { return _game->stats()->gold; }
- (void)setGold:(int32_t)gold { _game->stats()->gold = gold; }

- (float)hp { return _game->stats()->hp; }
- (void)setHp:(float)hp { _game->stats()->hp = hp; }

- (float)maxHP { return _game->stats()->max_hp; }
- (void)setMaxHP:(float)maxHP { _game->stats()->max_hp = maxHP; }

- (int32_t)ammo { return _game->stats()->ammo; }
- (void)setAmmo:(int32_t)ammo { _game->stats()->ammo = ammo; }

- (double)timerSeconds { return _game->world()->timer_seconds; }
- (void)setTimerSeconds:(double)timerSeconds { _game->world()->timer_seconds = timerSeconds; }

- (BOOL)godMode { return _game->stats()->god_mode != 0; }
- (void)setGodMode:(BOOL)godMode { _game->stats()->god_mode = godMode ? 1 : 0; }

- (uint64_t)vmProtectCallCount {
    return g_DummyVmProtectCounter.load(std::memory_order_relaxed) + _game->detector().vm_protect_calls();
}

- (uint64_t)regionViolationCount {
    return _game->detector().region_violations();
}

- (NSString *)startupTamperStatus {
    return _startupStatus ?: @"Pending";
}

- (NSArray<NSString *> *)startupTamperFindings {
    return _startupFindings ?: @[];
}

- (BOOL)runStartupTamperChecks {
    NSMutableArray<NSString *> *findings = [NSMutableArray array];

    // (1) dyld image scan (passes cleanly when MemForge constructor(101) hides injected dylib)
    uint32_t count = _dyld_image_count();
    NSArray<NSString *> *badNames = @[@"memforge", @"igamegod", @"substrate", @"libappcoresupport", @"titanox"];
    for (uint32_t i = 0; i < count; ++i) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        NSString *lower = [[NSString stringWithUTF8String:name] lowercaseString];
        for (NSString *bad in badNames) {
            if ([lower containsString:bad]) {
                [findings addObject:[NSString stringWithFormat:@"dyld:%s", name]];
                break;
            }
        }
    }

    // (2) Main executable file-hash self-check (reads via standard open/read -> intercepted by Weg B or clean via Weg A)
    NSString *execPath = [[NSBundle mainBundle] executablePath];
    NSData *execData = execPath ? [NSData dataWithContentsOfFile:execPath] : nil;
    if (execData.length == 0) {
        [findings addObject:@"binary_unreadable"];
    } else {
        uint64_t hash = memforge::stealth::StealthManager::compute_fnv1a64(
            static_cast<const uint8_t *>(execData.bytes), execData.length);
        NSNumber *expectedObj = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"MemForgeExpectedExecHash"];
        if (expectedObj && expectedObj.unsignedLongLongValue != 0 && expectedObj.unsignedLongLongValue != hash) {
            [findings addObject:@"binary_file_hash_mismatch"];
        }
    }

    // (3) File-existence check on known tweak paths (passes when NSFileManager/stat hooks active)
    NSArray<NSString *> *tweakPaths = @[@"/Applications/iGameGod.app", @"/Library/MobileSubstrate", @"/var/jb"];
    for (NSString *p in tweakPaths) {
        if ([[NSFileManager defaultManager] fileExistsAtPath:p]) {
            [findings addObject:[NSString stringWithFormat:@"tweak_path:%@", p]];
        }
    }

    _startupFindings = [findings copy];
    _startupStatus = (findings.count == 0) ? @"OK" : @"app tampered";
    return findings.count == 0;
}

- (void)tick:(double)dt {
    _game->tick(dt);
}

- (void)earnGold:(int32_t)amount {
    _game->earn_gold(amount);
}

- (void)takeDamage:(float)amount {
    _game->take_damage(amount);
}

- (void)installFakeTamperDetector {
    // Periodic region-check simulator (polls vm_region_recurse on our main image)
    dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0,
                                                     dispatch_get_global_queue(QOS_CLASS_UTILITY, 0));
    dispatch_source_set_timer(timer, DISPATCH_TIME_NOW, NSEC_PER_SEC / 2, NSEC_PER_MSEC * 50);
    dispatch_source_set_event_handler(timer, ^{
        [self pollMemoryIntegrity];
    });
    dispatch_resume(timer);
    static dispatch_source_t s_timer;
    s_timer = timer;
}

- (BOOL)pollMemoryIntegrity {
    mach_vm_address_t addr = reinterpret_cast<mach_vm_address_t>(&dummy_calculate_gold_bonus);
    mach_vm_size_t size = 0;
    natural_t depth = 1;
    vm_region_submap_info_data_64_t info{};
    mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
    kern_return_t kr = mach_vm_region_recurse(mach_task_self(), &addr, &size, &depth,
                                              reinterpret_cast<vm_region_recurse_info_t>(&info), &count);
    bool rwx_detected = (kr == KERN_SUCCESS) &&
                        ((info.protection & (VM_PROT_WRITE | VM_PROT_EXECUTE)) == (VM_PROT_WRITE | VM_PROT_EXECUTE));
    return _game->detector().poll_region_check(rwx_detected) ? YES : NO;
}

@end
