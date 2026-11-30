#ifdef __APPLE__

#import "bridge/MemForgeBridge.h"
#import <UIKit/UIKit.h>

#include "core/common/debug_trace.hpp"
#include "core/mem/darwin_mach_backend.hpp"
#include "core/memforge_runtime.hpp"
#include "mcp/mcp_server.hpp"

#include <memory>

namespace memforge::il2cpp {
void start_ios_il2cpp_background_init(Il2CppManager& mgr, const MemForgeConfig& cfg);
}
namespace memforge::hook {
void install_ios_titanox_backend(HookManager& mgr);
Result<void> install_ios_speed_hack(HookManager& mgr);
void poll_titanox_log_file();
}

// Never returns nil: stringWithUTF8String: yields nil for invalid UTF-8, which would crash
// when placed into collection literals.
static NSString *MFNS(const std::string& s) {
    NSString *r = [NSString stringWithUTF8String:s.c_str()];
    return r ?: @"";
}

// Forward declaration to Swift overlay installer (defined in ui/MemForgeOverlay.swift)
extern "C" void MemForgeInstallOverlayWindow(void) __attribute__((weak));

@implementation MemForgeBridge {
    std::unique_ptr<memforge::MemForgeRuntime> _runtime;
    std::unique_ptr<memforge::mcp::McpServer>  _mcp;
    BOOL _booted;
}

+ (MemForgeBridge *)shared {
    static MemForgeBridge *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[MemForgeBridge alloc] init];
    });
    return inst;
}

- (void)boot {
    if (_booted) return;
    _booted = YES;

    MF_TRACE_FN("MemForgeBridge boot: build runtime, hooks, IL2CPP, MCP, overlay");
    memforge::MemForgeConfig cfg;
    NSString *bid = [[NSBundle mainBundle] bundleIdentifier];
    NSString *ver = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
    NSArray<NSString *> *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *root = docs.count > 0
        ? [docs.firstObject stringByAppendingPathComponent:@"MemForge"]
        : @"/tmp/MemForge";

    cfg.bundle_id = bid ? bid.UTF8String : "com.unknown.app";
    cfg.app_version = ver ? ver.UTF8String : "1.0.0";
    cfg.storage_root = root.UTF8String;
    cfg.mcp_bind_host = "127.0.0.1";
    cfg.mcp_port = 8765;

    MF_TRACE("boot", std::string("config ready: bundle=") + cfg.bundle_id +
                         " ver=" + cfg.app_version + " storage=" + cfg.storage_root);

    auto backend = std::make_shared<memforge::mem::DarwinMachBackend>();
    std::shared_ptr<memforge::stealth::StealthManager> shared_stealth(
        &memforge::stealth::StealthManager::global_instance(), [](memforge::stealth::StealthManager*) {});
    _runtime = std::make_unique<memforge::MemForgeRuntime>(backend, cfg, shared_stealth);
    MF_TRACE("boot", "MemForgeRuntime constructed");

    // Connect UIKit screenshot & Lua platform hooks
    __weak decltype(self) weakSelf = self;
    _runtime->set_screenshot_provider([weakSelf]() -> std::string {
        __strong decltype(weakSelf) strongSelf = weakSelf;
        if (!strongSelf) return "";
        NSString *b64 = [strongSelf captureScreenshotPNGBase64];
        return b64 ? b64.UTF8String : "";
    });

    memforge::scripting::PlatformHooks ph;
    ph.capture_png_base64 = [weakSelf]() -> std::string {
        __strong decltype(weakSelf) strongSelf = weakSelf;
        NSString *b64 = [strongSelf captureScreenshotPNGBase64];
        return b64 ? b64.UTF8String : "";
    };
    ph.toast = [](const std::string& msg) {
        NSString *text = MFNS(msg);
        dispatch_async(dispatch_get_main_queue(), ^{
            [[NSNotificationCenter defaultCenter] postNotificationName:@"MemForgeToastNotification"
                                                                object:nil
                                                              userInfo:@{@"message": text ?: @""}];
        });
    };
    _runtime->lua().set_platform_hooks(std::move(ph));

    // Wire Titanox breakpoint backend, start IL2CPP background init (no-op if non-Unity), and detect engine
    MF_TRACE("boot", "wiring Titanox backend");
    memforge::hook::install_ios_titanox_backend(_runtime->hooks());
    MF_TRACE("boot", "starting IL2CPP background init");
    memforge::il2cpp::start_ios_il2cpp_background_init(_runtime->il2cpp(), _runtime->config());
    MF_TRACE("boot", "detecting engine");
    _runtime->engines().detect_engine();
    MF_TRACE("boot", std::string("engine detected: ") + _runtime->engines().active_adapter().name());

    // Start embedded in-process MCP server
    MF_TRACE("boot", "constructing MCP server");
    _mcp = std::make_unique<memforge::mcp::McpServer>(*_runtime);
    _mcp->set_write_confirmation_handler([](const std::string& tool, const nlohmann::json& args) -> bool {
        __block BOOL approved = NO;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        NSString *title = [NSString stringWithFormat:@"MemForge MCP Write: %s", tool.c_str()];
        NSString *body  = MFNS(args.dump(2));
        dispatch_async(dispatch_get_main_queue(), ^{
            UIWindowScene *scene = nil;
            for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
                if ([s isKindOfClass:[UIWindowScene class]] && s.activationState == UISceneActivationStateForegroundActive) {
                    scene = (UIWindowScene *)s;
                    break;
                }
            }
            UIViewController *rootVC = scene.windows.firstObject.rootViewController;
            while (rootVC.presentedViewController) rootVC = rootVC.presentedViewController;
            if (!rootVC) {
                dispatch_semaphore_signal(sem);
                return;
            }
            UIAlertController *alert = [UIAlertController alertControllerWithTitle:title
                                                                           message:body
                                                                    preferredStyle:UIAlertControllerStyleAlert];
            [alert addAction:[UIAlertAction actionWithTitle:@"Deny" style:UIAlertActionStyleCancel handler:^(UIAlertAction *) {
                approved = NO;
                dispatch_semaphore_signal(sem);
            }]];
            [alert addAction:[UIAlertAction actionWithTitle:@"Allow" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *) {
                approved = YES;
                dispatch_semaphore_signal(sem);
            }]];
            [rootVC presentViewController:alert animated:YES completion:nil];
        });
        dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC));
        return approved == YES;
    });
    _mcp->start();
    MF_TRACE("boot", std::string("MCP server started on port ") + std::to_string(_mcp->bound_port()));

    // Periodically harvest Titanox logs into MemForge ring-buffer
    dispatch_source_t logTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0,
                                                        dispatch_get_global_queue(QOS_CLASS_BACKGROUND, 0));
    dispatch_source_set_timer(logTimer, DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC, NSEC_PER_SEC / 2);
    dispatch_source_set_event_handler(logTimer, ^{
        memforge::hook::poll_titanox_log_file();
    });
    dispatch_resume(logTimer);
    static dispatch_source_t s_logTimer;
    s_logTimer = logTimer;

    // Present floating SwiftUI/UIKit overlay once UIApplication finishes launching
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        MF_TRACE("boot", std::string(MemForgeInstallOverlayWindow
                                          ? "installing floating overlay window"
                                          : "overlay installer unavailable (weak symbol null)"));
        if (MemForgeInstallOverlayWindow) {
            MemForgeInstallOverlayWindow();
        }
    });
    MF_TRACE("boot", "boot() returning; overlay install scheduled (+1.5s)");
}

- (NSString *)mcpEndpointURL {
    if (!_mcp) return @"";
    NSString *host = _runtime->config().mcp_allow_lan ? @"0.0.0.0" : @"127.0.0.1";
    return [NSString stringWithFormat:@"http://%@:%u/mcp", host, _mcp->bound_port()];
}

- (NSString *)mcpAuthToken {
    return _mcp ? MFNS(_mcp->auth_token()) : @"";
}

- (BOOL)isMcpRunning { return _mcp && _mcp->is_running(); }
- (BOOL)allowLAN { return _runtime && _runtime->config().mcp_allow_lan; }
- (void)setAllowLAN:(BOOL)allow {
    if (!_runtime || !_mcp) return;
    _runtime->config().mcp_allow_lan = (allow == YES);
    _mcp->stop();
    _mcp->start();
}

- (BOOL)requireWriteConfirmation { return _runtime && _runtime->config().mcp_require_write_confirmation; }
- (void)setRequireWriteConfirmation:(BOOL)require {
    if (_runtime) _runtime->config().mcp_require_write_confirmation = (require == YES);
}

- (NSString *)bundleIdentifier {
    return _runtime ? MFNS(_runtime->config().bundle_id) : @"";
}

- (NSString *)detectedEngineName {
    return _runtime ? MFNS(_runtime->engines().active_adapter().name()) : @"Unknown";
}

- (NSString *)activeWriteMethod {
    return _runtime ? MFNS(memforge::write_method_to_string(_runtime->memory().write_method())) : @"got";
}

- (void)setWriteMethod:(NSString *)method {
    if (!_runtime || !method) return;
    if (auto m = memforge::write_method_from_string(method.UTF8String)) {
        _runtime->memory().set_write_method(*m);
    }
}

- (BOOL)isStealthEnabled {
    return _runtime && _runtime->stealth().is_any_enabled();
}

- (void)setStealthEnabledAll:(BOOL)enabled {
    if (!_runtime) return;
    if (enabled) {
        _runtime->stealth().enable_methods({"all"});
    } else {
        _runtime->stealth().disable_all();
    }
    _runtime->offsets().active_table().stealth = _runtime->stealth().get_config();
}

- (double)speedMultiplier { return _runtime ? _runtime->hooks().speed_multiplier() : 1.0; }
- (void)setSpeedMultiplier:(double)multiplier {
    if (!_runtime) return;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        memforge::hook::install_ios_speed_hack(_runtime->hooks());
    });
    _runtime->hooks().set_speed_multiplier(multiplier);
}

- (NSInteger)firstScanValue:(NSString *)value type:(NSString *)type mode:(NSString *)mode {
    if (!_runtime) return 0;
    memforge::scanner::ScanQuery q;
    q.type = memforge::value_type_from_string(type.UTF8String).value_or(memforge::ValueType::Int32);
    std::string ms = mode ? mode.UTF8String : "exact";
    if (ms == "unknown") q.mode = memforge::scanner::ScanMode::UnknownInitial;
    else if (ms == "pattern") { q.mode = memforge::scanner::ScanMode::BytePattern; q.pattern = value.UTF8String; }
    else {
        q.mode = (ms == "fuzzy") ? memforge::scanner::ScanMode::FuzzyFloat : memforge::scanner::ScanMode::Exact;
        auto enc = memforge::scanner::MemoryScanner::encode_value(q.type, value.UTF8String);
        if (!enc) return 0;
        q.value_bytes = std::move(enc.value());
    }
    auto r = _runtime->scanner().first_scan(q);
    return r ? static_cast<NSInteger>(r.value()) : 0;
}

- (NSInteger)nextScanValue:(NSString *)value type:(NSString *)type mode:(NSString *)mode {
    if (!_runtime) return 0;
    memforge::scanner::ScanQuery q;
    q.type = memforge::value_type_from_string(type.UTF8String).value_or(memforge::ValueType::Int32);
    std::string ms = mode ? mode.UTF8String : "exact";
    if (ms == "changed") q.mode = memforge::scanner::ScanMode::Changed;
    else if (ms == "unchanged") q.mode = memforge::scanner::ScanMode::Unchanged;
    else if (ms == "greater") q.mode = memforge::scanner::ScanMode::GreaterThan;
    else if (ms == "less") q.mode = memforge::scanner::ScanMode::LessThan;
    else q.mode = memforge::scanner::ScanMode::Exact;
    if (value.length > 0) {
        auto enc = memforge::scanner::MemoryScanner::encode_value(q.type, value.UTF8String);
        if (enc) q.value_bytes = std::move(enc.value());
    }
    auto r = _runtime->scanner().next_scan(q);
    return r ? static_cast<NSInteger>(r.value()) : 0;
}

- (NSArray<NSDictionary<NSString *, NSString *> *> *)scanResultsOffset:(NSInteger)offset limit:(NSInteger)limit {
    NSMutableArray *arr = [NSMutableArray array];
    if (!_runtime) return arr;
    for (const auto& h : _runtime->scanner().get_results(static_cast<size_t>(offset), static_cast<size_t>(limit))) {
        [arr addObject:@{
            @"address": MFNS(memforge::hex_address(h.address)),
            @"hex": MFNS(memforge::bytes_to_hex(h.value_bytes))
        }];
    }
    return arr;
}

- (BOOL)writeValue:(NSString *)value type:(NSString *)type atAddressHex:(NSString *)addrHex error:(NSError **)error {
    if (!_runtime || addrHex.length == 0 || !value || !type) return NO;
    memforge::Address addr = 0;
    try {
        addr = static_cast<memforge::Address>(std::stoull(addrHex.UTF8String, nullptr, 0));
    } catch (...) {
        if (error) *error = [NSError errorWithDomain:@"MemForge" code:2 userInfo:@{NSLocalizedDescriptionKey: @"Invalid address"}];
        return NO;
    }
    auto vt = memforge::value_type_from_string(type.UTF8String).value_or(memforge::ValueType::Int32);
    auto enc = memforge::scanner::MemoryScanner::encode_value(vt, value.UTF8String);
    if (!enc) return NO;
    auto r = _runtime->memory().write_bytes(addr, enc.value(), "ui_write", true);
    if (!r && error) {
        *error = [NSError errorWithDomain:@"MemForge" code:1 userInfo:@{NSLocalizedDescriptionKey: MFNS(r.error().message)}];
    }
    return r.is_ok();
}

- (NSString *)readHexDumpAtAddressHex:(NSString *)addrHex length:(NSInteger)length {
    if (!_runtime || addrHex.length == 0) return @"";
    try {
        auto addr = static_cast<memforge::Address>(std::stoull(addrHex.UTF8String, nullptr, 0));
        auto r = _runtime->memory().read_bytes(addr, static_cast<size_t>(MAX(16, MIN(length, 2048))));
        if (!r) return MFNS(r.error().message);
        return MFNS(memforge::bytes_to_hex(r.value()));
    } catch (...) {
        return @"Invalid address";
    }
}

- (BOOL)undoLastWrite { return _runtime && _runtime->memory().undo_last().is_ok(); }

- (BOOL)isIl2CppAvailable { return _runtime && _runtime->il2cpp().is_available(); }

- (NSDictionary<NSString *, id> *)runIl2CppDump {
    if (!_runtime) return @{@"error": @"Not booted"};
    memforge::il2cpp::Il2CppDumpOptions opts;
    opts.binary_name = _runtime->config().il2cpp_binary_name;
    opts.gen_script = _runtime->config().il2cpp_gen_script;
    auto r = _runtime->il2cpp().dump(opts);
    if (!r) return @{@"error": MFNS(r.error().message)};
    return @{
        @"path": MFNS(r.value().dump_cs_path),
        @"classes": @(r.value().class_count),
        @"fields": @(r.value().field_count),
        @"methods": @(r.value().method_count)
    };
}

- (NSArray<NSDictionary<NSString *, id> *> *)searchIl2CppDump:(NSString *)query {
    NSMutableArray *out = [NSMutableArray array];
    if (!_runtime) return out;
    auto r = _runtime->il2cpp().search_dump(query ? query.UTF8String : "", 100);
    if (!r || !r.value().contains("matches") || !r.value()["matches"].is_array()) return out;
    for (const auto& m : r.value()["matches"]) {
        [out addObject:@{
            @"kind": MFNS(m.value("kind", "")),
            @"class": MFNS(m.value("class", "")),
            @"name": MFNS(m.value("name", "")),
            @"offset": @(m.value("offset", 0ULL))
        }];
    }
    return out;
}

- (NSArray<NSDictionary<NSString *, id> *> *)listLuaScripts {
    NSMutableArray *arr = [NSMutableArray array];
    if (!_runtime) return arr;
    for (const auto& s : _runtime->lua().list_scripts()) {
        [arr addObject:@{@"name": MFNS(s.name),
                         @"path": MFNS(s.path)}];
    }
    return arr;
}

- (NSString *)getLuaScript:(NSString *)name {
    if (!_runtime || !name) return @"";
    auto r = _runtime->lua().get_script(name.UTF8String);
    return r ? MFNS(r.value()) : @"";
}

- (BOOL)saveLuaScript:(NSString *)name code:(NSString *)code {
    if (!_runtime || !name || !code) return NO;
    return _runtime->lua().save_script(name.UTF8String, code.UTF8String).is_ok();
}

- (NSString *)runLuaCode:(NSString *)code name:(NSString *)name {
    if (!_runtime || !code) return @"";
    auto r = _runtime->lua().run_code(code.UTF8String, name ? name.UTF8String : "<editor>");
    return r ? MFNS(r.value()) : @"";
}

- (NSDictionary<NSString *, id> *)luaRunStatus:(NSString *)runId {
    if (!_runtime || !runId) return @{};
    auto r = _runtime->lua().status(runId.UTF8String);
    if (!r) return @{@"state": @"unknown"};
    return @{
        @"state": MFNS(r.value().state),
        @"error": MFNS(r.value().error_message),
        @"line": @(r.value().error_line)
    };
}

- (NSArray<NSString *> *)luaRunLogs:(NSString *)runId {
    NSMutableArray *arr = [NSMutableArray array];
    if (!_runtime || !runId) return arr;
    auto r = _runtime->lua().logs(runId.UTF8String, 0);
    if (!r) return arr;
    for (const auto& l : r.value()) {
        [arr addObject:[NSString stringWithFormat:@"[%s] %s", l.level.c_str(), l.message.c_str()]];
    }
    return arr;
}

- (void)stopLuaRun:(NSString *)runId {
    if (_runtime && runId) _runtime->lua().stop(runId.UTF8String);
}

- (NSString *)exportModMenuJSON {
    if (!_runtime) return @"{}";
    std::string s = _runtime->offsets().to_json(_runtime->offsets().active_table()).dump(2);
    return MFNS(s);
}

- (BOOL)importModMenuJSON:(NSString *)json {
    if (!_runtime || !json) return NO;
    try {
        auto parsed = nlohmann::json::parse(json.UTF8String);
        auto tbl = _runtime->offsets().from_json(parsed);
        if (!tbl) return NO;
        _runtime->offsets().active_table() = std::move(tbl.value());
        return YES;
    } catch (...) {
        return NO;
    }
}

- (NSArray<NSDictionary<NSString *, id> *> *)listMenuEntries {
    NSMutableArray *arr = [NSMutableArray array];
    if (!_runtime) return arr;
    for (const auto& e : _runtime->offsets().active_table().entries) {
        [arr addObject:@{
            @"id": MFNS(e.id),
            @"label": MFNS(e.label),
            @"category": MFNS(e.category),
            @"kind": MFNS(e.kind),
            @"enabled": @(e.enabled)
        }];
    }
    return arr;
}

- (BOOL)toggleMenuEntry:(NSString *)entryId enabled:(BOOL)enabled {
    if (!_runtime || !entryId) return NO;
    auto e = _runtime->offsets().get_entry(entryId.UTF8String);
    if (!e) return NO;
    e->enabled = (enabled == YES);
    _runtime->offsets().upsert_entry(*e);
    if (e->kind == "toggle_patch" && !e->module_name.empty()) {
        auto b = memforge::hex_to_bytes(e->value_on);
        if (b) {
            _runtime->patcher().create_patch(e->id, e->label, e->module_name, e->offset, b.value(), e->aob_signature);
            return _runtime->patcher().set_enabled(e->id, enabled == YES).is_ok();
        }
    }
    return YES;
}

- (NSArray<NSString *> *)recentLogs:(NSInteger)limit {
    NSMutableArray *arr = [NSMutableArray array];
    for (const auto& e : memforge::Logger::instance().get_entries(0, static_cast<size_t>(MAX(10, limit)))) {
        [arr addObject:[NSString stringWithFormat:@"[%s][%s] %s",
                        memforge::log_level_to_string(e.level).c_str(),
                        e.category.c_str(), e.message.c_str()]];
    }
    return arr;
}

- (NSString *)captureScreenshotPNGBase64 {
    __block NSString *result = @"";
    void (^captureBlock)(void) = ^{
        UIWindow *keyWin = nil;
        for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
            if ([s isKindOfClass:[UIWindowScene class]]) {
                for (UIWindow *w in ((UIWindowScene *)s).windows) {
                    if (w.isKeyWindow) { keyWin = w; break; }
                }
            }
        }
        if (!keyWin) return;
        UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithBounds:keyWin.bounds];
        UIImage *img = [renderer imageWithActions:^(UIGraphicsImageRendererContext *ctx) {
            [keyWin drawViewHierarchyInRect:keyWin.bounds afterScreenUpdates:NO];
        }];
        NSData *png = UIImagePNGRepresentation(img);
        if (png) result = [png base64EncodedStringWithOptions:0];
    };
    if ([NSThread isMainThread]) captureBlock();
    else dispatch_sync(dispatch_get_main_queue(), captureBlock);
    return result;
}

@end

/// Dylib entrypoint invoked after early stealth constructor(101) completes.
__attribute__((constructor(200)))
static void memforge_dylib_init(void) {
    @autoreleasepool {
        MF_TRACE("boot", std::string("constructor(200) memforge_dylib_init -> [MemForgeBridge boot]"));
        [[MemForgeBridge shared] boot];
    }
}

#endif // __APPLE__
