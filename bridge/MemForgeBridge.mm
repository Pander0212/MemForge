#ifdef __APPLE__

#import "bridge/MemForgeBridge.h"
#import <UIKit/UIKit.h>

#include "core/common/debug_trace.hpp"
#include "core/common/logger.hpp"
#include "core/mem/darwin_mach_backend.hpp"
#include "core/memforge_runtime.hpp"
#include "mcp/mcp_server.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <nlohmann/json.hpp>
#include <unordered_map>

namespace memforge::stealth {
void ensure_ios_early_stealth_and_log_init();
}
namespace memforge::il2cpp {
void start_ios_il2cpp_background_init(Il2CppManager& mgr, const MemForgeConfig& cfg);
}
namespace memforge::hook {
void install_ios_titanox_backend(HookManager& mgr);
Result<void> install_ios_speed_hack(HookManager& mgr);
void apply_ios_speed_multiplier(HookManager& mgr, double multiplier);
void poll_titanox_log_file();
}

namespace {

struct FavoriteRecord {
    memforge::Address   address = 0;
    std::string         module_name;
    memforge::Offset    module_offset = 0;
    std::string         label;
    memforge::ValueType type = memforge::ValueType::Int32;
    std::string         saved_value;
    std::string         freeze_mode = "=";
};

static NSString *MFNS(const std::string& s) {
    NSString *r = [NSString stringWithUTF8String:s.c_str()];
    return r ?: @"";
}

static std::string lowerAscii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

static bool parseHexAddress(NSString *addrHex, memforge::Address *outAddr) {
    if (!addrHex || !outAddr) return false;
    std::string s = addrHex.UTF8String ? addrHex.UTF8String : "";
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.erase(s.begin());
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
    if (s.empty()) return false;
    if (s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s.erase(0, 2);
    }
    if (s.empty()) return false;
    try {
        size_t pos = 0;
        unsigned long long v = std::stoull(s, &pos, 16);
        if (pos != s.size()) return false;
        *outAddr = static_cast<memforge::Address>(v);
        return *outAddr != 0;
    } catch (...) {
        return false;
    }
}

static std::string formatModuleOffset(const memforge::offsets::ModuleOffset& mo) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "+0x%llX", static_cast<unsigned long long>(mo.offset));
    return mo.module_name + buf;
}

static UIViewController *topVisibleViewController(void) {
    UIWindowScene *activeScene = nil;
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if ([s isKindOfClass:[UIWindowScene class]]) {
            UIWindowScene *ws = (UIWindowScene *)s;
            if (ws.activationState == UISceneActivationStateForegroundActive) {
                activeScene = ws;
                break;
            }
            if (!activeScene) activeScene = ws;
        }
    }
    if (!activeScene) return nil;

    UIWindow *hostWin = nil;
    for (UIWindow *w in activeScene.windows) {
        if (w.hidden || w.alpha < 0.01) continue;
        if ([NSStringFromClass([w class]) containsString:@"MemForge"]) continue;
        if (w.isKeyWindow) {
            hostWin = w;
            break;
        }
        if (!hostWin && w.rootViewController) hostWin = w;
    }
    if (!hostWin) hostWin = activeScene.windows.firstObject;
    UIViewController *vc = hostWin.rootViewController;
    while (vc.presentedViewController) vc = vc.presentedViewController;
    return vc;
}

} // namespace

// Forward declaration to Swift overlay installer (defined in ui/MemForgeOverlay.swift)
extern "C" void MemForgeInstallOverlayWindow(void) __attribute__((weak));

@implementation MemForgeBridge {
    std::unique_ptr<memforge::MemForgeRuntime> _runtime;
    std::unique_ptr<memforge::mcp::McpServer>  _mcp;
    std::mutex                                 _favMutex;
    std::vector<FavoriteRecord>                _favorites;
    std::string                                _favoritesPath;
    BOOL                                       _booted;
}

+ (MemForgeBridge *)shared {
    static MemForgeBridge *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        inst = [[MemForgeBridge alloc] init];
    });
    return inst;
}

- (void)ensurePersistentDebugLogInDocs:(NSString *)docsDir storageRoot:(NSString *)storageRoot {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSDictionary *attrs = @{NSFileProtectionKey: NSFileProtectionNone};
    if (docsDir.length > 0) {
        [fm createDirectoryAtPath:docsDir withIntermediateDirectories:YES attributes:attrs error:nil];
    }
    if (storageRoot.length > 0) {
        [fm createDirectoryAtPath:storageRoot withIntermediateDirectories:YES attributes:attrs error:nil];
    }

    NSString *primaryLog = docsDir.length > 0
        ? [docsDir stringByAppendingPathComponent:@"memforge_debug.log"]
        : @"/tmp/memforge_debug.log";
    NSString *mirrorLog = storageRoot.length > 0
        ? [storageRoot stringByAppendingPathComponent:@"memforge_debug.log"]
        : nil;

    memforge::DebugTrace::instance().init_file(primaryLog.UTF8String, /*truncate=*/false, /*force=*/true);
    if (mirrorLog && ![mirrorLog isEqualToString:primaryLog]) {
        memforge::DebugTrace::instance().init_mirror_file(mirrorLog.UTF8String, /*truncate=*/false);
    }

    [fm setAttributes:attrs ofItemAtPath:primaryLog error:nil];
    if (mirrorLog) {
        [fm setAttributes:attrs ofItemAtPath:mirrorLog error:nil];
    }
}

- (void)loadFavoritesFromDisk {
    std::lock_guard<std::mutex> lk(_favMutex);
    _favorites.clear();
    if (_favoritesPath.empty()) return;
    std::ifstream ifs(_favoritesPath);
    if (!ifs.good()) return;
    try {
        nlohmann::json root = nlohmann::json::parse(ifs, nullptr, false);
        if (root.is_discarded() || !root.contains("favorites") || !root["favorites"].is_array()) return;
        for (const auto& item : root["favorites"]) {
            FavoriteRecord rec;
            std::string addrStr = item.value("address", "");
            if (!addrStr.empty()) {
                parseHexAddress(MFNS(addrStr), &rec.address);
            }
            rec.module_name   = item.value("module_name", "");
            rec.module_offset = static_cast<memforge::Offset>(item.value("module_offset", 0ULL));
            rec.label         = item.value("label", "");
            rec.type          = memforge::value_type_from_string(item.value("type", "int32"))
                                    .value_or(memforge::ValueType::Int32);
            rec.saved_value   = item.value("saved_value", "");
            rec.freeze_mode   = item.value("freeze_mode", "=");

            // Re-resolve ASLR module+offset on fresh app launch when available
            if (_runtime && !rec.module_name.empty()) {
                if (auto resolved = _runtime->offsets().address_from_offset(rec.module_name, rec.module_offset)) {
                    rec.address = resolved.value();
                }
            }
            if (rec.address != 0) {
                _favorites.push_back(std::move(rec));
            }
        }
    } catch (...) {
    }
}

- (void)saveFavoritesToDiskLocked {
    if (_favoritesPath.empty()) return;
    try {
        std::filesystem::create_directories(std::filesystem::path(_favoritesPath).parent_path());
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& rec : _favorites) {
            arr.push_back({
                {"address", memforge::hex_address(rec.address)},
                {"module_name", rec.module_name},
                {"module_offset", static_cast<uint64_t>(rec.module_offset)},
                {"label", rec.label},
                {"type", memforge::value_type_to_string(rec.type)},
                {"saved_value", rec.saved_value},
                {"freeze_mode", rec.freeze_mode}
            });
        }
        nlohmann::json root = {
            {"bundle_id", _runtime ? _runtime->config().bundle_id : ""},
            {"favorites", std::move(arr)}
        };
        std::ofstream ofs(_favoritesPath, std::ios::trunc);
        if (ofs.good()) {
            ofs << root.dump(2);
        }
    } catch (...) {
    }
}

- (void)boot {
    if (_booted) return;
    _booted = YES;

    memforge::stealth::ensure_ios_early_stealth_and_log_init();

    memforge::MemForgeConfig cfg;
    NSString *bid = [[NSBundle mainBundle] bundleIdentifier];
    NSString *ver = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
    NSArray<NSString *> *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docsDir = docs.count > 0 ? docs.firstObject : @"/tmp";
    NSString *root = [docsDir stringByAppendingPathComponent:@"MemForge"];

    [self ensurePersistentDebugLogInDocs:docsDir storageRoot:root];

    cfg.bundle_id = bid ? bid.UTF8String : "com.unknown.app";
    cfg.app_version = ver ? ver.UTF8String : "1.0.0";
    cfg.storage_root = root.UTF8String;
    cfg.mcp_bind_host = "127.0.0.1";
    cfg.mcp_port = 8765;

    MF_TRACE("bridge.boot", std::string("Booting MemForge for bundle=") + cfg.bundle_id + " ver=" + cfg.app_version);

    auto backend = std::make_shared<memforge::mem::DarwinMachBackend>();
    std::shared_ptr<memforge::stealth::StealthManager> shared_stealth(
        &memforge::stealth::StealthManager::global_instance(), [](memforge::stealth::StealthManager*) {});
    _runtime = std::make_unique<memforge::MemForgeRuntime>(backend, cfg, shared_stealth);

    _favoritesPath = (std::filesystem::path(cfg.storage_root) / "favorites.json").string();
    [self loadFavoritesFromDisk];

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
    memforge::hook::install_ios_titanox_backend(_runtime->hooks());
    memforge::il2cpp::start_ios_il2cpp_background_init(_runtime->il2cpp(), _runtime->config());
    _runtime->engines().detect_engine();

    // Start embedded in-process MCP server
    _mcp = std::make_unique<memforge::mcp::McpServer>(*_runtime);
    _mcp->set_write_confirmation_handler([](const std::string& tool, const nlohmann::json& args) -> bool {
        __block BOOL approved = NO;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        NSString *title = [NSString stringWithFormat:@"MemForge MCP Write: %s", tool.c_str()];
        NSString *body  = MFNS(args.dump(2));
        dispatch_async(dispatch_get_main_queue(), ^{
            UIViewController *rootVC = topVisibleViewController();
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

    // Periodically harvest Titanox logs into MemForge ring-buffer & file sink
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
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        if (MemForgeInstallOverlayWindow) {
            MF_TRACE("bridge.overlay", "Invoking MemForgeInstallOverlayWindow");
            MemForgeInstallOverlayWindow();
        } else {
            memforge::Logger::instance().warn("overlay", "MemForgeInstallOverlayWindow weak symbol not linked");
        }
    });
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
        MF_TRACE("bridge.write_method", std::string("Set write method to ") + method.UTF8String);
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
    MF_TRACE("bridge.stealth", enabled ? "Enabled all stealth hooks" : "Disabled stealth hooks");
}

- (double)speedMultiplier { return _runtime ? _runtime->hooks().speed_multiplier() : 1.0; }
- (void)setSpeedMultiplier:(double)multiplier {
    if (!_runtime) return;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        auto r = memforge::hook::install_ios_speed_hack(_runtime->hooks());
        if (!r) {
            memforge::Logger::instance().warn("speedhack", "install_ios_speed_hack fallback notice: " + r.error().message);
        }
    });
    memforge::hook::apply_ios_speed_multiplier(_runtime->hooks(), multiplier);
}

// ==================== Scanner & Memory ====================

- (NSInteger)firstScanValue:(NSString *)value type:(NSString *)type mode:(NSString *)mode {
    return [self firstScanValue:value maxValue:@"" type:type mode:mode];
}

- (NSInteger)firstScanValue:(NSString *)value
                   maxValue:(NSString *)maxValue
                       type:(NSString *)type
                       mode:(NSString *)mode {
    if (!_runtime) return 0;
    std::string ts = lowerAscii(type ? type.UTF8String : "auto");
    std::string ms = lowerAscii(mode ? mode.UTF8String : "exact");
    std::string vs = value ? value.UTF8String : "";
    std::string maxS = maxValue ? maxValue.UTF8String : "";

    MF_TRACE("scanner.first", "type=" + ts + " mode=" + ms + " val=" + vs);

    if (ts == "auto" && (ms == "exact" || ms.empty())) {
        if (vs.empty()) return -1;
        auto r = _runtime->scanner().first_scan_auto(vs, /*writable_only=*/true);
        return r ? static_cast<NSInteger>(r.value()) : -1;
    }

    memforge::scanner::ScanQuery q;
    if (ts == "aob" || ms == "pattern") {
        if (vs.empty()) return -1;
        q.type = memforge::ValueType::BytePattern;
        q.mode = memforge::scanner::ScanMode::BytePattern;
        q.pattern = vs;
        q.writable_only = false;
        auto r = _runtime->scanner().first_scan(q);
        return r ? static_cast<NSInteger>(r.value()) : -1;
    }

    q.type = memforge::value_type_from_string(ts).value_or(memforge::ValueType::Int32);

    if (ms == "unknown") {
        q.mode = memforge::scanner::ScanMode::UnknownInitial;
    } else if (ms == "range") {
        q.mode = memforge::scanner::ScanMode::Range;
        auto lo = memforge::scanner::MemoryScanner::encode_value(q.type, vs);
        auto hi = memforge::scanner::MemoryScanner::encode_value(q.type, maxS);
        if (!lo || !hi) return -1;
        q.value_bytes = std::move(lo.value());
        q.value_max_bytes = std::move(hi.value());
    } else if (q.type == memforge::ValueType::StringUTF8) {
        q.mode = memforge::scanner::ScanMode::StringUTF8;
        auto enc = memforge::scanner::MemoryScanner::encode_value(q.type, vs);
        if (!enc) return -1;
        q.value_bytes = std::move(enc.value());
    } else if (q.type == memforge::ValueType::StringUTF16) {
        q.mode = memforge::scanner::ScanMode::StringUTF16;
        auto enc = memforge::scanner::MemoryScanner::encode_value(q.type, vs);
        if (!enc) return -1;
        q.value_bytes = std::move(enc.value());
    } else {
        q.mode = (ms == "fuzzy") ? memforge::scanner::ScanMode::FuzzyFloat
                                 : memforge::scanner::ScanMode::Exact;
        if (ms == "fuzzy" && q.type != memforge::ValueType::Float32 && q.type != memforge::ValueType::Float64) {
            q.type = memforge::ValueType::Float32;
        }
        auto enc = memforge::scanner::MemoryScanner::encode_value(q.type, vs);
        if (!enc) return -1;
        q.value_bytes = std::move(enc.value());
    }

    auto r = _runtime->scanner().first_scan(q);
    return r ? static_cast<NSInteger>(r.value()) : -1;
}

- (NSInteger)nextScanValue:(NSString *)value type:(NSString *)type mode:(NSString *)mode {
    if (!_runtime) return 0;
    std::string ts = lowerAscii(type ? type.UTF8String : "auto");
    std::string ms = lowerAscii(mode ? mode.UTF8String : "exact");
    std::string vs = value ? value.UTF8String : "";

    MF_TRACE("scanner.next", "type=" + ts + " mode=" + ms + " val=" + vs);

    memforge::scanner::ScanQuery q;
    q.type = memforge::value_type_from_string(ts).value_or(_runtime->scanner().last_scan_type());

    bool needsValue = false;
    if (ms == "changed") {
        q.mode = memforge::scanner::ScanMode::Changed;
    } else if (ms == "unchanged") {
        q.mode = memforge::scanner::ScanMode::Unchanged;
    } else if (ms == "greater" || ms == "increased") {
        q.mode = memforge::scanner::ScanMode::GreaterThan;
    } else if (ms == "less" || ms == "decreased") {
        q.mode = memforge::scanner::ScanMode::LessThan;
    } else if (ms == "increased_by") {
        q.mode = memforge::scanner::ScanMode::IncreasedBy;
        needsValue = true;
    } else if (ms == "decreased_by") {
        q.mode = memforge::scanner::ScanMode::DecreasedBy;
        needsValue = true;
    } else if (ms == "fuzzy") {
        q.mode = memforge::scanner::ScanMode::FuzzyFloat;
        needsValue = true;
    } else {
        q.mode = memforge::scanner::ScanMode::Exact;
        needsValue = true;
    }

    bool isAuto = _runtime->scanner().is_auto_scan();
    if (needsValue) {
        if (vs.empty()) return -1;
        if (!isAuto) {
            auto enc = memforge::scanner::MemoryScanner::encode_value(q.type, vs);
            if (!enc) return -1;
            q.value_bytes = std::move(enc.value());
        }
    }

    auto r = _runtime->scanner().next_scan(q, needsValue ? vs : "");
    return r ? static_cast<NSInteger>(r.value()) : -1;
}

- (NSDictionary<NSString *, id> *)firstScanAuto:(NSString *)value {
    if (!_runtime || value.length == 0) return @{@"count": @0, @"type": @"auto"};
    auto r = _runtime->scanner().first_scan_auto(value.UTF8String, /*writable_only=*/true);
    NSInteger cnt = r ? static_cast<NSInteger>(r.value()) : 0;
    return @{@"count": @(cnt), @"type": [self activeScanType]};
}

- (void)resetScan {
    if (!_runtime) return;
    _runtime->scanner().reset_scan();
    MF_TRACE("scanner.reset", "Cleared active scan session");
}

- (NSInteger)scanResultCount {
    if (!_runtime) return 0;
    return static_cast<NSInteger>(_runtime->scanner().result_count());
}

- (NSString *)activeScanType {
    if (!_runtime) return @"auto";
    if (_runtime->scanner().is_auto_scan()) return @"auto";
    return MFNS(memforge::value_type_to_string(_runtime->scanner().last_scan_type()));
}

- (NSArray<NSDictionary<NSString *, id> *> *)scanResultsOffset:(NSInteger)offset limit:(NSInteger)limit {
    NSMutableArray<NSDictionary<NSString *, id> *> *arr = [NSMutableArray array];
    if (!_runtime) return arr;

    std::unordered_map<memforge::Address, std::string> favLabels;
    {
        std::lock_guard<std::mutex> lk(_favMutex);
        favLabels.reserve(_favorites.size());
        for (const auto& f : _favorites) {
            favLabels[f.address] = f.label;
        }
    }

    size_t safeOffset = offset > 0 ? static_cast<size_t>(offset) : 0;
    size_t safeLimit  = limit > 0 ? static_cast<size_t>(MIN(limit, 500)) : 100;
    auto hits = _runtime->scanner().get_results(safeOffset, safeLimit);

    for (const auto& h : hits) {
        memforge::ValueType vt = h.type;
        std::string typeStr = memforge::value_type_to_string(vt);
        std::string scanVal = h.value_bytes.empty()
                                  ? ""
                                  : memforge::scanner::MemoryScanner::decode_value(vt, h.value_bytes);

        size_t readLen = memforge::value_type_size(vt);
        if (readLen == 0) readLen = h.value_bytes.empty() ? 16 : h.value_bytes.size();

        std::string liveVal = scanVal;
        std::string hexStr  = memforge::bytes_to_hex(h.value_bytes);
        if (auto cur = _runtime->memory().read_bytes(h.address, readLen)) {
            hexStr = memforge::bytes_to_hex(cur.value());
            liveVal = (vt == memforge::ValueType::BytePattern)
                          ? hexStr
                          : memforge::scanner::MemoryScanner::decode_value(vt, cur.value());
        } else {
            liveVal = "<unreadable>";
        }

        auto fr = _runtime->scanner().get_freeze_at(h.address);
        BOOL isFrozen = (fr.has_value() && fr->active) ? YES : NO;
        std::string freezeMode = fr.has_value() ? memforge::scanner::freeze_mode_to_string(fr->mode) : "=";

        std::string modOffsetStr;
        if (auto mo = _runtime->offsets().offset_from_address(h.address)) {
            modOffsetStr = formatModuleOffset(mo.value());
        }

        auto favIt = favLabels.find(h.address);
        BOOL isFav = (favIt != favLabels.end()) ? YES : NO;
        std::string label = (favIt != favLabels.end()) ? favIt->second : "";

        [arr addObject:@{
            @"address":      MFNS(memforge::hex_address(h.address)),
            @"moduleOffset": MFNS(modOffsetStr),
            @"type":         MFNS(typeStr),
            @"scanValue":    MFNS(scanVal),
            @"liveValue":    MFNS(liveVal),
            @"hex":          MFNS(hexStr),
            @"frozen":       @(isFrozen),
            @"freezeMode":   MFNS(freezeMode),
            @"favorite":     @(isFav),
            @"label":        MFNS(label)
        }];
    }
    return arr;
}

// ==================== Single & Batch Value Editing ====================

- (BOOL)writeValue:(NSString *)value
              type:(NSString *)type
      atAddressHex:(NSString *)addrHex
             error:(NSError * _Nullable * _Nullable)error {
    if (!_runtime || addrHex.length == 0 || !value || !type) return NO;
    memforge::Address addr = 0;
    if (!parseHexAddress(addrHex, &addr)) {
        if (error) {
            *error = [NSError errorWithDomain:@"MemForge"
                                         code:2
                                     userInfo:@{NSLocalizedDescriptionKey: @"Invalid hex address"}];
        }
        return NO;
    }

    std::string ts = lowerAscii(type.UTF8String);
    auto vt = memforge::value_type_from_string(ts).value_or(memforge::ValueType::Int32);
    auto enc = memforge::scanner::MemoryScanner::encode_value(vt, value.UTF8String);
    if (!enc) {
        if (error) {
            *error = [NSError errorWithDomain:@"MemForge"
                                         code:3
                                     userInfo:@{NSLocalizedDescriptionKey: MFNS(enc.error().message)}];
        }
        return NO;
    }

    auto r = _runtime->memory().write_bytes(addr, enc.value(), "ui_write", true);
    if (!r) {
        if (error) {
            *error = [NSError errorWithDomain:@"MemForge"
                                         code:1
                                     userInfo:@{NSLocalizedDescriptionKey: MFNS(r.error().message)}];
        }
        return NO;
    }

    // If this address is currently frozen, update its frozen target value as well so the freeze
    // thread doesn't immediately overwrite the user's newly edited value with the old frozen value!
    if (auto existingFreeze = _runtime->scanner().get_freeze_at(addr)) {
        if (existingFreeze->active) {
            _runtime->scanner().add_freeze(addr, vt, enc.value(), existingFreeze->interval_ms,
                                           existingFreeze->label, existingFreeze->mode);
        }
    }

    // Update saved_value in favorites if tracked
    {
        std::lock_guard<std::mutex> lk(_favMutex);
        for (auto& f : _favorites) {
            if (f.address == addr) {
                f.saved_value = value.UTF8String;
                f.type = vt;
                [self saveFavoritesToDiskLocked];
                break;
            }
        }
    }

    MF_TRACE("memory.write", std::string("Wrote ") + value.UTF8String + " (" + ts + ") @ " + memforge::hex_address(addr));
    return YES;
}

- (NSInteger)batchWriteAddresses:(NSArray<NSString *> *)addressesHex
                           value:(NSString *)value
                            type:(NSString *)type {
    if (!_runtime || addressesHex.count == 0 || !value || !type) return 0;
    std::string ts = lowerAscii(type.UTF8String);
    auto vt = memforge::value_type_from_string(ts).value_or(_runtime->scanner().last_scan_type());
    auto enc = memforge::scanner::MemoryScanner::encode_value(vt, value.UTF8String);
    if (!enc) return -1;

    std::vector<memforge::Address> addrs;
    addrs.reserve(addressesHex.count);
    for (NSString *hex in addressesHex) {
        memforge::Address a = 0;
        if (parseHexAddress(hex, &a)) {
            addrs.push_back(a);
        }
    }
    if (addrs.empty()) return 0;

    auto res = _runtime->scanner().batch_edit(addrs, enc.value(), "ui_batch_write");
    if (!res) return 0;

    for (memforge::Address a : addrs) {
        if (auto fr = _runtime->scanner().get_freeze_at(a)) {
            if (fr->active) {
                _runtime->scanner().add_freeze(a, vt, enc.value(), fr->interval_ms, fr->label, fr->mode);
            }
        }
    }
    MF_TRACE("memory.batch_write", "Updated " + std::to_string(res.value()) + " addresses to " + value.UTF8String);
    return static_cast<NSInteger>(res.value());
}

- (NSString *)readLiveValueAtAddressHex:(NSString *)addrHex type:(NSString *)type {
    if (!_runtime || addrHex.length == 0) return @"";
    memforge::Address addr = 0;
    if (!parseHexAddress(addrHex, &addr)) return @"<invalid>";
    auto vt = memforge::value_type_from_string(lowerAscii(type ? type.UTF8String : "int32"))
                  .value_or(memforge::ValueType::Int32);
    size_t sz = memforge::value_type_size(vt);
    if (sz == 0) sz = 16;
    auto r = _runtime->memory().read_bytes(addr, sz);
    if (!r) return @"<unreadable>";
    return MFNS(memforge::scanner::MemoryScanner::decode_value(vt, r.value()));
}

- (NSString *)readHexDumpAtAddressHex:(NSString *)addrHex length:(NSInteger)length {
    if (!_runtime || addrHex.length == 0) return @"";
    memforge::Address addr = 0;
    if (!parseHexAddress(addrHex, &addr)) return @"Invalid hex address";
    size_t len = static_cast<size_t>(MAX(16, MIN(length, 2048)));
    auto r = _runtime->memory().read_bytes(addr, len);
    if (!r) return MFNS(r.error().message);

    // Format a clean CheatEngine/GameGuardian hex+ASCII view (16 bytes per row)
    const auto& bytes = r.value();
    std::string out;
    char lineBuf[128];
    for (size_t row = 0; row < bytes.size(); row += 16) {
        std::snprintf(lineBuf, sizeof(lineBuf), "%012llX  ",
                      static_cast<unsigned long long>(addr + row));
        out += lineBuf;
        std::string ascii;
        for (size_t col = 0; col < 16; ++col) {
            if (row + col < bytes.size()) {
                uint8_t b = bytes[row + col];
                std::snprintf(lineBuf, sizeof(lineBuf), "%02X ", b);
                out += lineBuf;
                ascii.push_back((b >= 0x20 && b < 0x7F) ? static_cast<char>(b) : '.');
            } else {
                out += "   ";
            }
        }
        out += " |";
        out += ascii;
        out += "|";
        if (row + 16 < bytes.size()) out += "\n";
    }
    return MFNS(out);
}

- (BOOL)undoLastWrite { return _runtime && _runtime->memory().undo_last().is_ok(); }

// ==================== Freeze Engine ====================

- (BOOL)setFreezeAtAddressHex:(NSString *)addrHex
                        value:(NSString *)value
                         type:(NSString *)type
                         mode:(NSString *)mode
                        label:(NSString *)label
                      enabled:(BOOL)enabled {
    if (!_runtime || addrHex.length == 0) return NO;
    memforge::Address addr = 0;
    if (!parseHexAddress(addrHex, &addr)) return NO;

    if (!enabled) {
        _runtime->scanner().remove_freeze_at(addr);
        MF_TRACE("freeze.off", "Unfroze " + memforge::hex_address(addr));
        return YES;
    }

    std::string ts = lowerAscii(type ? type.UTF8String : "int32");
    auto vt = memforge::value_type_from_string(ts).value_or(memforge::ValueType::Int32);
    auto fm = memforge::scanner::freeze_mode_from_string(mode ? mode.UTF8String : "=");
    std::string lbl = label ? label.UTF8String : "";

    std::vector<uint8_t> freezeBytes;
    if (value && value.length > 0) {
        auto enc = memforge::scanner::MemoryScanner::encode_value(vt, value.UTF8String);
        if (!enc) return NO;
        freezeBytes = std::move(enc.value());
        _runtime->memory().write_bytes(addr, freezeBytes, "freeze_init", true);
    } else {
        size_t sz = memforge::value_type_size(vt);
        if (sz == 0) sz = 4;
        auto cur = _runtime->memory().read_bytes(addr, sz);
        if (!cur) return NO;
        freezeBytes = std::move(cur.value());
    }

    _runtime->scanner().add_freeze(addr, vt, freezeBytes, 40, lbl, fm);

    {
        std::lock_guard<std::mutex> lk(_favMutex);
        for (auto& f : _favorites) {
            if (f.address == addr) {
                f.freeze_mode = memforge::scanner::freeze_mode_to_string(fm);
                if (value && value.length > 0) f.saved_value = value.UTF8String;
                if (!lbl.empty()) f.label = lbl;
                [self saveFavoritesToDiskLocked];
                break;
            }
        }
    }

    MF_TRACE("freeze.on", "Froze " + memforge::hex_address(addr) + " mode=" +
                              memforge::scanner::freeze_mode_to_string(fm));
    return YES;
}

- (BOOL)removeFreezeAtAddressHex:(NSString *)addrHex {
    if (!_runtime || addrHex.length == 0) return NO;
    memforge::Address addr = 0;
    if (!parseHexAddress(addrHex, &addr)) return NO;
    return _runtime->scanner().remove_freeze_at(addr) ? YES : NO;
}

- (void)unfreezeAll {
    if (!_runtime) return;
    for (const auto& f : _runtime->scanner().list_freezes()) {
        _runtime->scanner().remove_freeze(f.id);
    }
    MF_TRACE("freeze.clear_all", "Removed all active freezes");
}

- (BOOL)isAddressFrozen:(NSString *)addrHex {
    if (!_runtime || addrHex.length == 0) return NO;
    memforge::Address addr = 0;
    if (!parseHexAddress(addrHex, &addr)) return NO;
    auto fr = _runtime->scanner().get_freeze_at(addr);
    return (fr.has_value() && fr->active) ? YES : NO;
}

- (NSInteger)activeFreezeCount {
    if (!_runtime) return 0;
    NSInteger n = 0;
    for (const auto& f : _runtime->scanner().list_freezes()) {
        if (f.active) ++n;
    }
    return n;
}

// ==================== Favorites / Saved Addresses ====================

- (BOOL)addFavoriteAddressHex:(NSString *)addrHex
                        label:(NSString *)label
                         type:(NSString *)type
                        value:(NSString *)value
                       freeze:(BOOL)freeze
                   freezeMode:(NSString *)freezeMode {
    if (!_runtime || addrHex.length == 0) return NO;
    memforge::Address addr = 0;
    if (!parseHexAddress(addrHex, &addr)) return NO;

    std::string ts = lowerAscii(type ? type.UTF8String : "int32");
    auto vt = memforge::value_type_from_string(ts).value_or(memforge::ValueType::Int32);
    std::string lbl = label ? label.UTF8String : "";
    std::string valStr = value ? value.UTF8String : "";
    std::string fmode = (freezeMode && freezeMode.length > 0) ? freezeMode.UTF8String : "=";

    if (valStr.empty()) {
        size_t sz = memforge::value_type_size(vt);
        if (sz == 0) sz = 4;
        if (auto cur = _runtime->memory().read_bytes(addr, sz)) {
            valStr = memforge::scanner::MemoryScanner::decode_value(vt, cur.value());
        }
    }

    std::string modName;
    memforge::Offset modOff = 0;
    if (auto mo = _runtime->offsets().offset_from_address(addr)) {
        modName = mo->module_name;
        modOff  = mo->offset;
    }

    {
        std::lock_guard<std::mutex> lk(_favMutex);
        bool updated = false;
        for (auto& existing : _favorites) {
            if (existing.address == addr) {
                if (!lbl.empty()) existing.label = lbl;
                existing.type = vt;
                if (!valStr.empty()) existing.saved_value = valStr;
                existing.freeze_mode = fmode;
                existing.module_name = modName;
                existing.module_offset = modOff;
                updated = true;
                break;
            }
        }
        if (!updated) {
            FavoriteRecord rec;
            rec.address       = addr;
            rec.module_name   = modName;
            rec.module_offset = modOff;
            rec.label         = lbl.empty() ? ("Saved " + memforge::hex_address(addr)) : lbl;
            rec.type          = vt;
            rec.saved_value   = valStr;
            rec.freeze_mode   = fmode;
            _favorites.push_back(std::move(rec));
        }
        [self saveFavoritesToDiskLocked];
    }

    if (freeze) {
        [self setFreezeAtAddressHex:addrHex
                              value:MFNS(valStr)
                               type:MFNS(memforge::value_type_to_string(vt))
                               mode:MFNS(fmode)
                              label:MFNS(lbl)
                            enabled:YES];
    }

    MF_TRACE("favorites.save", "Saved favorite @ " + memforge::hex_address(addr) + " (" + lbl + ")");
    return YES;
}

- (BOOL)removeFavoriteAddressHex:(NSString *)addrHex {
    if (!_runtime || addrHex.length == 0) return NO;
    memforge::Address addr = 0;
    if (!parseHexAddress(addrHex, &addr)) return NO;

    bool removed = false;
    {
        std::lock_guard<std::mutex> lk(_favMutex);
        auto it = std::remove_if(_favorites.begin(), _favorites.end(),
                                 [addr](const FavoriteRecord& r) { return r.address == addr; });
        if (it != _favorites.end()) {
            _favorites.erase(it, _favorites.end());
            removed = true;
            [self saveFavoritesToDiskLocked];
        }
    }
    return removed ? YES : NO;
}

- (void)clearFavorites {
    std::lock_guard<std::mutex> lk(_favMutex);
    _favorites.clear();
    [self saveFavoritesToDiskLocked];
}

- (NSArray<NSDictionary<NSString *, id> *> *)listFavorites {
    NSMutableArray<NSDictionary<NSString *, id> *> *arr = [NSMutableArray array];
    if (!_runtime) return arr;

    std::vector<FavoriteRecord> snapshot;
    {
        std::lock_guard<std::mutex> lk(_favMutex);
        snapshot = _favorites;
    }

    // Also surface any active freezes that were created outside favorites (e.g. via MCP/Lua/Scan 1-tap)
    std::unordered_map<memforge::Address, bool> seenAddrs;
    for (const auto& rec : snapshot) {
        seenAddrs[rec.address] = true;
        size_t sz = memforge::value_type_size(rec.type);
        if (sz == 0) sz = 4;

        std::string liveVal = "<unreadable>";
        std::string hexStr;
        if (auto cur = _runtime->memory().read_bytes(rec.address, sz)) {
            hexStr = memforge::bytes_to_hex(cur.value());
            liveVal = memforge::scanner::MemoryScanner::decode_value(rec.type, cur.value());
        }

        auto fr = _runtime->scanner().get_freeze_at(rec.address);
        BOOL isFrozen = (fr.has_value() && fr->active) ? YES : NO;
        std::string fmode = fr.has_value() ? memforge::scanner::freeze_mode_to_string(fr->mode) : rec.freeze_mode;

        std::string modOffStr;
        if (!rec.module_name.empty()) {
            char buf[64];
            std::snprintf(buf, sizeof(buf), "+0x%llX", static_cast<unsigned long long>(rec.module_offset));
            modOffStr = rec.module_name + buf;
        } else if (auto mo = _runtime->offsets().offset_from_address(rec.address)) {
            modOffStr = formatModuleOffset(mo.value());
        }

        [arr addObject:@{
            @"address":      MFNS(memforge::hex_address(rec.address)),
            @"moduleOffset": MFNS(modOffStr),
            @"label":        MFNS(rec.label),
            @"type":         MFNS(memforge::value_type_to_string(rec.type)),
            @"savedValue":   MFNS(rec.saved_value),
            @"liveValue":    MFNS(liveVal),
            @"hex":          MFNS(hexStr),
            @"frozen":       @(isFrozen),
            @"freezeMode":   MFNS(fmode),
            @"isSaved":      @YES
        }];
    }

    for (const auto& fr : _runtime->scanner().list_freezes()) {
        if (!fr.active || seenAddrs.count(fr.address)) continue;
        std::string liveVal = memforge::scanner::MemoryScanner::decode_value(fr.type, fr.value_bytes);
        std::string hexStr  = memforge::bytes_to_hex(fr.value_bytes);
        size_t sz = memforge::value_type_size(fr.type);
        if (sz > 0) {
            if (auto cur = _runtime->memory().read_bytes(fr.address, sz)) {
                hexStr = memforge::bytes_to_hex(cur.value());
                liveVal = memforge::scanner::MemoryScanner::decode_value(fr.type, cur.value());
            }
        }
        std::string modOffStr;
        if (auto mo = _runtime->offsets().offset_from_address(fr.address)) {
            modOffStr = formatModuleOffset(mo.value());
        }
        [arr addObject:@{
            @"address":      MFNS(memforge::hex_address(fr.address)),
            @"moduleOffset": MFNS(modOffStr),
            @"label":        MFNS(fr.label.empty() ? ("Frozen " + memforge::hex_address(fr.address)) : fr.label),
            @"type":         MFNS(memforge::value_type_to_string(fr.type)),
            @"savedValue":   MFNS(memforge::scanner::MemoryScanner::decode_value(fr.type, fr.value_bytes)),
            @"liveValue":    MFNS(liveVal),
            @"hex":          MFNS(hexStr),
            @"frozen":       @YES,
            @"freezeMode":   MFNS(memforge::scanner::freeze_mode_to_string(fr.mode)),
            @"isSaved":      @NO
        }];
    }

    return arr;
}

// ==================== IL2CPP & Lua ====================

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

// ==================== Declarative Mod-Menu & Patches ====================

- (memforge::Address)resolveCheatEntryAddress:(const memforge::offsets::CheatTableEntry&)e {
    if (!_runtime) return 0;
    memforge::Address base = 0;
    if (!e.module_name.empty()) {
        auto r = _runtime->offsets().address_from_offset(e.module_name, e.offset);
        if (!r) return 0;
        base = r.value();
    } else {
        base = static_cast<memforge::Address>(e.offset);
    }
    if (!e.pointer_offsets.empty() && base != 0) {
        auto ch = _runtime->offsets().resolve_chain(base, e.pointer_offsets);
        return ch ? ch.value() : 0;
    }
    return base;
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
        double currentSlider = e.slider_min;
        try {
            if (!e.value_on.empty()) currentSlider = std::stod(e.value_on);
        } catch (...) {
        }
        [arr addObject:@{
            @"id":        MFNS(e.id),
            @"label":     MFNS(e.label),
            @"category":  MFNS(e.category),
            @"kind":      MFNS(e.kind),
            @"enabled":   @(e.enabled),
            @"sliderMin": @(e.slider_min),
            @"sliderMax": @(e.slider_max),
            @"sliderVal": @(currentSlider),
            @"valueOn":   MFNS(e.value_on)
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
        if (!b) return NO;
        _runtime->patcher().create_patch(e->id, e->label, e->module_name, e->offset, b.value(), e->aob_signature);
        return _runtime->patcher().set_enabled(e->id, enabled == YES).is_ok();
    }

    if (e->kind == "freeze") {
        memforge::Address addr = [self resolveCheatEntryAddress:*e];
        if (addr == 0) return NO;
        if (!enabled) {
            _runtime->scanner().remove_freeze_at(addr);
            return YES;
        }
        auto enc = memforge::scanner::MemoryScanner::encode_value(e->value_type, e->value_on);
        if (!enc) return NO;
        _runtime->memory().write_bytes(addr, enc.value(), "menu_freeze", true);
        _runtime->scanner().add_freeze(addr, e->value_type, enc.value(), 40, e->label);
        return YES;
    }

    if (e->kind == "value") {
        memforge::Address addr = [self resolveCheatEntryAddress:*e];
        if (addr == 0) return NO;
        const std::string& targetVal = enabled ? e->value_on : e->value_off;
        if (targetVal.empty()) return YES;
        auto enc = memforge::scanner::MemoryScanner::encode_value(e->value_type, targetVal);
        if (!enc) return NO;
        return _runtime->memory().write_bytes(addr, enc.value(), "menu_value", true).is_ok();
    }

    if (e->kind == "lua_button" && enabled && !e->lua_code.empty()) {
        return _runtime->lua().run_code(e->lua_code, e->label).is_ok();
    }

    return YES;
}

- (BOOL)setMenuSliderValue:(double)sliderValue forEntry:(NSString *)entryId {
    if (!_runtime || !entryId) return NO;
    auto e = _runtime->offsets().get_entry(entryId.UTF8String);
    if (!e) return NO;

    char buf[64];
    if (e->value_type == memforge::ValueType::Float32 || e->value_type == memforge::ValueType::Float64) {
        std::snprintf(buf, sizeof(buf), "%.4g", sliderValue);
    } else {
        std::snprintf(buf, sizeof(buf), "%lld", static_cast<long long>(sliderValue));
    }
    e->value_on = buf;
    _runtime->offsets().upsert_entry(*e);

    if (!e->lua_code.empty()) {
        std::string code = "SLIDER_VALUE = " + std::string(buf) + "\n" + e->lua_code;
        return _runtime->lua().run_code(code, e->label).is_ok();
    }

    memforge::Address addr = [self resolveCheatEntryAddress:*e];
    if (addr == 0) return NO;
    auto enc = memforge::scanner::MemoryScanner::encode_value(e->value_type, e->value_on);
    if (!enc) return NO;
    return _runtime->memory().write_bytes(addr, enc.value(), "menu_slider", true).is_ok();
}

- (BOOL)triggerMenuButton:(NSString *)entryId {
    if (!_runtime || !entryId) return NO;
    auto e = _runtime->offsets().get_entry(entryId.UTF8String);
    if (!e) return NO;
    if (!e->lua_code.empty()) {
        return _runtime->lua().run_code(e->lua_code, e->label).is_ok();
    }
    return [self toggleMenuEntry:entryId enabled:YES];
}

// ==================== Persistent Debug Log & Diagnostics ====================

- (NSArray<NSString *> *)recentLogs:(NSInteger)limit {
    return [self formattedLogs:limit];
}

- (NSArray<NSString *> *)formattedLogs:(NSInteger)limit {
    NSMutableArray<NSString *> *arr = [NSMutableArray array];
    size_t wanted = static_cast<size_t>(MAX(20, MIN(limit, 4096)));
    auto entries = memforge::Logger::instance().get_entries(0, 4096);
    size_t start = entries.size() > wanted ? (entries.size() - wanted) : 0;
    for (size_t i = start; i < entries.size(); ++i) {
        [arr addObject:MFNS(memforge::Logger::format_entry(entries[i]))];
    }
    return arr;
}

- (NSString *)debugLogFilePath {
    return MFNS(memforge::DebugTrace::instance().file_path());
}

- (BOOL)isDebugLogFileReady {
    return memforge::DebugTrace::instance().file_ready() ? YES : NO;
}

- (NSInteger)debugLogBytesWritten {
    return static_cast<NSInteger>(memforge::DebugTrace::instance().file_bytes());
}

- (BOOL)isDebugTraceEnabled {
    return memforge::DebugTrace::instance().enabled() ? YES : NO;
}

- (void)setDebugTraceEnabled:(BOOL)enabled {
    memforge::DebugTrace::instance().set_enabled(enabled == YES);
    MF_TRACE("ui.trace", enabled ? "Verbose DebugTrace enabled" : "Verbose DebugTrace disabled");
}

- (NSString *)fullDebugLogText {
    NSString *path = [self debugLogFilePath];
    if (path.length > 0 && [[NSFileManager defaultManager] fileExistsAtPath:path]) {
        NSData *data = [NSData dataWithContentsOfFile:path];
        if (data.length > 0) {
            // Cap returned UI/Share payload at last 512 KiB so giant logs never stall UIKit
            const NSUInteger maxBytes = 512 * 1024;
            NSData *slice = data.length > maxBytes
                                ? [data subdataWithRange:NSMakeRange(data.length - maxBytes, maxBytes)]
                                : data;
            NSString *str = [[NSString alloc] initWithData:slice encoding:NSUTF8StringEncoding];
            if (str.length > 0) return str;
        }
    }
    return [[self formattedLogs:1000] componentsJoinedByString:@"\n"];
}

- (void)clearLogs {
    memforge::Logger::instance().clear();
    NSString *path = [self debugLogFilePath];
    if (path.length > 0) {
        memforge::DebugTrace::instance().init_file(path.UTF8String, /*truncate=*/true, /*force=*/true);
    }
    MF_TRACE("ui.logs", "Cleared debug log buffer and truncated log file");
}

- (void)logUIEvent:(NSString *)event {
    if (!event || event.length == 0) return;
    MF_TRACE("ui", event.UTF8String);
}

// ==================== Screen Capture ====================

- (NSString *)captureScreenshotPNGBase64 {
    __block NSString *result = @"";
    void (^captureBlock)(void) = ^{
        UIWindow *targetWin = nil;
        for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
            if ([s isKindOfClass:[UIWindowScene class]]) {
                for (UIWindow *w in ((UIWindowScene *)s).windows) {
                    if (w.hidden || w.alpha < 0.01) continue;
                    if ([NSStringFromClass([w class]) containsString:@"MemForge"]) continue;
                    if (w.isKeyWindow) {
                        targetWin = w;
                        break;
                    }
                    if (!targetWin) targetWin = w;
                }
            }
            if (targetWin) break;
        }
        if (!targetWin) return;
        UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithBounds:targetWin.bounds];
        UIImage *img = [renderer imageWithActions:^(UIGraphicsImageRendererContext *ctx) {
            [targetWin drawViewHierarchyInRect:targetWin.bounds afterScreenUpdates:NO];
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
        [[MemForgeBridge shared] boot];
    }
}

#endif // __APPLE__
