#ifdef __APPLE__

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "core/common/debug_trace.hpp"
#include "core/common/logger.hpp"
#include "core/stealth/stealth_manager.hpp"

#include <mutex>
#include <unordered_map>
#include <vector>

#if __has_include("third_party/titanox/libtitanox/fishhook/fishhook.h")
#include "third_party/titanox/libtitanox/fishhook/fishhook.h"
#define MEMFORGE_HAS_FISHHOOK 1
#endif

namespace memforge::stealth {

void ensure_ios_early_stealth_and_log_init();

namespace {

thread_local int tl_stealth_depth = 0;

struct StealthReentrancyGuard {
    StealthReentrancyGuard() noexcept { ++tl_stealth_depth; }
    ~StealthReentrancyGuard() noexcept { --tl_stealth_depth; }
};

inline bool should_bypass_stealth(const char* path = nullptr) noexcept {
    if (tl_stealth_depth > 0 || Logger::in_logger_call()) {
        return true;
    }
    if (path && ::strstr(path, "memforge_debug.log") != nullptr) {
        return true;
    }
    return false;
}

// Genuine system function pointers resolved BEFORE fishhook touches any GOT
uint32_t (*orig_dyld_image_count)(void) = nullptr;
const char* (*orig_dyld_get_image_name)(uint32_t) = nullptr;
const struct mach_header* (*orig_dyld_get_image_header)(uint32_t) = nullptr;
intptr_t (*orig_dyld_get_image_vmaddr_slide)(uint32_t) = nullptr;
int (*orig_dladdr)(const void*, Dl_info*) = nullptr;
void* (*orig_dlsym)(void*, const char*) = nullptr;

int (*orig_open)(const char*, int, ...) = nullptr;
ssize_t (*orig_read)(int, void*, size_t) = nullptr;
int (*orig_close)(int) = nullptr;
int (*orig_stat)(const char*, struct stat*) = nullptr;
int (*orig_fstat)(int, struct stat*) = nullptr;
int (*orig_lstat)(const char*, struct stat*) = nullptr;
int (*orig_access)(const char*, int) = nullptr;
FILE* (*orig_fopen)(const char*, const char*) = nullptr;
void* (*orig_mmap)(void*, size_t, int, int, int, off_t) = nullptr;
char* (*orig_getenv)(const char*) = nullptr;
pid_t (*orig_fork)(void) = nullptr;

void resolve_original_libc_symbols() {
    static std::once_flag s_sym_once;
    std::call_once(s_sym_once, []() {
        orig_dyld_image_count            = reinterpret_cast<decltype(orig_dyld_image_count)>(dlsym(RTLD_DEFAULT, "_dyld_image_count"));
        orig_dyld_get_image_name         = reinterpret_cast<decltype(orig_dyld_get_image_name)>(dlsym(RTLD_DEFAULT, "_dyld_get_image_name"));
        orig_dyld_get_image_header       = reinterpret_cast<decltype(orig_dyld_get_image_header)>(dlsym(RTLD_DEFAULT, "_dyld_get_image_header"));
        orig_dyld_get_image_vmaddr_slide = reinterpret_cast<decltype(orig_dyld_get_image_vmaddr_slide)>(dlsym(RTLD_DEFAULT, "_dyld_get_image_vmaddr_slide"));
        orig_dladdr                      = reinterpret_cast<decltype(orig_dladdr)>(dlsym(RTLD_DEFAULT, "dladdr"));
        orig_dlsym                       = reinterpret_cast<decltype(orig_dlsym)>(dlsym(RTLD_DEFAULT, "dlsym"));
        orig_open                        = reinterpret_cast<decltype(orig_open)>(dlsym(RTLD_DEFAULT, "open"));
        orig_read                        = reinterpret_cast<decltype(orig_read)>(dlsym(RTLD_DEFAULT, "read"));
        orig_close                       = reinterpret_cast<decltype(orig_close)>(dlsym(RTLD_DEFAULT, "close"));
        orig_stat                        = reinterpret_cast<decltype(orig_stat)>(dlsym(RTLD_DEFAULT, "stat"));
        orig_fstat                       = reinterpret_cast<decltype(orig_fstat)>(dlsym(RTLD_DEFAULT, "fstat"));
        orig_lstat                       = reinterpret_cast<decltype(orig_lstat)>(dlsym(RTLD_DEFAULT, "lstat"));
        orig_access                      = reinterpret_cast<decltype(orig_access)>(dlsym(RTLD_DEFAULT, "access"));
        orig_fopen                       = reinterpret_cast<decltype(orig_fopen)>(dlsym(RTLD_DEFAULT, "fopen"));
        orig_mmap                        = reinterpret_cast<decltype(orig_mmap)>(dlsym(RTLD_DEFAULT, "mmap"));
        orig_getenv                      = reinterpret_cast<decltype(orig_getenv)>(dlsym(RTLD_DEFAULT, "getenv"));
        orig_fork                        = reinterpret_cast<decltype(orig_fork)>(dlsym(RTLD_DEFAULT, "fork"));
    });
}

struct ShadowFdState {
    std::string path;
    std::vector<uint8_t> bytes;
    size_t offset = 0;
};
std::mutex g_fd_mutex;
std::unordered_map<int, ShadowFdState> g_shadow_fds;

std::vector<uint32_t> build_visible_dyld_indices() {
    auto& mgr = StealthManager::global_instance();
    uint32_t total = orig_dyld_image_count ? orig_dyld_image_count() : 0;
    std::vector<uint32_t> visible_indices;
    visible_indices.reserve(total);

    for (uint32_t i = 0; i < total; ++i) {
        const char* name = orig_dyld_get_image_name ? orig_dyld_get_image_name(i) : nullptr;
        std::string sname = name ? name : "";
        if (!mgr.should_hide_image(sname)) {
            visible_indices.push_back(i);
        }
    }
    return visible_indices;
}

uint32_t mf_dyld_image_count(void) {
    if (should_bypass_stealth()) {
        return orig_dyld_image_count ? orig_dyld_image_count() : 0;
    }
    StealthReentrancyGuard guard;
    auto& mgr = StealthManager::global_instance();
    uint32_t total = orig_dyld_image_count ? orig_dyld_image_count() : 0;
    if (!mgr.is_method_active(StealthMethod::HideDyldImages)) {
        return total;
    }
    std::vector<DyldImageEntry> raw;
    raw.reserve(total);
    for (uint32_t i = 0; i < total; ++i) {
        const char* name = orig_dyld_get_image_name ? orig_dyld_get_image_name(i) : nullptr;
        const struct mach_header* hdr = orig_dyld_get_image_header ? orig_dyld_get_image_header(i) : nullptr;
        raw.push_back(DyldImageEntry{name ? name : "", reinterpret_cast<Address>(hdr), 0});
    }
    auto visible = mgr.filter_dyld_images(raw);
    return static_cast<uint32_t>(visible.size());
}

const char* mf_dyld_get_image_name(uint32_t idx) {
    if (should_bypass_stealth()) {
        return orig_dyld_get_image_name ? orig_dyld_get_image_name(idx) : nullptr;
    }
    StealthReentrancyGuard guard;
    auto& mgr = StealthManager::global_instance();
    if (!mgr.is_method_active(StealthMethod::HideDyldImages)) {
        return orig_dyld_get_image_name ? orig_dyld_get_image_name(idx) : nullptr;
    }
    auto visible = build_visible_dyld_indices();
    if (idx >= visible.size()) return nullptr;
    return orig_dyld_get_image_name ? orig_dyld_get_image_name(visible[idx]) : nullptr;
}

const struct mach_header* mf_dyld_get_image_header(uint32_t idx) {
    if (should_bypass_stealth()) {
        return orig_dyld_get_image_header ? orig_dyld_get_image_header(idx) : nullptr;
    }
    StealthReentrancyGuard guard;
    auto& mgr = StealthManager::global_instance();
    if (!mgr.is_method_active(StealthMethod::HideDyldImages)) {
        return orig_dyld_get_image_header ? orig_dyld_get_image_header(idx) : nullptr;
    }
    auto visible = build_visible_dyld_indices();
    if (idx >= visible.size()) return nullptr;
    return orig_dyld_get_image_header ? orig_dyld_get_image_header(visible[idx]) : nullptr;
}

intptr_t mf_dyld_get_image_vmaddr_slide(uint32_t idx) {
    if (should_bypass_stealth()) {
        return orig_dyld_get_image_vmaddr_slide ? orig_dyld_get_image_vmaddr_slide(idx) : 0;
    }
    StealthReentrancyGuard guard;
    auto& mgr = StealthManager::global_instance();
    if (!mgr.is_method_active(StealthMethod::HideDyldImages)) {
        return orig_dyld_get_image_vmaddr_slide ? orig_dyld_get_image_vmaddr_slide(idx) : 0;
    }
    auto visible = build_visible_dyld_indices();
    if (idx >= visible.size()) return 0;
    return orig_dyld_get_image_vmaddr_slide ? orig_dyld_get_image_vmaddr_slide(visible[idx]) : 0;
}

int mf_dladdr(const void* addr, Dl_info* info) {
    int rc = orig_dladdr ? orig_dladdr(addr, info) : 0;
    if (should_bypass_stealth()) return rc;
    StealthReentrancyGuard guard;
    if (rc != 0 && info && info->dli_fname) {
        if (StealthManager::global_instance().should_mask_symbol_lookup(info->dli_fname)) {
            std::memset(info, 0, sizeof(Dl_info));
            return 0;
        }
    }
    return rc;
}

void* mf_dlsym(void* handle, const char* symbol) {
    if (!should_bypass_stealth()) {
        StealthReentrancyGuard guard;
        if (symbol && StealthManager::global_instance().should_mask_symbol_lookup(symbol)) {
            return nullptr;
        }
    }
    return orig_dlsym ? orig_dlsym(handle, symbol) : nullptr;
}

int mf_stat(const char* path, struct stat* st) {
    if (path && !should_bypass_stealth(path)) {
        StealthReentrancyGuard guard;
        auto& mgr = StealthManager::global_instance();
        if (mgr.intercept_path_exists(path)) {
            errno = ENOENT;
            return -1;
        }
        int rc = orig_stat ? orig_stat(path, st) : -1;
        if (rc == 0 && st) {
            if (auto orig_sz = mgr.intercept_file_size(path)) {
                st->st_size = static_cast<off_t>(*orig_sz);
            }
        }
        return rc;
    }
    return orig_stat ? orig_stat(path, st) : -1;
}

int mf_lstat(const char* path, struct stat* st) {
    if (path && !should_bypass_stealth(path)) {
        StealthReentrancyGuard guard;
        if (StealthManager::global_instance().intercept_path_exists(path)) {
            errno = ENOENT;
            return -1;
        }
    }
    return orig_lstat ? orig_lstat(path, st) : -1;
}

int mf_access(const char* path, int mode) {
    if (path && !should_bypass_stealth(path)) {
        StealthReentrancyGuard guard;
        if (StealthManager::global_instance().intercept_path_exists(path)) {
            errno = ENOENT;
            return -1;
        }
    }
    return orig_access ? orig_access(path, mode) : -1;
}

FILE* mf_fopen(const char* path, const char* mode) {
    if (path && !should_bypass_stealth(path)) {
        StealthReentrancyGuard guard;
        if (StealthManager::global_instance().intercept_path_exists(path)) {
            errno = ENOENT;
            return nullptr;
        }
    }
    return orig_fopen ? orig_fopen(path, mode) : nullptr;
}

int mf_fstat(int fd, struct stat* st) {
    int rc = orig_fstat ? orig_fstat(fd, st) : -1;
    if (rc == 0 && st && !should_bypass_stealth()) {
        StealthReentrancyGuard guard;
        std::lock_guard<std::mutex> lk(g_fd_mutex);
        auto it = g_shadow_fds.find(fd);
        if (it != g_shadow_fds.end()) {
            st->st_size = static_cast<off_t>(it->second.bytes.size());
        }
    }
    return rc;
}

int mf_open(const char* path, int flags, ...) {
    mode_t mode = 0;
    bool has_mode = (flags & O_CREAT) != 0;
    if (has_mode) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, int));
        va_end(ap);
    }
    if (path && !should_bypass_stealth(path)) {
        StealthReentrancyGuard guard;
        auto& mgr = StealthManager::global_instance();
        if (mgr.intercept_path_exists(path)) {
            errno = ENOENT;
            return -1;
        }
        int fd = orig_open ? (has_mode ? orig_open(path, flags, mode) : orig_open(path, flags)) : -1;
        if (fd >= 0) {
            if (auto shadow = mgr.intercept_file_read(path)) {
                std::lock_guard<std::mutex> lk(g_fd_mutex);
                g_shadow_fds[fd] = ShadowFdState{path, std::move(*shadow), 0};
            }
        }
        return fd;
    }
    return orig_open ? (has_mode ? orig_open(path, flags, mode) : orig_open(path, flags)) : -1;
}

ssize_t mf_read(int fd, void* buf, size_t count) {
    if (!should_bypass_stealth()) {
        StealthReentrancyGuard guard;
        std::lock_guard<std::mutex> lk(g_fd_mutex);
        auto it = g_shadow_fds.find(fd);
        if (it != g_shadow_fds.end()) {
            auto& st = it->second;
            if (st.offset >= st.bytes.size()) return 0;
            size_t avail = std::min(count, st.bytes.size() - st.offset);
            std::memcpy(buf, st.bytes.data() + st.offset, avail);
            st.offset += avail;
            return static_cast<ssize_t>(avail);
        }
    }
    return orig_read ? orig_read(fd, buf, count) : -1;
}

int mf_close(int fd) {
    if (!should_bypass_stealth()) {
        StealthReentrancyGuard guard;
        std::lock_guard<std::mutex> lk(g_fd_mutex);
        g_shadow_fds.erase(fd);
    }
    return orig_close ? orig_close(fd) : -1;
}

void* mf_mmap(void* addr, size_t len, int prot, int flags, int fd, off_t off) {
    if (!should_bypass_stealth() && fd >= 0) {
        StealthReentrancyGuard guard;
        std::lock_guard<std::mutex> lk(g_fd_mutex);
        auto it = g_shadow_fds.find(fd);
        if (it != g_shadow_fds.end() && (prot & PROT_READ)) {
            void* mem = orig_mmap ? orig_mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0) : MAP_FAILED;
            if (mem != MAP_FAILED) {
                size_t start = static_cast<size_t>(off);
                if (start < it->second.bytes.size()) {
                    size_t copy_len = std::min(len, it->second.bytes.size() - start);
                    std::memcpy(mem, it->second.bytes.data() + start, copy_len);
                }
                return mem;
            }
        }
    }
    return orig_mmap ? orig_mmap(addr, len, prot, flags, fd, off) : MAP_FAILED;
}

char* mf_getenv(const char* name) {
    if (name && !should_bypass_stealth()) {
        StealthReentrancyGuard guard;
        if (StealthManager::global_instance().should_mask_env(name)) {
            return nullptr;
        }
    }
    return orig_getenv ? orig_getenv(name) : nullptr;
}

pid_t mf_fork(void) {
    if (!should_bypass_stealth()) {
        StealthReentrancyGuard guard;
        if (StealthManager::global_instance().is_any_enabled()) {
            errno = ENOSYS;
            return -1;
        }
    }
    return orig_fork ? orig_fork() : -1;
}

static BOOL (*orig_fileExistsAtPath)(id, SEL, NSString*) = nullptr;

static BOOL mf_fileExistsAtPath(id self, SEL _cmd, NSString* path) {
    if (path) {
        const char* cpath = path.UTF8String;
        if (cpath && !should_bypass_stealth(cpath)) {
            StealthReentrancyGuard guard;
            if (StealthManager::global_instance().intercept_path_exists(cpath)) {
                return NO;
            }
        }
    }
    return orig_fileExistsAtPath ? orig_fileExistsAtPath(self, _cmd, path) : NO;
}

static BOOL (*orig_canOpenURL)(id, SEL, NSURL*) = nullptr;

static BOOL mf_canOpenURL(id self, SEL _cmd, NSURL* url) {
    if (url && !should_bypass_stealth()) {
        StealthReentrancyGuard guard;
        NSString* scheme = url.scheme;
        if (scheme && scheme.UTF8String &&
            StealthManager::global_instance().should_mask_url_scheme(scheme.UTF8String)) {
            return NO;
        }
    }
    return orig_canOpenURL ? orig_canOpenURL(self, _cmd, url) : NO;
}

static void init_early_debug_log() {
    static std::once_flag s_log_once;
    std::call_once(s_log_once, []() {
        resolve_original_libc_symbols();
        StealthReentrancyGuard guard;

        std::string docs_dir;
        const char* home = orig_getenv ? orig_getenv("HOME") : ::getenv("HOME");
        if (home && *home) {
            docs_dir = std::string(home) + "/Documents";
        } else {
            @autoreleasepool {
                NSArray<NSString*>* docs =
                    NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
                if (docs.count > 0 && docs.firstObject.UTF8String) {
                    docs_dir = docs.firstObject.UTF8String;
                }
            }
        }

        bool opened = false;
        if (!docs_dir.empty()) {
            ::mkdir(docs_dir.c_str(), 0755);
            std::string mf_dir = docs_dir + "/MemForge";
            ::mkdir(mf_dir.c_str(), 0755);

            std::string primary_log = docs_dir + "/memforge_debug.log";
            std::string mirror_log  = mf_dir + "/memforge_debug.log";
            opened = DebugTrace::instance().init_file(primary_log, /*truncate=*/false);
            if (opened) {
                DebugTrace::instance().init_mirror_file(mirror_log, /*truncate=*/false);
            } else {
                opened = DebugTrace::instance().init_file(mirror_log, /*truncate=*/false);
            }
        }

        if (!opened) {
            const char* tmp = orig_getenv ? orig_getenv("TMPDIR") : ::getenv("TMPDIR");
            std::string tmp_dir = (tmp && *tmp) ? std::string(tmp) : "/tmp";
            if (!tmp_dir.empty() && tmp_dir.back() == '/') tmp_dir.pop_back();
            DebugTrace::instance().init_file(tmp_dir + "/memforge_debug.log", /*truncate=*/false);
        }

        MF_TRACE("boot", "constructor(101) early stealth & debug log init reached");
    });
}

static void install_early_stealth_hooks() {
    static std::once_flag s_once;
    std::call_once(s_once, []() {
        resolve_original_libc_symbols();
        StealthReentrancyGuard guard;
        MF_TRACE_FN("install app-scoped GOT + NSFileManager/UIApplication early stealth hooks");
        auto& mgr = StealthManager::global_instance();

        mgr.enable_early_anti_detection();

        std::string bundle_dir;
        @autoreleasepool {
            NSString* exec_path = [[NSBundle mainBundle] executablePath];
            NSString* bundle_path = [[NSBundle mainBundle] bundlePath];
            if (bundle_path && bundle_path.UTF8String) {
                bundle_dir = bundle_path.UTF8String;
            }
            if (exec_path && bundle_path) {
                NSString* backup_path = [bundle_path stringByAppendingPathComponent:@".orig_exec_backup"];
                if ([[NSFileManager defaultManager] fileExistsAtPath:backup_path]) {
                    mgr.register_shadow_file_backup(exec_path.UTF8String, backup_path.UTF8String);
                }
            }
        }

#ifdef MEMFORGE_HAS_FISHHOOK
        // Identify our own dylib's mach_header so we NEVER rebind MemForge itself,
        // and restrict fishhook to app-bundle images (never iOS 15+ shared-cache system images).
        Dl_info own_info{};
        const void* own_hdr = (orig_dladdr && orig_dladdr(reinterpret_cast<const void*>(&ensure_ios_early_stealth_and_log_init), &own_info))
                                  ? own_info.dli_fbase
                                  : nullptr;

        struct rebinding rebs[] = {
            {"_dyld_image_count",            (void*)mf_dyld_image_count,            nullptr},
            {"_dyld_get_image_name",         (void*)mf_dyld_get_image_name,         nullptr},
            {"_dyld_get_image_header",       (void*)mf_dyld_get_image_header,       nullptr},
            {"_dyld_get_image_vmaddr_slide", (void*)mf_dyld_get_image_vmaddr_slide, nullptr},
            {"dladdr",                       (void*)mf_dladdr,                      nullptr},
            {"dlsym",                        (void*)mf_dlsym,                       nullptr},
            {"open",                         (void*)mf_open,                        nullptr},
            {"read",                         (void*)mf_read,                        nullptr},
            {"close",                        (void*)mf_close,                       nullptr},
            {"stat",                         (void*)mf_stat,                        nullptr},
            {"fstat",                        (void*)mf_fstat,                       nullptr},
            {"lstat",                        (void*)mf_lstat,                       nullptr},
            {"access",                       (void*)mf_access,                      nullptr},
            {"fopen",                        (void*)mf_fopen,                       nullptr},
            {"mmap",                         (void*)mf_mmap,                        nullptr},
            {"getenv",                       (void*)mf_getenv,                      nullptr},
            {"fork",                         (void*)mf_fork,                        nullptr}
        };

        uint32_t total = orig_dyld_image_count ? orig_dyld_image_count() : 0;
        for (uint32_t i = 0; i < total; ++i) {
            const char* name = orig_dyld_get_image_name ? orig_dyld_get_image_name(i) : nullptr;
            const struct mach_header* hdr = orig_dyld_get_image_header ? orig_dyld_get_image_header(i) : nullptr;
            if (!name || !hdr) continue;
            if (own_hdr && static_cast<const void*>(hdr) == own_hdr) continue; // skip MemForge itself
            bool is_main = (i == 0);
            bool in_bundle = !bundle_dir.empty() && ::strstr(name, bundle_dir.c_str()) != nullptr;
            if (!is_main && !in_bundle) continue; // skip dyld shared-cache system frameworks

            intptr_t slide = orig_dyld_get_image_vmaddr_slide ? orig_dyld_get_image_vmaddr_slide(i) : 0;
            rebind_symbols_image(const_cast<void*>(static_cast<const void*>(hdr)),
                                 slide, rebs, sizeof(rebs) / sizeof(rebs[0]));
        }
#endif

        Method m = class_getInstanceMethod([NSFileManager class], @selector(fileExistsAtPath:));
        if (m) {
            orig_fileExistsAtPath = reinterpret_cast<BOOL (*)(id, SEL, NSString*)>(
                method_setImplementation(m, reinterpret_cast<IMP>(mf_fileExistsAtPath)));
        }

        Method cu = class_getInstanceMethod([UIApplication class], @selector(canOpenURL:));
        if (cu) {
            orig_canOpenURL = reinterpret_cast<BOOL (*)(id, SEL, NSURL*)>(
                method_setImplementation(cu, reinterpret_cast<IMP>(mf_canOpenURL)));
        }

        Logger::instance().info("stealth", "Early constructor(101) GOT & NSFileManager/UIApplication stealth hooks installed");
    });
}

} // namespace

uint32_t raw_dyld_image_count() {
    resolve_original_libc_symbols();
    return orig_dyld_image_count ? orig_dyld_image_count() : _dyld_image_count();
}

const char* raw_dyld_get_image_name(uint32_t idx) {
    resolve_original_libc_symbols();
    return orig_dyld_get_image_name ? orig_dyld_get_image_name(idx) : _dyld_get_image_name(idx);
}

const struct mach_header* raw_dyld_get_image_header(uint32_t idx) {
    resolve_original_libc_symbols();
    return orig_dyld_get_image_header ? orig_dyld_get_image_header(idx) : _dyld_get_image_header(idx);
}

intptr_t raw_dyld_get_image_slide(uint32_t idx) {
    resolve_original_libc_symbols();
    return orig_dyld_get_image_vmaddr_slide ? orig_dyld_get_image_vmaddr_slide(idx) : _dyld_get_image_vmaddr_slide(idx);
}

void ensure_ios_early_stealth_and_log_init() {
    init_early_debug_log();
    install_early_stealth_hooks();
}

} // namespace memforge::stealth

__attribute__((constructor(101)))
static void memforge_early_stealth_init(void) {
    memforge::stealth::ensure_ios_early_stealth_and_log_init();
}

#endif // __APPLE__
