#ifdef __APPLE__

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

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

namespace {

// Original function pointers populated via fishhook GOT rebinding (preserves code prologue bytes!)
uint32_t (*orig_dyld_image_count)(void) = nullptr;
const char* (*orig_dyld_get_image_name)(uint32_t) = nullptr;
const struct mach_header* (*orig_dyld_get_image_header)(uint32_t) = nullptr;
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

// Track open file descriptors that map to a Weg-B shadow original file copy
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
    std::vector<DyldImageEntry> raw;
    raw.reserve(total);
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
    auto& mgr = StealthManager::global_instance();
    if (!mgr.is_method_active(StealthMethod::HideDyldImages)) {
        return orig_dyld_get_image_name ? orig_dyld_get_image_name(idx) : nullptr;
    }
    auto visible = build_visible_dyld_indices();
    if (idx >= visible.size()) return nullptr;
    return orig_dyld_get_image_name ? orig_dyld_get_image_name(visible[idx]) : nullptr;
}

const struct mach_header* mf_dyld_get_image_header(uint32_t idx) {
    auto& mgr = StealthManager::global_instance();
    if (!mgr.is_method_active(StealthMethod::HideDyldImages)) {
        return orig_dyld_get_image_header ? orig_dyld_get_image_header(idx) : nullptr;
    }
    auto visible = build_visible_dyld_indices();
    if (idx >= visible.size()) return nullptr;
    return orig_dyld_get_image_header ? orig_dyld_get_image_header(visible[idx]) : nullptr;
}

int mf_dladdr(const void* addr, Dl_info* info) {
    int rc = orig_dladdr ? orig_dladdr(addr, info) : 0;
    if (rc != 0 && info && info->dli_fname) {
        if (StealthManager::global_instance().should_mask_symbol_lookup(info->dli_fname)) {
            std::memset(info, 0, sizeof(Dl_info));
            return 0;
        }
    }
    return rc;
}

void* mf_dlsym(void* handle, const char* symbol) {
    if (symbol && StealthManager::global_instance().should_mask_symbol_lookup(symbol)) {
        return nullptr;
    }
    return orig_dlsym ? orig_dlsym(handle, symbol) : nullptr;
}

int mf_stat(const char* path, struct stat* st) {
    if (path) {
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
    if (path && StealthManager::global_instance().intercept_path_exists(path)) {
        errno = ENOENT;
        return -1;
    }
    return orig_lstat ? orig_lstat(path, st) : -1;
}

int mf_access(const char* path, int mode) {
    if (path && StealthManager::global_instance().intercept_path_exists(path)) {
        errno = ENOENT;
        return -1;
    }
    return orig_access ? orig_access(path, mode) : -1;
}

FILE* mf_fopen(const char* path, const char* mode) {
    if (path && StealthManager::global_instance().intercept_path_exists(path)) {
        errno = ENOENT;
        return nullptr;
    }
    return orig_fopen ? orig_fopen(path, mode) : nullptr;
}

int mf_fstat(int fd, struct stat* st) {
    int rc = orig_fstat ? orig_fstat(fd, st) : -1;
    if (rc == 0 && st) {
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
    if (path) {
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
    {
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
    {
        std::lock_guard<std::mutex> lk(g_fd_mutex);
        g_shadow_fds.erase(fd);
    }
    return orig_close ? orig_close(fd) : -1;
}

void* mf_mmap(void* addr, size_t len, int prot, int flags, int fd, off_t off) {
    {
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

// getenv hook: hide DYLD_INSERT_LIBRARIES & friends that reveal injection.
char* mf_getenv(const char* name) {
    if (name && StealthManager::global_instance().should_mask_env(name)) {
        return nullptr; // Report the variable as unset, exactly as on a clean device.
    }
    return orig_getenv ? orig_getenv(name) : nullptr;
}

// fork hook: on a non-jailbroken (sandboxed) device fork() is denied; jailbreak
// checks call it expecting failure. Mimic the clean-device result while active.
pid_t mf_fork(void) {
    if (StealthManager::global_instance().is_any_enabled()) {
        errno = ENOSYS;
        return -1;
    }
    return orig_fork ? orig_fork() : -1;
}

// Objective-C NSFileManager fileExistsAtPath: swizzle
static BOOL (*orig_fileExistsAtPath)(id, SEL, NSString*) = nullptr;

static BOOL mf_fileExistsAtPath(id self, SEL _cmd, NSString* path) {
    if (path && StealthManager::global_instance().intercept_path_exists(path.UTF8String)) {
        return NO;
    }
    return orig_fileExistsAtPath ? orig_fileExistsAtPath(self, _cmd, path) : NO;
}

// -[UIApplication canOpenURL:] swizzle: report cydia:// sileo:// zbra:// filza://
// etc. as not installed, matching a clean device.
static BOOL (*orig_canOpenURL)(id, SEL, NSURL*) = nullptr;

static BOOL mf_canOpenURL(id self, SEL _cmd, NSURL* url) {
    if (url) {
        NSString* scheme = url.scheme;
        if (scheme && StealthManager::global_instance().should_mask_url_scheme(scheme.UTF8String)) {
            return NO;
        }
    }
    return orig_canOpenURL ? orig_canOpenURL(self, _cmd, url) : NO;
}

void install_early_stealth_hooks() {
    static std::once_flag s_once;
    std::call_once(s_once, []() {
        auto& mgr = StealthManager::global_instance();

        // BUG 2 FIX: activate the anti-detection methods NOW, inside the earliest
        // constructor, BEFORE the host game runs its jailbreak startup check.
        // Previously the hooks below were installed but every method was inert
        // (passthrough), so the injected dylib stayed visible in the dyld image
        // list and the game's JB check flagged a clean device. Activating here
        // makes image / symbol / path / scheme / env hiding live at load time.
        mgr.enable_early_anti_detection();

        // Automatically register an original-binary shadow backup if inject_and_sign.sh --backup-orig stored one
        NSString* exec_path = [[NSBundle mainBundle] executablePath];
        NSString* bundle_path = [[NSBundle mainBundle] bundlePath];
        if (exec_path && bundle_path) {
            NSString* backup_path = [bundle_path stringByAppendingPathComponent:@".orig_exec_backup"];
            if ([[NSFileManager defaultManager] fileExistsAtPath:backup_path]) {
                mgr.register_shadow_file_backup(exec_path.UTF8String, backup_path.UTF8String);
            }
        }

#ifdef MEMFORGE_HAS_FISHHOOK
        struct rebinding rebs[] = {
            {"_dyld_image_count",       (void*)mf_dyld_image_count,       (void**)&orig_dyld_image_count},
            {"_dyld_get_image_name",    (void*)mf_dyld_get_image_name,    (void**)&orig_dyld_get_image_name},
            {"_dyld_get_image_header",  (void*)mf_dyld_get_image_header,  (void**)&orig_dyld_get_image_header},
            {"dladdr",                  (void*)mf_dladdr,                 (void**)&orig_dladdr},
            {"dlsym",                   (void*)mf_dlsym,                  (void**)&orig_dlsym},
            {"open",                    (void*)mf_open,                   (void**)&orig_open},
            {"read",                    (void*)mf_read,                   (void**)&orig_read},
            {"close",                   (void*)mf_close,                  (void**)&orig_close},
            {"stat",                    (void*)mf_stat,                   (void**)&orig_stat},
            {"fstat",                   (void*)mf_fstat,                  (void**)&orig_fstat},
            {"lstat",                   (void*)mf_lstat,                  (void**)&orig_lstat},
            {"access",                  (void*)mf_access,                 (void**)&orig_access},
            {"fopen",                   (void*)mf_fopen,                  (void**)&orig_fopen},
            {"mmap",                    (void*)mf_mmap,                   (void**)&orig_mmap},
            {"getenv",                  (void*)mf_getenv,                 (void**)&orig_getenv},
            {"fork",                    (void*)mf_fork,                   (void**)&orig_fork}
        };
        rebind_symbols(rebs, sizeof(rebs) / sizeof(rebs[0]));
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

} // namespace memforge::stealth

/// Priority 101 runs BEFORE MemForge's main constructor(200) and BEFORE the host app's main()/startup checks.
__attribute__((constructor(101)))
static void memforge_early_stealth_init(void) {
    @autoreleasepool {
        memforge::stealth::install_early_stealth_hooks();
    }
}

#endif // __APPLE__
