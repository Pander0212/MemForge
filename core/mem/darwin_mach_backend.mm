#ifdef __APPLE__

#include "core/mem/darwin_mach_backend.hpp"
#include "core/common/logger.hpp"

#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <TargetConditionals.h>
#if !TARGET_OS_IPHONE
// <mach/mach_vm.h> is explicitly unsupported in the iOS SDK; iOS uses the vm_* equivalents below
// (vm_address_t is 64-bit on arm64, so the semantics are identical).
#include <mach/mach_vm.h>
#endif
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <cstring>

#if __has_include("third_party/titanox/libtitanox/fishhook/fishhook.h")
#include "third_party/titanox/libtitanox/fishhook/fishhook.h"
#define MEMFORGE_HAS_FISHHOOK 1
#endif

namespace memforge::mem {

namespace {

uint32_t mach_prot_to_flags(vm_prot_t p) {
    uint32_t f = PROT_NONE_FLAG;
    if (p & VM_PROT_READ)    f |= PROT_READ_FLAG;
    if (p & VM_PROT_WRITE)   f |= PROT_WRITE_FLAG;
    if (p & VM_PROT_EXECUTE) f |= PROT_EXEC_FLAG;
    return f;
}

vm_prot_t flags_to_mach_prot(uint32_t f) {
    vm_prot_t p = VM_PROT_NONE;
    if (f & PROT_READ_FLAG)  p |= VM_PROT_READ;
    if (f & PROT_WRITE_FLAG) p |= VM_PROT_WRITE;
    if (f & PROT_EXEC_FLAG)  p |= VM_PROT_EXECUTE;
    return p;
}

using MachVmProtectFn = kern_return_t (*)(vm_map_t, mach_vm_address_t, mach_vm_size_t, boolean_t, vm_prot_t);
using MachVmWriteFn   = kern_return_t (*)(vm_map_t, mach_vm_address_t, vm_offset_t, mach_msg_type_number_t);

// ---- Portable VM primitives: mach_vm_* on macOS, vm_* on iOS (mach_vm.h unavailable) ----
kern_return_t mf_vm_region_recurse(mach_vm_address_t* addr, mach_vm_size_t* size, natural_t* depth,
                                   vm_region_recurse_info_t info, mach_msg_type_number_t* count) {
#if TARGET_OS_IPHONE
    vm_address_t a = static_cast<vm_address_t>(*addr);
    vm_size_t sz = 0;
    kern_return_t kr = vm_region_recurse_64(mach_task_self(), &a, &sz, depth, info, count);
    *addr = static_cast<mach_vm_address_t>(a);
    *size = static_cast<mach_vm_size_t>(sz);
    return kr;
#else
    return mach_vm_region_recurse(mach_task_self(), addr, size, depth, info, count);
#endif
}

kern_return_t mf_vm_read_overwrite(mach_vm_address_t addr, mach_vm_size_t size, void* out, mach_vm_size_t* out_size) {
#if TARGET_OS_IPHONE
    vm_size_t got = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(), static_cast<vm_address_t>(addr),
                                         static_cast<vm_size_t>(size),
                                         reinterpret_cast<vm_address_t>(out), &got);
    *out_size = static_cast<mach_vm_size_t>(got);
    return kr;
#else
    return mach_vm_read_overwrite(mach_task_self(), addr, size, reinterpret_cast<mach_vm_address_t>(out), out_size);
#endif
}

kern_return_t mf_vm_protect(vm_map_t task, mach_vm_address_t addr, mach_vm_size_t size, boolean_t set_max, vm_prot_t prot) {
#if TARGET_OS_IPHONE
    return vm_protect(task, static_cast<vm_address_t>(addr), static_cast<vm_size_t>(size), set_max, prot);
#else
    return mach_vm_protect(task, addr, size, set_max, prot);
#endif
}

kern_return_t mf_vm_write(vm_map_t task, mach_vm_address_t addr, vm_offset_t data, mach_msg_type_number_t count) {
#if TARGET_OS_IPHONE
    return vm_write(task, static_cast<vm_address_t>(addr), data, count);
#else
    return mach_vm_write(task, addr, data, count);
#endif
}

std::string basename_of(const char* path) {
    if (!path) return "";
    const char* slash = std::strrchr(path, '/');
    return slash ? std::string(slash + 1) : std::string(path);
}

Size compute_macho_image_size(const struct mach_header_64* hdr) {
    if (!hdr || hdr->magic != MH_MAGIC_64) return 0;
    const uint8_t* ptr = reinterpret_cast<const uint8_t*>(hdr) + sizeof(struct mach_header_64);
    uint64_t max_end = 0;
    for (uint32_t i = 0; i < hdr->ncmds; ++i) {
        const auto* cmd = reinterpret_cast<const struct load_command*>(ptr);
        if (cmd->cmd == LC_SEGMENT_64) {
            const auto* seg = reinterpret_cast<const struct segment_command_64*>(ptr);
            if (std::strcmp(seg->segname, "__PAGEZERO") != 0) {
                uint64_t seg_end = seg->vmaddr + seg->vmsize;
                if (seg_end > max_end) max_end = seg_end;
            }
        }
        ptr += cmd->cmdsize;
    }
    return static_cast<Size>(max_end);
}

} // namespace

DarwinMachBackend::DarwinMachBackend() {
    // Resolve original system library symbols via RTLD_NEXT / libsystem_kernel handle
    direct_vm_protect_fn_ = dlsym(RTLD_NEXT, "mach_vm_protect");
    direct_vm_write_fn_   = dlsym(RTLD_NEXT, "mach_vm_write");
    if (!direct_vm_protect_fn_ || !direct_vm_write_fn_) {
        void* libsys = dlopen("/usr/lib/system/libsystem_kernel.dylib", RTLD_LAZY | RTLD_NOLOAD);
        if (libsys) {
            if (!direct_vm_protect_fn_) direct_vm_protect_fn_ = dlsym(libsys, "mach_vm_protect");
            if (!direct_vm_write_fn_)   direct_vm_write_fn_   = dlsym(libsys, "mach_vm_write");
        }
    }
}

std::vector<MemoryRegion> DarwinMachBackend::list_regions() const {
    std::vector<MemoryRegion> regions;
    mach_vm_address_t addr = 0;
    mach_vm_size_t size = 0;
    natural_t depth = 1;
    while (true) {
        vm_region_submap_info_data_64_t info{};
        mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
        kern_return_t kr = mf_vm_region_recurse(
            &addr, &size, &depth,
            reinterpret_cast<vm_region_recurse_info_t>(&info), &count);
        if (kr != KERN_SUCCESS) break;
        if (info.is_submap) {
            ++depth;
            continue;
        }
        MemoryRegion r;
        r.start = static_cast<Address>(addr);
        r.size = static_cast<Size>(size);
        r.protection = mach_prot_to_flags(info.protection);
        r.max_protection = mach_prot_to_flags(info.max_protection);
        regions.push_back(std::move(r));
        addr += size;
    }
    return regions;
}

std::optional<MemoryRegion> DarwinMachBackend::query_region(Address target) const {
    mach_vm_address_t addr = static_cast<mach_vm_address_t>(target);
    mach_vm_size_t size = 0;
    natural_t depth = 1;
    vm_region_submap_info_data_64_t info{};
    mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
    kern_return_t kr = mf_vm_region_recurse(
        &addr, &size, &depth,
        reinterpret_cast<vm_region_recurse_info_t>(&info), &count);
    if (kr != KERN_SUCCESS) return std::nullopt;
    if (target < addr || target >= addr + size) return std::nullopt;
    MemoryRegion r;
    r.start = static_cast<Address>(addr);
    r.size = static_cast<Size>(size);
    r.protection = mach_prot_to_flags(info.protection);
    r.max_protection = mach_prot_to_flags(info.max_protection);
    return r;
}

std::vector<ModuleInfo> DarwinMachBackend::list_modules() const {
    std::vector<ModuleInfo> mods;
    uint32_t count = _dyld_image_count();
    mods.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        const char* path = _dyld_get_image_name(i);
        const struct mach_header* hdr = _dyld_get_image_header(i);
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        ModuleInfo m;
        m.path = path ? path : "";
        m.name = basename_of(path);
        m.base = reinterpret_cast<Address>(hdr);
        m.slide = slide;
        m.size = compute_macho_image_size(reinterpret_cast<const struct mach_header_64*>(hdr));
        mods.push_back(std::move(m));
    }
    return mods;
}

std::optional<ModuleInfo> DarwinMachBackend::get_module(const std::string& name) const {
    auto mods = list_modules();
    for (const auto& m : mods) {
        if (m.name == name || m.path.find(name) != std::string::npos) {
            return m;
        }
    }
    return std::nullopt;
}

bool DarwinMachBackend::is_valid_pointer(Address addr, Size min_bytes) const {
    // Valid user-space arm64 virtual address bounds on iOS
    if (addr < 0x100000000ULL || addr > 0x00007FFFFFFFFFFFULL || min_bytes == 0) {
        return false;
    }
    auto reg = query_region(addr);
    if (!reg.has_value() || !reg->is_readable()) return false;
    return (addr + min_bytes) <= reg->end();
}

Result<void> DarwinMachBackend::read_raw(Address addr, void* out_buf, Size size) const {
    if (!out_buf || size == 0) {
        return Result<void>::err("INVALID_ARG", "Null buffer or zero size");
    }
    mach_vm_size_t out_size = 0;
    kern_return_t kr = mf_vm_read_overwrite(
        static_cast<mach_vm_address_t>(addr),
        static_cast<mach_vm_size_t>(size),
        out_buf,
        &out_size);
    if (kr != KERN_SUCCESS || out_size != size) {
        return Result<void>::err("MACH_READ_FAILED",
                                 "mach_vm_read_overwrite failed at " + hex_address(addr) + " (kr=" + std::to_string(kr) + ")",
                                 "Verify address is mapped and readable using list_regions");
    }
    return Result<void>::ok();
}

Result<void> DarwinMachBackend::write_raw(Address addr, const void* data, Size size) {
    if (!data || size == 0) {
        return Result<void>::err("INVALID_ARG", "Null data or zero size");
    }
    auto reg = query_region(addr);
    if (!reg.has_value() || !reg->is_writable() || (addr + size) > reg->end()) {
        return Result<void>::err("NOT_WRITABLE", "Target page is not writable",
                                 "Select a write method supporting page protection updates");
    }
    std::memcpy(reinterpret_cast<void*>(addr), data, size);
    return Result<void>::ok();
}

Result<uint32_t> DarwinMachBackend::protect(Address addr, Size size, uint32_t new_prot) {
    auto reg = query_region(addr);
    uint32_t old_prot = reg ? reg->protection : PROT_READ_FLAG;
    kern_return_t kr = mf_vm_protect(mach_task_self(),
                                     static_cast<mach_vm_address_t>(addr),
                                     static_cast<mach_vm_size_t>(size),
                                     FALSE,
                                     flags_to_mach_prot(new_prot) | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        return Result<uint32_t>::err("MACH_PROTECT_FAILED",
                                     "mach_vm_protect failed (kr=" + std::to_string(kr) + ")",
                                     "On jailed iOS, RWX pages may require VM_PROT_COPY or GOT rebinding");
    }
    return Result<uint32_t>::ok(old_prot);
}

Result<uint32_t> DarwinMachBackend::protect_direct(Address addr, Size size, uint32_t new_prot) {
    auto reg = query_region(addr);
    uint32_t old_prot = reg ? reg->protection : PROT_READ_FLAG;
    auto fn = reinterpret_cast<MachVmProtectFn>(direct_vm_protect_fn_);
    if (!fn) fn = &mf_vm_protect;
    kern_return_t kr = fn(mach_task_self(),
                          static_cast<mach_vm_address_t>(addr),
                          static_cast<mach_vm_size_t>(size),
                          FALSE,
                          flags_to_mach_prot(new_prot) | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        return Result<uint32_t>::err("DIRECT_PROTECT_FAILED",
                                     "Direct mach_vm_protect failed (kr=" + std::to_string(kr) + ")",
                                     "Fallback to Method A (GOT) or verify page permissions");
    }
    return Result<uint32_t>::ok(old_prot);
}

Result<void> DarwinMachBackend::write_direct(Address addr, const void* data, Size size) {
    auto fn = reinterpret_cast<MachVmWriteFn>(direct_vm_write_fn_);
    if (!fn) fn = &mf_vm_write;
    kern_return_t kr = fn(mach_task_self(),
                          static_cast<mach_vm_address_t>(addr),
                          reinterpret_cast<vm_offset_t>(data),
                          static_cast<mach_msg_type_number_t>(size));
    if (kr != KERN_SUCCESS) {
        return Result<void>::err("DIRECT_WRITE_FAILED",
                                 "Direct mach_vm_write failed (kr=" + std::to_string(kr) + ")",
                                 "Ensure target page is writable first");
    }
    return Result<void>::ok();
}

Result<void> DarwinMachBackend::rebind_got_symbol(const std::string& symbol_name,
                                                  void* replacement,
                                                  void** out_original) {
#ifdef MEMFORGE_HAS_FISHHOOK
    struct rebinding reb;
    reb.name = symbol_name.c_str();
    reb.replacement = replacement;
    reb.replaced = out_original;

    // Do NOT use the global rebind_symbols(): it walks EVERY loaded image, and
    // on iOS 15+ fishhook faults (SIGSEGV in perform_rebinding_with_section)
    // while parsing dyld-shared-cache system images that use the chained-fixups
    // linkedit format. Restrict rebinding to the main executable and the app
    // bundle's own frameworks (main binary + UnityFramework etc.) — that is
    // where the game's call sites live, and those are regular Mach-O images.
    std::string bundle_dir;
    @autoreleasepool {
        NSString* bp = [[NSBundle mainBundle] bundlePath];
        if (bp) bundle_dir = bp.UTF8String;
    }

    uint32_t count = _dyld_image_count();
    int applied = 0;
    for (uint32_t i = 0; i < count; ++i) {
        const char* name = _dyld_get_image_name(i);
        if (!name) continue;
        bool is_main = (i == 0);
        bool in_bundle = !bundle_dir.empty() && std::strstr(name, bundle_dir.c_str()) != nullptr;
        if (!is_main && !in_bundle) continue; // skip system / shared-cache images

        const struct mach_header* hdr = _dyld_get_image_header(i);
        if (!hdr) continue;
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        rebind_symbols_image(const_cast<void*>(static_cast<const void*>(hdr)), slide, &reb, 1);
        ++applied;
    }

    if (applied == 0) {
        return Result<void>::err("FISHHOOK_NO_IMAGE",
                                 "No app-bundle image found to rebind symbol " + symbol_name,
                                 "Symbol may be inlined/commpage-resolved; GOT rebinding cannot hook it");
    }
    return Result<void>::ok();
#else
    (void)symbol_name; (void)replacement; (void)out_original;
    return Result<void>::err("FISHHOOK_UNAVAILABLE", "fishhook not linked in this build",
                             "Enable Titanox/fishhook in CMake/Theos build");
#endif
}

std::vector<TamperCheckFinding> DarwinMachBackend::detect_tamper_checks() const {
    const char* apis[] = {"vm_protect", "mach_vm_protect", "mach_vm_write", "task_for_pid"};
    std::vector<TamperCheckFinding> findings;
    for (const char* name : apis) {
        TamperCheckFinding f;
        f.api_name = name;
        void* sym = dlsym(RTLD_DEFAULT, name);
        f.symbol_address = reinterpret_cast<Address>(sym);
        if (sym) {
            Dl_info info{};
            if (dladdr(sym, &info) && info.dli_fname) {
                std::string fname(info.dli_fname);
                bool in_sys = (fname.find("libsystem_kernel") != std::string::npos);
                f.appears_hooked = !in_sys;
                f.detail = in_sys ? ("Resolved in " + fname) : ("Unexpected owner image: " + fname);
            } else {
                f.detail = "Resolved (no dladdr image info)";
            }
        } else {
            f.detail = "Symbol not found";
        }
        findings.push_back(std::move(f));
    }
    return findings;
}

} // namespace memforge::mem

#endif // __APPLE__
