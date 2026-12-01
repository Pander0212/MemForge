#ifdef __APPLE__

#import <Foundation/Foundation.h>
#include "core/il2cpp/il2cpp_manager.hpp"
#include "core/il2cpp/il2cpp_thread_scope.hpp"
#include "core/common/logger.hpp"

#include <thread>

// The third-party IL2CPP resolver headers use these without including them themselves.
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#if __has_include("third_party/ios-il2cpp-resolver/IL2CPP_Resolver.hpp")
#include "third_party/ios-il2cpp-resolver/IL2CPP_Resolver.hpp"
#define MEMFORGE_HAS_IL2CPP_RESOLVER 1
#endif

namespace memforge::il2cpp {

static inline std::string resolve_il2cpp_framework_path(const std::string& binary_name) {
    NSString* app_path = [[NSBundle mainBundle] bundlePath];
    NSString* bin_ns = [NSString stringWithUTF8String:binary_name.c_str()];
    NSString* full = nil;
    if ([bin_ns isEqualToString:@"UnityFramework"]) {
        full = [app_path stringByAppendingPathComponent:@"Frameworks/UnityFramework.framework/UnityFramework"];
    } else {
        full = [app_path stringByAppendingPathComponent:bin_ns];
    }
    return full ? std::string(full.UTF8String) : binary_name;
}

/// Initializes IOS-Il2cppResolver exactly once on a background thread using the bundle's UnityFramework path.
void start_ios_il2cpp_background_init(Il2CppManager& mgr, const MemForgeConfig& cfg) {
    static std::once_flag s_once;
    std::call_once(s_once, [&mgr, cfg]() {
        std::thread([&mgr, cfg]() {
            if (!mgr.detect_unity()) {
                return; // Non-Unity app: stay cleanly disabled
            }
            std::string fw_path = resolve_il2cpp_framework_path(cfg.il2cpp_binary_name);
            Logger::instance().info("il2cpp", "Background IL2CPP init for: " + fw_path);
#ifdef MEMFORGE_HAS_IL2CPP_RESOLVER
            bool ok = IL2CPP::Initialize(true, cfg.il2cpp_wait_time_sec, fw_path.c_str());
            if (!ok) {
                Logger::instance().warn("il2cpp", "IL2CPP::Initialize timed out or returned false for " + fw_path);
                return;
            }
            mgr.initialize_once();

            // BUG 1 FIX: this std::thread is NOT the il2cpp main thread. Every
            // il2cpp API below (GetAssemblies, FetchClasses, FetchFields,
            // FetchMethods, ClassFromType ...) reads GC/metadata state that the
            // runtime only exposes to threads registered with the domain; a call
            // from an unregistered thread makes il2cpp abort() -> SIGABRT.
            // Register this worker thread for the whole enumeration via RAII, so
            // no early-return path can skip the matching detach.
            Il2CppThreadScope il2cpp_scope;
            if (!il2cpp_scope.valid() || !il2cpp_scope.attached()) {
                Logger::instance().warn("il2cpp",
                    "Could not attach worker thread to il2cpp domain; skipping metadata sync to avoid abort()");
                return;
            }

            // Enumerate live Unity assemblies, classes, fields & methods into Il2CppManager
            size_t asm_count = 0;
            Unity::il2cppAssembly** assemblies = IL2CPP::Domain::GetAssemblies(&asm_count);
            size_t imported_classes = 0;
            if (assemblies && asm_count > 0) {
                for (size_t i = 0; i < asm_count; ++i) {
                    Unity::il2cppAssembly* a = assemblies[i];
                    if (!a || !a->m_pImage || !a->m_pImage->m_pNameNoExt) continue;
                    std::string asm_name = a->m_pImage->m_pName ? a->m_pImage->m_pName : a->m_pImage->m_pNameNoExt;

                    std::vector<Unity::il2cppClass*> raw_classes;
                    IL2CPP::Class::FetchClasses(&raw_classes, a->m_pImage->m_pNameNoExt, nullptr);
                    for (Unity::il2cppClass* c : raw_classes) {
                        if (!c || !c->m_pName) continue;
                        Il2CppClassDesc desc;
                        desc.assembly_name = asm_name;
                        desc.namespace_name = c->m_pNamespace ? c->m_pNamespace : "";
                        desc.name = c->m_pName;
                        desc.full_name = desc.namespace_name.empty() ? desc.name : (desc.namespace_name + "." + desc.name);
                        if (c->m_pParentClass && c->m_pParentClass->m_pName) {
                            std::string pns = c->m_pParentClass->m_pNamespace ? c->m_pParentClass->m_pNamespace : "";
                            desc.base_class = pns.empty() ? c->m_pParentClass->m_pName : (pns + "." + c->m_pParentClass->m_pName);
                        }

                        // BUG 1 FIX: force the class's static constructor / vtable
                        // init to run before touching its fields. FetchFields on an
                        // uninitialized il2cpp class dereferences not-yet-populated
                        // metadata and aborts the runtime.
                        il2cpp_scope.ensure_class_init(c);

                        std::vector<Unity::il2cppFieldInfo*> raw_fields;
                        IL2CPP::Class::FetchFields(c, &raw_fields);
                        for (Unity::il2cppFieldInfo* f : raw_fields) {
                            if (!f || !f->m_pName) continue;
                            Il2CppFieldDesc fd;
                            fd.name = f->m_pName;
                            fd.offset = f->m_iOffset >= 0 ? static_cast<Offset>(f->m_iOffset) : 0;
                            fd.declaring_class = desc.full_name;
                            if (f->m_pType) {
                                Unity::il2cppClass* tc = IL2CPP::Class::Utils::ClassFromType(f->m_pType);
                                fd.type_name = (tc && tc->m_pName) ? tc->m_pName : "Object";
                            }
                            desc.fields.push_back(std::move(fd));
                        }

                        std::vector<Unity::il2cppMethodInfo*> raw_methods;
                        IL2CPP::Class::FetchMethods(c, &raw_methods);
                        for (Unity::il2cppMethodInfo* m : raw_methods) {
                            if (!m || !m->m_pName) continue;
                            Il2CppMethodDesc md;
                            md.name = m->m_pName;
                            md.va = reinterpret_cast<Address>(m->m_pMethodPointer);
                            md.rva = static_cast<Offset>(IL2CPP::Class::Utils::GetMethodPointerRVA(c, m->m_pName, m->m_uArgsCount));
                            if (m->m_pReturnType) {
                                Unity::il2cppClass* rc = IL2CPP::Class::Utils::ClassFromType(m->m_pReturnType);
                                md.return_type = (rc && rc->m_pName) ? rc->m_pName : "Void";
                            }
                            desc.methods.push_back(std::move(md));
                        }

                        mgr.register_class(desc);
                        ++imported_classes;
                    }
                }
            }
            Logger::instance().info("il2cpp", "IOS-Il2cppResolver initialized; synced " +
                                                  std::to_string(imported_classes) + " live classes");
#else
            mgr.initialize_once();
#endif
        }).detach();
    });
}

} // namespace memforge::il2cpp

#endif // __APPLE__
