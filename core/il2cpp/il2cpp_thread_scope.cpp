#include "core/il2cpp/il2cpp_thread_scope.hpp"
#include "core/common/logger.hpp"

#include <mutex>

#ifdef __APPLE__
#include <dlfcn.h>
#endif

namespace memforge::il2cpp {

namespace {

std::mutex           g_hooks_mutex;
Il2CppRuntimeHooks   g_hooks{};
bool                 g_hooks_resolved = false;

#ifdef __APPLE__
/// Resolves the real il2cpp C exports out of whatever image (UnityFramework)
/// provides them. RTLD_DEFAULT walks every loaded image, so this works whether
/// il2cpp is statically linked into the main binary or shipped as a framework.
Il2CppRuntimeHooks resolve_real_hooks() {
    Il2CppRuntimeHooks h{};
    h.domain_get     = reinterpret_cast<void* (*)()>(dlsym(RTLD_DEFAULT, "il2cpp_domain_get"));
    h.thread_current = reinterpret_cast<void* (*)()>(dlsym(RTLD_DEFAULT, "il2cpp_thread_current"));
    h.thread_attach  = reinterpret_cast<void* (*)(void*)>(dlsym(RTLD_DEFAULT, "il2cpp_thread_attach"));
    h.thread_detach  = reinterpret_cast<void  (*)(void*)>(dlsym(RTLD_DEFAULT, "il2cpp_thread_detach"));
    h.class_init     = reinterpret_cast<void  (*)(void*)>(dlsym(RTLD_DEFAULT, "il2cpp_class_init"));
    return h;
}
#endif

Il2CppRuntimeHooks active_hooks() {
    std::lock_guard<std::mutex> lk(g_hooks_mutex);
    if (!g_hooks_resolved) {
#ifdef __APPLE__
        g_hooks = resolve_real_hooks();
#endif
        g_hooks_resolved = true;
    }
    return g_hooks;
}

} // namespace

Il2CppRuntimeHooks set_runtime_hooks(const Il2CppRuntimeHooks& hooks) {
    std::lock_guard<std::mutex> lk(g_hooks_mutex);
    Il2CppRuntimeHooks prev = g_hooks;
    g_hooks          = hooks;
    g_hooks_resolved = true; // caller-installed hooks suppress auto dlsym resolution
    return prev;
}

Il2CppRuntimeHooks get_runtime_hooks() {
    return active_hooks();
}

Il2CppThreadScope::Il2CppThreadScope() {
    hooks_ = active_hooks();

    if (!hooks_.domain_get) {
        return; // Runtime not present (non-Unity app / host without simulator).
    }
    domain_ = hooks_.domain_get();
    if (!domain_) {
        return; // Domain not initialized yet; nothing safe to do.
    }

    // Already registered on this thread? (e.g. il2cpp's own main thread, or a
    // nested scope.) Then we must NOT attach again and must NOT detach on exit,
    // or we would unregister a thread the runtime still owns.
    if (hooks_.thread_current && hooks_.thread_current() != nullptr) {
        attached_    = true;
        owns_attach_ = false;
        return;
    }

    if (hooks_.thread_attach) {
        thread_      = hooks_.thread_attach(domain_);
        attached_    = (thread_ != nullptr);
        owns_attach_ = attached_;
        if (attached_) {
            Logger::instance().info("il2cpp", "Worker thread attached to il2cpp domain");
        }
    }
}

Il2CppThreadScope::~Il2CppThreadScope() {
    if (owns_attach_ && thread_ && hooks_.thread_detach) {
        hooks_.thread_detach(thread_);
        Logger::instance().info("il2cpp", "Worker thread detached from il2cpp domain");
    }
}

void Il2CppThreadScope::ensure_class_init(void* klass) const {
    if (klass && hooks_.class_init) {
        hooks_.class_init(klass);
    }
}

} // namespace memforge::il2cpp
