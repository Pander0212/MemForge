#pragma once

#include <cstdint>

namespace memforge::il2cpp {

/// Function-pointer table mapping onto the il2cpp runtime's C exports that
/// deal with thread registration and class initialization.
///
/// On iOS these are bound (lazily, via dlsym(RTLD_DEFAULT, ...)) to the real
/// exports shipped inside UnityFramework:
///   il2cpp_domain_get / il2cpp_thread_current / il2cpp_thread_attach /
///   il2cpp_thread_detach / il2cpp_class_init
///
/// On the host test harness they can be bound to a simulator that reproduces
/// the runtime contract ("an il2cpp API call from a thread that was never
/// attached to the domain calls abort()"), so the RAII guard below can be
/// verified against an IL2CPP-like path without a real device.
struct Il2CppRuntimeHooks {
    void* (*domain_get)()           = nullptr; ///< il2cpp_domain_get
    void* (*thread_current)()       = nullptr; ///< il2cpp_thread_current (null => not attached)
    void* (*thread_attach)(void*)   = nullptr; ///< il2cpp_thread_attach(domain)
    void  (*thread_detach)(void*)   = nullptr; ///< il2cpp_thread_detach(thread)
    void  (*class_init)(void*)      = nullptr; ///< il2cpp_class_init(klass)
};

/// Installs/replaces the active runtime hook table and returns the previous one.
/// Passing an all-null table clears any resolved hooks (used by tests).
Il2CppRuntimeHooks set_runtime_hooks(const Il2CppRuntimeHooks& hooks);

/// Returns the active runtime hooks. On iOS, if nothing has been installed yet,
/// this resolves the real il2cpp C exports via dlsym on first use.
Il2CppRuntimeHooks get_runtime_hooks();

/// RAII guard that registers the *calling* thread with the il2cpp domain for
/// its entire lifetime.
///
/// Every std::thread that reaches into il2cpp (FetchClasses / FetchFields /
/// FetchMethods / find_objects / call_method / field scans ...) MUST create
/// one of these before its first il2cpp call. Construction attaches the thread
/// to the domain (only if it is not already attached); destruction detaches it
/// again (only if this guard performed the attach). Because attach/detach are
/// bound to the object lifetime, no early return / exception path can leak a
/// missing detach.
///
/// Attaching is skipped cleanly when the runtime is unavailable (null domain),
/// so the guard is safe to construct on non-Unity apps and on the host.
class Il2CppThreadScope {
public:
    Il2CppThreadScope();
    ~Il2CppThreadScope();

    Il2CppThreadScope(const Il2CppThreadScope&)            = delete;
    Il2CppThreadScope& operator=(const Il2CppThreadScope&) = delete;

    /// True when the calling thread is registered with the domain for the
    /// duration of this scope (either we attached it, or it was already
    /// attached).
    bool attached() const { return attached_; }

    /// True when a live il2cpp domain was found; il2cpp calls are only safe
    /// while this is true.
    bool valid() const { return domain_ != nullptr; }

    void* domain() const { return domain_; }

    /// Runs il2cpp_class_init(klass) before the first field/method access of a
    /// class. Classes whose static constructor has not run yet otherwise crash
    /// the runtime on field access. No-op on null klass or missing hook.
    void ensure_class_init(void* klass) const;

private:
    Il2CppRuntimeHooks hooks_{};
    void* domain_      = nullptr;
    void* thread_      = nullptr;
    bool  owns_attach_ = false; ///< did WE attach (and therefore must detach)?
    bool  attached_    = false; ///< is the thread attached for this scope?
};

} // namespace memforge::il2cpp
