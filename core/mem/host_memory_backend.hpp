#pragma once

#include "core/mem/memory_backend.hpp"

#include <functional>
#include <mutex>
#include <unordered_map>

namespace memforge::mem {

/// Host-platform memory backend for compiling and executing real unit tests
/// against in-process targets (such as DummyGame) on Windows, Linux, and macOS.
class HostMemoryBackend : public IMemoryBackend {
public:
    HostMemoryBackend();
    ~HostMemoryBackend() override = default;

    /// Register an explicit in-process region (e.g. DummyGame structs or simulated code page).
    void register_region(const MemoryRegion& region);
    void clear_regions();

    /// Register a simulated/real module with base & slide for ASLR offset tests.
    void register_module(const ModuleInfo& mod);

    /// Register a simulated GOT slot for testing Write Method A (GOT rebinding).
    void register_got_slot(const std::string& symbol_name, void** slot_ptr);

    /// Install callbacks simulating an app's FakeTamperDetector observing standard vm_protect / vm_write.
    void set_vm_protect_observer(std::function<void()> cb);
    void set_vm_write_observer(std::function<void()> cb);

    std::vector<MemoryRegion> list_regions() const override;
    std::optional<MemoryRegion> query_region(Address addr) const override;

    std::vector<ModuleInfo> list_modules() const override;
    std::optional<ModuleInfo> get_module(const std::string& name) const override;

    bool is_valid_pointer(Address addr, Size min_bytes = 1) const override;

    Result<void> read_raw(Address addr, void* out_buf, Size size) const override;
    Result<void> write_raw(Address addr, const void* data, Size size) override;

    Result<uint32_t> protect(Address addr, Size size, uint32_t new_prot) override;
    Result<uint32_t> protect_direct(Address addr, Size size, uint32_t new_prot) override;
    Result<void> write_direct(Address addr, const void* data, Size size) override;

    Result<void> rebind_got_symbol(const std::string& symbol_name,
                                   void* replacement,
                                   void** out_original) override;

    std::vector<TamperCheckFinding> detect_tamper_checks() const override;

private:
    mutable std::mutex mutex_;
    std::vector<MemoryRegion> regions_;
    std::vector<ModuleInfo> modules_;
    std::unordered_map<std::string, void**> got_slots_;
    std::function<void()> vm_protect_observer_;
    std::function<void()> vm_write_observer_;
};

} // namespace memforge::mem
