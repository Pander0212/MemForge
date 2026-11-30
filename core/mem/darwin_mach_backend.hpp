#pragma once

#include "core/mem/memory_backend.hpp"

namespace memforge::mem {

/// Native iOS arm64 Mach-VM & dyld backend (compiled on __APPLE__).
class DarwinMachBackend : public IMemoryBackend {
public:
    DarwinMachBackend();
    ~DarwinMachBackend() override = default;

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
    void* direct_vm_protect_fn_ = nullptr;
    void* direct_vm_write_fn_ = nullptr;
};

} // namespace memforge::mem
