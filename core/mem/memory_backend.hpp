#pragma once

#include "core/common/types.hpp"

#include <functional>
#include <string>
#include <vector>

namespace memforge::mem {

struct TamperCheckFinding {
    std::string api_name;
    Address     symbol_address = 0;
    bool        appears_hooked = false;
    std::string detail;
};

/// Platform-independent Hardware/OS Abstraction Layer for process-local memory access.
/// Implemented by DarwinMachBackend on iOS arm64 and HostMemoryBackend on Windows/Linux/macOS tests.
class IMemoryBackend {
public:
    virtual ~IMemoryBackend() = default;

    virtual std::vector<MemoryRegion> list_regions() const = 0;
    virtual std::optional<MemoryRegion> query_region(Address addr) const = 0;

    virtual std::vector<ModuleInfo> list_modules() const = 0;
    virtual std::optional<ModuleInfo> get_module(const std::string& name) const = 0;

    /// Clean-room pointer validator (range check + readable region check).
    virtual bool is_valid_pointer(Address addr, Size min_bytes = 1) const = 0;

    /// Safe raw read into caller buffer.
    virtual Result<void> read_raw(Address addr, void* out_buf, Size size) const = 0;

    /// Direct raw write to an already-writable (RW) memory page (no vm_protect call).
    virtual Result<void> write_raw(Address addr, const void* data, Size size) = 0;

    /// Standard page protection change (may trigger app's vm_protect hook/monitor).
    virtual Result<uint32_t> protect(Address addr, Size size, uint32_t new_prot) = 0;

    /// Method B: Bypass app's hook on vm_protect via dlsym(RTLD_NEXT) / fresh dyld / direct syscall/MIG.
    virtual Result<uint32_t> protect_direct(Address addr, Size size, uint32_t new_prot) = 0;

    /// Method B: Bypass app's hook on mach_vm_write via direct symbol / MIG stub.
    virtual Result<void> write_direct(Address addr, const void* data, Size size) = 0;

    /// Method A: Rebind an imported symbol via GOT / lazy-pointer table without code-page vm_protect.
    virtual Result<void> rebind_got_symbol(const std::string& symbol_name,
                                           void* replacement,
                                           void** out_original) = 0;

    /// Inspects monitored Mach/VM APIs to detect whether the target installed tamper hooks.
    virtual std::vector<TamperCheckFinding> detect_tamper_checks() const = 0;
};

} // namespace memforge::mem
