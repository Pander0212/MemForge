#include "core/mem/host_memory_backend.hpp"
#include "core/common/logger.hpp"

#include <algorithm>
#include <cstring>

namespace memforge::mem {

HostMemoryBackend::HostMemoryBackend() = default;

void HostMemoryBackend::register_region(const MemoryRegion& region) {
    std::lock_guard<std::mutex> lk(mutex_);
    regions_.push_back(region);
}

void HostMemoryBackend::clear_regions() {
    std::lock_guard<std::mutex> lk(mutex_);
    regions_.clear();
}

void HostMemoryBackend::register_module(const ModuleInfo& mod) {
    std::lock_guard<std::mutex> lk(mutex_);
    modules_.push_back(mod);
}

void HostMemoryBackend::register_got_slot(const std::string& symbol_name, void** slot_ptr) {
    std::lock_guard<std::mutex> lk(mutex_);
    got_slots_[symbol_name] = slot_ptr;
}

void HostMemoryBackend::set_vm_protect_observer(std::function<void()> cb) {
    std::lock_guard<std::mutex> lk(mutex_);
    vm_protect_observer_ = std::move(cb);
}

void HostMemoryBackend::set_vm_write_observer(std::function<void()> cb) {
    std::lock_guard<std::mutex> lk(mutex_);
    vm_write_observer_ = std::move(cb);
}

std::vector<MemoryRegion> HostMemoryBackend::list_regions() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return regions_;
}

std::optional<MemoryRegion> HostMemoryBackend::query_region(Address addr) const {
    std::lock_guard<std::mutex> lk(mutex_);
    for (const auto& r : regions_) {
        if (addr >= r.start && addr < r.end()) {
            return r;
        }
    }
    return std::nullopt;
}

std::vector<ModuleInfo> HostMemoryBackend::list_modules() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return modules_;
}

std::optional<ModuleInfo> HostMemoryBackend::get_module(const std::string& name) const {
    std::lock_guard<std::mutex> lk(mutex_);
    for (const auto& m : modules_) {
        if (m.name == name || m.path.find(name) != std::string::npos) {
            return m;
        }
    }
    return std::nullopt;
}

bool HostMemoryBackend::is_valid_pointer(Address addr, Size min_bytes) const {
    if (addr < 0x10000 || min_bytes == 0) return false;
    auto reg = query_region(addr);
    if (!reg.has_value() || !reg->is_readable()) return false;
    return (addr + min_bytes) <= reg->end();
}

Result<void> HostMemoryBackend::read_raw(Address addr, void* out_buf, Size size) const {
    if (!out_buf || size == 0) {
        return Result<void>::err("INVALID_ARG", "Buffer is null or size is 0", "Pass a valid non-empty buffer");
    }
    if (!is_valid_pointer(addr, size)) {
        return Result<void>::err("INVALID_ADDRESS",
                                 "Address " + hex_address(addr) + " is not in a readable region",
                                 "Call list_regions or verify pointer via offset_from_address before reading");
    }
    std::memcpy(out_buf, reinterpret_cast<const void*>(addr), size);
    return Result<void>::ok();
}

Result<void> HostMemoryBackend::write_raw(Address addr, const void* data, Size size) {
    if (!data || size == 0) {
        return Result<void>::err("INVALID_ARG", "Data pointer is null or size is 0", "Pass valid data bytes");
    }
    auto reg = query_region(addr);
    if (!reg.has_value() || (addr + size) > reg->end()) {
        return Result<void>::err("INVALID_ADDRESS",
                                 "Address " + hex_address(addr) + " out of mapped region bounds",
                                 "Inspect list_regions to confirm the valid range");
    }
    if (!reg->is_writable()) {
        return Result<void>::err("NOT_WRITABLE",
                                 "Region at " + hex_address(addr) + " is not writable (prot=" + std::to_string(reg->protection) + ")",
                                 "Switch write method (rtld/patch_detector/restore) or use GOT rebinding for code");
    }
    std::memcpy(reinterpret_cast<void*>(addr), data, size);
    return Result<void>::ok();
}

Result<uint32_t> HostMemoryBackend::protect(Address addr, Size size, uint32_t new_prot) {
    std::function<void()> obs;
    uint32_t old_prot = PROT_NONE_FLAG;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        obs = vm_protect_observer_;
        bool found = false;
        for (auto& r : regions_) {
            if (addr >= r.start && (addr + size) <= r.end()) {
                old_prot = r.protection;
                r.protection = new_prot;
                found = true;
                break;
            }
        }
        if (!found) {
            return Result<uint32_t>::err("INVALID_REGION",
                                         "No region covers " + hex_address(addr),
                                         "Check list_regions first");
        }
    }
    if (obs) obs();
    return Result<uint32_t>::ok(old_prot);
}

Result<uint32_t> HostMemoryBackend::protect_direct(Address addr, Size size, uint32_t new_prot) {
    // Direct path invokes underlying protection change without routing through hooked vm_protect observer
    std::lock_guard<std::mutex> lk(mutex_);
    for (auto& r : regions_) {
        if (addr >= r.start && (addr + size) <= r.end()) {
            uint32_t old_prot = r.protection;
            r.protection = new_prot;
            return Result<uint32_t>::ok(old_prot);
        }
    }
    return Result<uint32_t>::err("INVALID_REGION", "No region covers " + hex_address(addr),
                                 "Verify target address");
}

Result<void> HostMemoryBackend::write_direct(Address addr, const void* data, Size size) {
    if (!data || size == 0) {
        return Result<void>::err("INVALID_ARG", "Invalid write data", "Provide non-empty bytes");
    }
    auto reg = query_region(addr);
    if (!reg.has_value() || (addr + size) > reg->end()) {
        return Result<void>::err("INVALID_ADDRESS", "Address outside mapped regions", "Check list_regions");
    }
    std::memcpy(reinterpret_cast<void*>(addr), data, size);
    return Result<void>::ok();
}

Result<void> HostMemoryBackend::rebind_got_symbol(const std::string& symbol_name,
                                                  void* replacement,
                                                  void** out_original) {
    std::lock_guard<std::mutex> lk(mutex_);
    auto it = got_slots_.find(symbol_name);
    if (it == got_slots_.end() || it->second == nullptr) {
        return Result<void>::err("SYMBOL_NOT_FOUND",
                                 "GOT symbol '" + symbol_name + "' not registered",
                                 "Verify exported symbol name via dump_symbols");
    }
    if (out_original) {
        *out_original = *(it->second);
    }
    *(it->second) = replacement;
    Logger::instance().info("mem", "GOT rebind succeeded for symbol: " + symbol_name);
    return Result<void>::ok();
}

std::vector<TamperCheckFinding> HostMemoryBackend::detect_tamper_checks() const {
    std::lock_guard<std::mutex> lk(mutex_);
    std::vector<TamperCheckFinding> findings;
    findings.push_back(TamperCheckFinding{
        "vm_protect", 0, static_cast<bool>(vm_protect_observer_),
        vm_protect_observer_ ? "Observer/hook active on standard protect path" : "Clean"
    });
    findings.push_back(TamperCheckFinding{
        "mach_vm_protect", 0, static_cast<bool>(vm_protect_observer_),
        vm_protect_observer_ ? "Observer/hook active on standard protect path" : "Clean"
    });
    findings.push_back(TamperCheckFinding{
        "mach_vm_write", 0, static_cast<bool>(vm_write_observer_),
        vm_write_observer_ ? "Observer/hook active on standard write path" : "Clean"
    });
    findings.push_back(TamperCheckFinding{
        "task_for_pid", 0, false, "Clean"
    });
    return findings;
}

} // namespace memforge::mem
