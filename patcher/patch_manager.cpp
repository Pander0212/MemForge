#include "patcher/patch_manager.hpp"
#include "core/common/logger.hpp"

namespace memforge::patcher {

PatchManager::PatchManager(mem::MemoryManager& mem) : mem_(mem) {}

Result<Address> PatchManager::resolve_module_offset(const std::string& module_name, Offset offset) const {
    auto mod = mem_.get_module(module_name);
    if (!mod.has_value()) {
        return Result<Address>::err("MODULE_NOT_FOUND",
                                    "Module '" + module_name + "' is not loaded",
                                    "Call list_modules to see exact loaded image names");
    }
    return Result<Address>::ok(mod->base + static_cast<Address>(offset));
}

Result<PatchEntry> PatchManager::create_patch(const std::string& id,
                                              const std::string& label,
                                              const std::string& module_name,
                                              Offset offset,
                                              const std::vector<uint8_t>& patch_bytes,
                                              const std::string& aob_signature) {
    if (id.empty() || patch_bytes.empty()) {
        return Result<PatchEntry>::err("INVALID_ARG", "Patch ID and patch bytes must be non-empty",
                                       "Provide a unique patch ID and hex patch bytes");
    }
    auto addr_res = resolve_module_offset(module_name, offset);
    if (!addr_res) return Result<PatchEntry>::err(addr_res.error());
    Address addr = addr_res.value();

    auto orig_res = mem_.read_bytes(addr, patch_bytes.size());
    if (!orig_res) return Result<PatchEntry>::err(orig_res.error());

    PatchEntry entry;
    entry.id = id;
    entry.label = label.empty() ? id : label;
    entry.module_name = module_name;
    entry.offset = offset;
    entry.resolved_address = addr;
    entry.patch_bytes = patch_bytes;
    entry.original_bytes = std::move(orig_res.value());
    entry.aob_signature = aob_signature;
    entry.enabled = false;

    std::lock_guard<std::mutex> lk(mutex_);
    patches_[id] = entry;
    return Result<PatchEntry>::ok(entry);
}

Result<PatchEntry> PatchManager::create_patch_at_address(const std::string& id,
                                                         const std::string& label,
                                                         Address address,
                                                         const std::vector<uint8_t>& patch_bytes) {
    if (id.empty() || patch_bytes.empty()) {
        return Result<PatchEntry>::err("INVALID_ARG", "Patch ID and bytes required");
    }
    auto orig_res = mem_.read_bytes(address, patch_bytes.size());
    if (!orig_res) return Result<PatchEntry>::err(orig_res.error());

    std::string mod_name;
    Offset mod_off = 0;
    for (const auto& m : mem_.list_modules()) {
        if (address >= m.base && address < m.base + m.size) {
            mod_name = m.name;
            mod_off = static_cast<Offset>(address - m.base);
            break;
        }
    }

    PatchEntry entry;
    entry.id = id;
    entry.label = label.empty() ? id : label;
    entry.module_name = mod_name;
    entry.offset = mod_off;
    entry.resolved_address = address;
    entry.patch_bytes = patch_bytes;
    entry.original_bytes = std::move(orig_res.value());
    entry.enabled = false;

    std::lock_guard<std::mutex> lk(mutex_);
    patches_[id] = entry;
    return Result<PatchEntry>::ok(entry);
}

Result<PatchEntry> PatchManager::nop_instructions(const std::string& id, Address address, size_t count) {
    if (count == 0 || count > 256) {
        return Result<PatchEntry>::err("INVALID_COUNT", "NOP instruction count must be 1..256");
    }
    std::vector<uint8_t> nops;
    nops.reserve(count * 4);
    for (size_t i = 0; i < count; ++i) {
        nops.push_back(0x1F);
        nops.push_back(0x20);
        nops.push_back(0x03);
        nops.push_back(0xD5);
    }
    auto entry = create_patch_at_address(id, "NOP x" + std::to_string(count), address, nops);
    if (!entry) return entry;
    auto en = set_enabled(id, true);
    if (!en) return Result<PatchEntry>::err(en.error());
    auto updated = get_patch(id);
    return Result<PatchEntry>::ok(updated.value_or(entry.value()));
}

Result<void> PatchManager::set_enabled(const std::string& id, bool enabled) {
    PatchEntry entry;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        auto it = patches_.find(id);
        if (it == patches_.end()) {
            return Result<void>::err("PATCH_NOT_FOUND", "Patch '" + id + "' does not exist",
                                     "List active patches or create it first");
        }
        entry = it->second;
    }

    if (entry.enabled == enabled) return Result<void>::ok();

    const auto& bytes_to_write = enabled ? entry.patch_bytes : entry.original_bytes;
    auto wr = mem_.write_bytes(entry.resolved_address, bytes_to_write,
                               (enabled ? "patch_on:" : "patch_off:") + id, true);
    if (!wr) return wr;

    {
        std::lock_guard<std::mutex> lk(mutex_);
        auto it = patches_.find(id);
        if (it != patches_.end()) it->second.enabled = enabled;
    }

    Logger::instance().info("patcher", "Patch '" + id + "' " + (enabled ? "ENABLED" : "DISABLED") +
                                           " at " + hex_address(entry.resolved_address));
    return Result<void>::ok();
}

Result<void> PatchManager::remove_patch(const std::string& id) {
    auto existing = get_patch(id);
    if (!existing) {
        return Result<void>::err("PATCH_NOT_FOUND", "Patch '" + id + "' not found");
    }
    if (existing->enabled) {
        auto r = set_enabled(id, false);
        if (!r) return r;
    }
    std::lock_guard<std::mutex> lk(mutex_);
    patches_.erase(id);
    return Result<void>::ok();
}

void PatchManager::disable_all() {
    auto all = list_patches();
    for (const auto& p : all) {
        if (p.enabled) set_enabled(p.id, false);
    }
}

std::optional<PatchEntry> PatchManager::get_patch(const std::string& id) const {
    std::lock_guard<std::mutex> lk(mutex_);
    auto it = patches_.find(id);
    if (it == patches_.end()) return std::nullopt;
    return it->second;
}

std::vector<PatchEntry> PatchManager::list_patches() const {
    std::lock_guard<std::mutex> lk(mutex_);
    std::vector<PatchEntry> out;
    out.reserve(patches_.size());
    for (const auto& kv : patches_) out.push_back(kv.second);
    return out;
}

SafeCheckReport PatchManager::safe_check(Address address, Size size, bool is_code_patch) const {
    SafeCheckReport rep;
    rep.safe = true;
    rep.risk_level = "low";

    if (!mem_.is_valid_pointer(address, size)) {
        rep.safe = false;
        rep.risk_level = "high";
        rep.warnings.push_back("Target address " + hex_address(address) + " is not a valid readable pointer");
        rep.recommendations.push_back("Re-resolve offset via address_from_offset or aob_scan before patching");
        return rep;
    }

    auto reg = mem_.query_region(address);
    if (reg.has_value()) {
        if (reg->is_executable() && !is_code_patch) {
            rep.safe = false;
            rep.risk_level = "high";
            rep.warnings.push_back("Data write targets an executable code page");
            rep.recommendations.push_back("Verify you are modifying a heap/data field, not executable instructions");
        }
        if (is_code_patch && (address % 4 != 0 || size % 4 != 0)) {
            rep.safe = false;
            rep.risk_level = "high";
            rep.warnings.push_back("ARM64 code patch is not 4-byte aligned");
            rep.recommendations.push_back("Align address and patch length to multiples of 4 bytes");
        }
        if (!reg->is_writable() && mem_.write_method() == WriteMethod::MethodA_NoProtect) {
            rep.risk_level = "medium";
            rep.warnings.push_back("Target page is read-only/RX while WriteMethod A (no protect) is active");
            rep.recommendations.push_back("Use GOT rebinding or switch write method to rtld / patch_detector / restore");
        }
    }

    // Warn against patching critical system libraries
    for (const auto& m : mem_.list_modules()) {
        if (address >= m.base && address < m.base + m.size) {
            if (m.name.find("libsystem") != std::string::npos ||
                m.name.find("CoreFoundation") != std::string::npos ||
                m.name.find("libobjc") != std::string::npos) {
                rep.safe = false;
                rep.risk_level = "high";
                rep.warnings.push_back("Target lies inside critical OS runtime module: " + m.name);
                rep.recommendations.push_back("Patch game/app logic modules instead of Apple system frameworks");
            }
            break;
        }
    }

    return rep;
}

SafeCheckReport PatchManager::safe_check_patch(const std::string& patch_id) const {
    auto p = get_patch(patch_id);
    if (!p) {
        SafeCheckReport rep;
        rep.safe = false;
        rep.risk_level = "high";
        rep.warnings.push_back("Patch ID '" + patch_id + "' not found");
        return rep;
    }
    auto reg = mem_.query_region(p->resolved_address);
    bool is_code = reg.has_value() && reg->is_executable();
    return safe_check(p->resolved_address, p->patch_bytes.size(), is_code);
}

} // namespace memforge::patcher
