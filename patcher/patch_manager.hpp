#pragma once

#include "core/common/types.hpp"
#include "core/mem/memory_manager.hpp"

#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace memforge::patcher {

struct PatchEntry {
    std::string          id;
    std::string          label;
    std::string          module_name;
    Offset               offset = 0;
    Address              resolved_address = 0;
    std::vector<uint8_t> patch_bytes;
    std::vector<uint8_t> original_bytes;
    std::string          aob_signature; // Optional signature for auto-update after app update
    bool                 enabled = false;
};

struct SafeCheckReport {
    bool                     safe = true;
    std::string              risk_level; // "low", "medium", "high"
    std::vector<std::string> warnings;
    std::vector<std::string> recommendations;
};

/// ASLR-safe module+offset patch manager with original byte backup, ARM64 NOP helper,
/// and crash-risk pre-flight checks (`cheat_safe_check`).
class PatchManager {
public:
    explicit PatchManager(mem::MemoryManager& mem);

    /// Register a module+offset patch (resolved via current module base).
    Result<PatchEntry> create_patch(const std::string& id,
                                    const std::string& label,
                                    const std::string& module_name,
                                    Offset offset,
                                    const std::vector<uint8_t>& patch_bytes,
                                    const std::string& aob_signature = "");

    /// Convenience: register a patch at an absolute address (automatically converted to module+offset if possible).
    Result<PatchEntry> create_patch_at_address(const std::string& id,
                                               const std::string& label,
                                               Address address,
                                               const std::vector<uint8_t>& patch_bytes);

    /// Apply N ARM64 NOP instructions (0x1F 0x20 0x03 0xD5) at `address`.
    Result<PatchEntry> nop_instructions(const std::string& id, Address address, size_t count);

    Result<void> set_enabled(const std::string& id, bool enabled);
    Result<void> remove_patch(const std::string& id);
    void disable_all();

    std::optional<PatchEntry> get_patch(const std::string& id) const;
    std::vector<PatchEntry> list_patches() const;

    /// Pre-flight crash-risk assessment before applying a cheat or code patch.
    SafeCheckReport safe_check(Address address, Size size, bool is_code_patch) const;
    SafeCheckReport safe_check_patch(const std::string& patch_id) const;

private:
    Result<Address> resolve_module_offset(const std::string& module_name, Offset offset) const;

    mem::MemoryManager& mem_;
    mutable std::mutex mutex_;
    std::unordered_map<std::string, PatchEntry> patches_;
};

} // namespace memforge::patcher
