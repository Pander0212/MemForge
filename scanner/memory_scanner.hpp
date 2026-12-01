#pragma once

#include "core/common/config.hpp"
#include "core/common/thread_pool.hpp"
#include "core/common/types.hpp"
#include "core/mem/memory_manager.hpp"

#include <atomic>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace memforge::scanner {

enum class ScanMode {
    Exact,
    UnknownInitial,
    GreaterThan,
    LessThan,
    Changed,
    Unchanged,
    IncreasedBy,
    DecreasedBy,
    Range,
    FuzzyFloat,
    BytePattern,
    StringUTF8,
    StringUTF16
};

enum class FreezeMode {
    Exact,          ///< Keep value equal to frozen value (=)
    AllowIncrease,  ///< Enforce minimum floor; allow in-game increases (>=)
    AllowDecrease   ///< Enforce maximum ceiling; allow in-game decreases (<=)
};

inline std::string freeze_mode_to_string(FreezeMode m) {
    switch (m) {
        case FreezeMode::Exact:         return "=";
        case FreezeMode::AllowIncrease: return ">=";
        case FreezeMode::AllowDecrease: return "<=";
    }
    return "=";
}

inline FreezeMode freeze_mode_from_string(const std::string& s) {
    if (s == ">=" || s == "min" || s == "allow_increase") return FreezeMode::AllowIncrease;
    if (s == "<=" || s == "max" || s == "allow_decrease") return FreezeMode::AllowDecrease;
    return FreezeMode::Exact;
}

struct ScanHit {
    Address              address = 0;
    std::vector<uint8_t> value_bytes;
    ValueType            type = ValueType::Int32;
};

struct ScanQuery {
    ScanMode             mode = ScanMode::Exact;
    ValueType            type = ValueType::Int32;
    std::vector<uint8_t> value_bytes;     ///< Target value for Exact / IncreasedBy / String / Range min
    std::vector<uint8_t> value_max_bytes; ///< Upper bound for Range
    double               fuzzy_tolerance = 0.01;
    std::string          pattern;         ///< Wildcard AOB e.g. "1F 20 ?? D6"
    bool                 writable_only = true;
    bool                 executable_only = false;
    Size                 alignment = 0;   ///< 0 = auto (type alignment or 1 for strings/AOB)
};

struct GroupScanTerm {
    ValueType            type = ValueType::Int32;
    std::vector<uint8_t> value_bytes;
    double               fuzzy_tolerance = 0.0;
};

struct GroupScanHit {
    Address              base_address = 0;
    std::vector<Address> term_addresses;
};

struct PointerChainResult {
    std::string         base_module;
    Offset              base_offset = 0;
    Address             static_base_address = 0;
    std::vector<Offset> offsets;
    Address             resolved_address = 0;
};

struct FreezeEntry {
    uint64_t             id = 0;
    Address              address = 0;
    ValueType            type = ValueType::Int32;
    std::vector<uint8_t> value_bytes;
    uint32_t             interval_ms = 50;
    bool                 active = true;
    std::string          label;
    FreezeMode           mode = FreezeMode::Exact;
};

struct ValueRangeProbeResult {
    Address     address = 0;
    ValueType   type = ValueType::Int32;
    double      original_value = 0.0;
    double      safe_min = 0.0;
    double      safe_max = 0.0;
    bool        restored_ok = false;
    std::string notes;
};

/// Disk-spilling result store supporting >10M scan hits without exhausting RAM.
class ScanResultStore {
public:
    explicit ScanResultStore(size_t spill_threshold = 10'000'000,
                             std::filesystem::path spill_dir = std::filesystem::temp_directory_path());
    ~ScanResultStore();

    void clear();
    void append_batch(const std::vector<ScanHit>& hits);
    size_t count() const { return total_count_; }
    bool is_spilled_to_disk() const { return spilled_; }
    std::vector<ScanHit> page(size_t offset, size_t limit) const;
    void for_each(const std::function<void(const ScanHit&)>& fn) const;

private:
    void spill_memory_to_disk();

    size_t spill_threshold_;
    std::filesystem::path spill_dir_;
    std::filesystem::path spill_file_;
    std::vector<ScanHit> mem_hits_;
    size_t total_count_ = 0;
    bool spilled_ = false;
    uint64_t spill_seq_ = 0;
};

/// Multithreaded Memory Scanner, Group Scanner, Freeze Manager, Pointer Scanner, and Range Probe.
class MemoryScanner {
public:
    MemoryScanner(mem::MemoryManager& mem, const MemForgeConfig& cfg);
    ~MemoryScanner();

    // First scan & iterative refinement scans
    Result<size_t> first_scan(const ScanQuery& query);

    /// iGameGod / GameGuardian-style "Auto / All" scan: simultaneously scans Int32, Float32,
    /// Int64, and Float64 in a single pass, tagging each hit with its matched ValueType so
    /// subsequent next_scan() calls refine every candidate using its own type!
    Result<size_t> first_scan_auto(const std::string& value_str, bool writable_only = true);

    /// Refines active scan results. When `raw_value_str` is provided during an active Auto scan,
    /// each hit is refined against `raw_value_str` encoded in that hit's own ValueType.
    Result<size_t> next_scan(const ScanQuery& query, const std::string& raw_value_str = "");

    /// Direct AOB wildcard scan (e.g. "1F 20 ?? D6") across readable (or executable) regions.
    Result<std::vector<Address>> aob_scan(const std::string& pattern,
                                          bool executable_only = false,
                                          size_t max_results = 256) const;

    /// Group scan: find occurrences where all terms appear within `max_distance` bytes of each other.
    Result<std::vector<GroupScanHit>> group_scan(const std::vector<GroupScanTerm>& terms,
                                                 Size max_distance = 64,
                                                 size_t max_results = 256) const;

    /// Access current scan hits (paged) and metadata.
    size_t result_count() const;
    bool is_spilled_to_disk() const;
    ValueType last_scan_type() const;
    bool is_auto_scan() const;
    std::vector<ScanHit> get_results(size_t offset = 0, size_t limit = 100) const;
    void reset_scan();

    /// Batch edit a list of addresses to a new typed byte payload.
    Result<size_t> batch_edit(const std::vector<Address>& addresses,
                              const std::vector<uint8_t>& value_bytes,
                              const std::string& reason = "batch_edit");

    // Multi-level pointer scanner (survives app restarts via module+offset chains)
    Result<std::vector<PointerChainResult>> pointer_scan(Address target_address,
                                                         size_t max_depth = 3,
                                                         Offset max_offset = 0x1000,
                                                         size_t max_results = 64) const;

    /// Safely probe min/max slider bounds around an address and restore original value.
    Result<ValueRangeProbeResult> value_range_probe(Address addr, ValueType type);

    // Freeze Manager (deduplicated per address, supports =, >=, <= modes)
    uint64_t add_freeze(Address addr, ValueType type, const std::vector<uint8_t>& value_bytes,
                        uint32_t interval_ms = 50, const std::string& label = "",
                        FreezeMode mode = FreezeMode::Exact);
    bool remove_freeze(uint64_t id);
    bool remove_freeze_at(Address addr);
    bool set_freeze_active(uint64_t id, bool active);
    std::optional<FreezeEntry> get_freeze_at(Address addr) const;
    std::vector<FreezeEntry> list_freezes() const;
    void tick_freezes_once();

    // Utility: encode/decode typed numeric values
    static Result<std::vector<uint8_t>> encode_value(ValueType type, const std::string& str_val);
    static std::string decode_value(ValueType type, const std::vector<uint8_t>& bytes);

private:
    void start_freeze_thread();
    void stop_freeze_thread();

    mem::MemoryManager& mem_;
    MemForgeConfig cfg_;
    mutable ThreadPool pool_;
    mutable std::mutex scan_mutex_;
    ScanResultStore store_;
    ValueType last_scan_type_ = ValueType::Int32;
    bool last_scan_is_auto_ = false;

    mutable std::mutex freeze_mutex_;
    std::unordered_map<uint64_t, FreezeEntry> freezes_;
    uint64_t next_freeze_id_ = 1;
    std::atomic<bool> freeze_running_{false};
    std::thread freeze_thread_;
};

} // namespace memforge::scanner
