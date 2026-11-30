#pragma once

#include "core/common/types.hpp"
#include "core/mem/memory_backend.hpp"

#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace memforge::mem {

struct UndoRecord {
    uint64_t             id = 0;
    int64_t              timestamp_ms = 0;
    Address              address = 0;
    std::vector<uint8_t> old_bytes;
    std::vector<uint8_t> new_bytes;
    std::string          reason;
};

struct WatchpointEvent {
    uint64_t             watch_id = 0;
    int64_t              timestamp_ms = 0;
    Address              address = 0;
    std::vector<uint8_t> old_bytes;
    std::vector<uint8_t> new_bytes;
};

struct WatchpointInfo {
    uint64_t             id = 0;
    Address              address = 0;
    Size                 size = 4;
    uint32_t             interval_ms = 50;
    bool                 active = true;
    std::vector<uint8_t> last_bytes;
};

struct MemorySnapshot {
    std::string id;
    int64_t     timestamp_ms = 0;
    struct Chunk {
        Address              base = 0;
        std::vector<uint8_t> data;
    };
    std::vector<Chunk> chunks;
};

struct SnapshotDiffEntry {
    Address              address = 0;
    std::vector<uint8_t> before;
    std::vector<uint8_t> after;
};

/// Central memory manager routing all reads/writes, write strategies (A-D),
/// undo history, polling watchpoints, and region snapshots/diffs.
class MemoryManager {
public:
    explicit MemoryManager(std::shared_ptr<IMemoryBackend> backend);
    ~MemoryManager();

    IMemoryBackend& backend() { return *backend_; }
    const IMemoryBackend& backend() const { return *backend_; }

    // Per-app write strategy configuration
    void set_write_method(WriteMethod method);
    WriteMethod write_method() const;

    /// Register a callback that disables/restores a target app's test detector (Strategy C).
    void set_detector_neutralizer(std::function<Result<void>()> fn);

    // Safe pointer validation & region/module queries
    bool is_valid_pointer(Address addr, Size min_bytes = 1) const;
    std::vector<MemoryRegion> list_regions() const;
    std::optional<MemoryRegion> query_region(Address addr) const;
    std::vector<ModuleInfo> list_modules() const;
    std::optional<ModuleInfo> get_module(const std::string& name) const;
    std::vector<TamperCheckFinding> detect_tamper_checks() const;

    // Raw & typed reads
    Result<std::vector<uint8_t>> read_bytes(Address addr, Size size) const;
    Result<void> read_into(Address addr, void* out_buf, Size size) const;

    template <typename T>
    Result<T> read(Address addr) const {
        T val{};
        auto r = read_into(addr, &val, sizeof(T));
        if (!r) return Result<T>::err(r.error());
        return Result<T>::ok(val);
    }

    Result<std::string> read_string_utf8(Address addr, Size max_len = 256) const;
    Result<std::string> read_string_utf16(Address addr, Size max_chars = 256) const;

    // Unified write routed through configured WriteMethod (A-D) with automatic Undo logging
    Result<void> write_bytes(Address addr, const std::vector<uint8_t>& data,
                             const std::string& reason = "write",
                             bool record_undo = true);

    template <typename T>
    Result<void> write(Address addr, const T& val,
                       const std::string& reason = "typed_write",
                       bool record_undo = true) {
        std::vector<uint8_t> bytes(sizeof(T));
        std::memcpy(bytes.data(), &val, sizeof(T));
        return write_bytes(addr, bytes, reason, record_undo);
    }

    Result<void> write_string_utf8(Address addr, const std::string& text,
                                   bool null_terminate = true,
                                   const std::string& reason = "write_str");

    /// Method A helper: rebind a GOT / lazy-pointer symbol without touching code-page flags.
    Result<void> rebind_symbol(const std::string& symbol, void* replacement, void** out_orig);

    // Undo / Write History
    std::vector<UndoRecord> history(size_t limit = 100) const;
    Result<UndoRecord> undo_last();
    Result<size_t> undo_all();
    void clear_history();

    // Polling Watchpoints
    uint64_t add_watchpoint(Address addr, Size size, uint32_t interval_ms = 50,
                            std::function<void(const WatchpointEvent&)> callback = nullptr);
    bool remove_watchpoint(uint64_t id);
    std::vector<WatchpointInfo> list_watchpoints() const;
    std::vector<WatchpointEvent> watchpoint_events(uint64_t watch_id = 0, size_t limit = 200) const;
    void poll_watchpoints_once();

    // Snapshots & Diff
    Result<std::string> create_snapshot(const std::string& snapshot_id = "",
                                        bool writable_only = true);
    Result<std::vector<SnapshotDiffEntry>> diff_snapshots(const std::string& id_before,
                                                          const std::string& id_after,
                                                          Size word_size = 4,
                                                          size_t max_entries = 10000) const;
    std::vector<std::string> list_snapshots() const;
    bool delete_snapshot(const std::string& id);

private:
    void start_watchpoint_thread();
    void stop_watchpoint_thread();

    std::shared_ptr<IMemoryBackend> backend_;
    mutable std::mutex mutex_;
    WriteMethod write_method_ = WriteMethod::MethodA_NoProtect;
    std::function<Result<void>()> detector_neutralizer_;

    std::vector<UndoRecord> undo_history_;
    uint64_t next_undo_id_ = 1;

    // Watchpoint state
    struct WatchEntry {
        WatchpointInfo info;
        std::function<void(const WatchpointEvent&)> callback;
    };
    mutable std::mutex wp_mutex_;
    std::unordered_map<uint64_t, WatchEntry> watchpoints_;
    std::vector<WatchpointEvent> wp_events_;
    uint64_t next_wp_id_ = 1;
    std::atomic<bool> wp_running_{false};
    std::thread wp_thread_;

    // Snapshot state
    mutable std::mutex snap_mutex_;
    std::unordered_map<std::string, MemorySnapshot> snapshots_;
    uint64_t next_snap_seq_ = 1;
};

} // namespace memforge::mem
