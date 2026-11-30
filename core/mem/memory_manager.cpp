#include "core/mem/memory_manager.hpp"
#include "core/common/logger.hpp"

#include <algorithm>
#include <cstring>

namespace memforge::mem {

namespace {
int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}
} // namespace

MemoryManager::MemoryManager(std::shared_ptr<IMemoryBackend> backend)
    : backend_(std::move(backend)) {}

MemoryManager::~MemoryManager() {
    stop_watchpoint_thread();
}

void MemoryManager::set_write_method(WriteMethod method) {
    std::lock_guard<std::mutex> lk(mutex_);
    write_method_ = method;
    Logger::instance().info("mem", "Write method set to: " + write_method_to_string(method));
}

WriteMethod MemoryManager::write_method() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return write_method_;
}

void MemoryManager::set_detector_neutralizer(std::function<Result<void>()> fn) {
    std::lock_guard<std::mutex> lk(mutex_);
    detector_neutralizer_ = std::move(fn);
}

bool MemoryManager::is_valid_pointer(Address addr, Size min_bytes) const {
    return backend_->is_valid_pointer(addr, min_bytes);
}

std::vector<MemoryRegion> MemoryManager::list_regions() const {
    return backend_->list_regions();
}

std::optional<MemoryRegion> MemoryManager::query_region(Address addr) const {
    return backend_->query_region(addr);
}

std::vector<ModuleInfo> MemoryManager::list_modules() const {
    return backend_->list_modules();
}

std::optional<ModuleInfo> MemoryManager::get_module(const std::string& name) const {
    return backend_->get_module(name);
}

std::vector<TamperCheckFinding> MemoryManager::detect_tamper_checks() const {
    auto findings = backend_->detect_tamper_checks();
    for (const auto& f : findings) {
        Logger::instance().info("mem", "TamperCheck " + f.api_name + ": " +
                                           (f.appears_hooked ? "MONITORED (" + f.detail + ")" : "CLEAN"));
    }
    return findings;
}

Result<std::vector<uint8_t>> MemoryManager::read_bytes(Address addr, Size size) const {
    std::vector<uint8_t> buf(size);
    auto r = backend_->read_raw(addr, buf.data(), size);
    if (!r) return Result<std::vector<uint8_t>>::err(r.error());
    return Result<std::vector<uint8_t>>::ok(std::move(buf));
}

Result<void> MemoryManager::read_into(Address addr, void* out_buf, Size size) const {
    return backend_->read_raw(addr, out_buf, size);
}

Result<std::string> MemoryManager::read_string_utf8(Address addr, Size max_len) const {
    if (max_len == 0) return Result<std::string>::ok("");
    auto reg = backend_->query_region(addr);
    if (!reg.has_value() || !reg->is_readable()) {
        return Result<std::string>::err("INVALID_ADDRESS",
                                        "String address " + hex_address(addr) + " is unreadable",
                                        "Check pointer validity before reading string");
    }
    Size readable = std::min<Size>(max_len, static_cast<Size>(reg->end() - addr));
    std::vector<uint8_t> buf(readable, 0);
    auto r = backend_->read_raw(addr, buf.data(), readable);
    if (!r) return Result<std::string>::err(r.error());
    size_t len = 0;
    while (len < buf.size() && buf[len] != 0) ++len;
    return Result<std::string>::ok(std::string(reinterpret_cast<const char*>(buf.data()), len));
}

Result<std::string> MemoryManager::read_string_utf16(Address addr, Size max_chars) const {
    if (max_chars == 0) return Result<std::string>::ok("");
    auto bytes_res = read_bytes(addr, max_chars * 2);
    if (!bytes_res) return Result<std::string>::err(bytes_res.error());
    const auto& raw = bytes_res.value();
    std::string out;
    for (size_t i = 0; i + 1 < raw.size(); i += 2) {
        uint16_t ch = static_cast<uint16_t>(raw[i]) | (static_cast<uint16_t>(raw[i + 1]) << 8);
        if (ch == 0) break;
        if (ch < 0x80) {
            out.push_back(static_cast<char>(ch));
        } else if (ch < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (ch >> 6)));
            out.push_back(static_cast<char>(0x80 | (ch & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xE0 | (ch >> 12)));
            out.push_back(static_cast<char>(0x80 | ((ch >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (ch & 0x3F)));
        }
    }
    return Result<std::string>::ok(std::move(out));
}

Result<void> MemoryManager::write_bytes(Address addr, const std::vector<uint8_t>& data,
                                        const std::string& reason, bool record_undo) {
    if (data.empty()) {
        return Result<void>::err("EMPTY_WRITE", "Cannot write 0 bytes", "Provide at least 1 byte");
    }

    auto reg = backend_->query_region(addr);
    if (!reg.has_value() || (addr + data.size()) > reg->end()) {
        return Result<void>::err("INVALID_ADDRESS",
                                 "Write target " + hex_address(addr) + " is out of mapped bounds",
                                 "Verify address with list_regions or address_from_offset");
    }

    // Capture original bytes for Undo history
    std::vector<uint8_t> old_bytes(data.size());
    auto old_r = backend_->read_raw(addr, old_bytes.data(), data.size());
    if (!old_r) return old_r;

    WriteMethod method;
    std::function<Result<void>()> neutralizer;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        method = write_method_;
        neutralizer = detector_neutralizer_;
    }

    Result<void> write_res = Result<void>::ok();

    if (reg->is_writable()) {
        // Already RW data page: direct write never invokes vm_protect under any method
        write_res = backend_->write_raw(addr, data.data(), data.size());
    } else {
        switch (method) {
            case WriteMethod::MethodA_NoProtect:
                return Result<void>::err(
                    "CODE_PAGE_NO_PROTECT",
                    "Method A avoids page protection changes on non-writable page " + hex_address(addr),
                    "Use rebind_symbol (GOT) for code hooks or switch write method to 'rtld', 'patch_detector', or 'restore'");

            case WriteMethod::MethodB_DirectSymbol: {
                auto p = backend_->protect_direct(addr, data.size(),
                                                  PROT_READ_FLAG | PROT_WRITE_FLAG | (reg->is_executable() ? PROT_EXEC_FLAG : 0));
                if (!p) return Result<void>::err(p.error());
                write_res = backend_->write_direct(addr, data.data(), data.size());
                auto restore_p = backend_->protect_direct(addr, data.size(), p.value());
                if (!write_res) return write_res;
                if (!restore_p) return Result<void>::err(restore_p.error());
                break;
            }

            case WriteMethod::MethodC_NeutralizeDetector: {
                if (neutralizer) {
                    auto nr = neutralizer();
                    if (!nr) return nr;
                }
                auto p = backend_->protect(addr, data.size(),
                                           PROT_READ_FLAG | PROT_WRITE_FLAG | (reg->is_executable() ? PROT_EXEC_FLAG : 0));
                if (!p) return Result<void>::err(p.error());
                write_res = backend_->write_raw(addr, data.data(), data.size());
                auto restore_p = backend_->protect(addr, data.size(), p.value());
                if (!write_res) return write_res;
                if (!restore_p) return Result<void>::err(restore_p.error());
                break;
            }

            case WriteMethod::MethodD_RestoreAfterWrite: {
                auto p = backend_->protect(addr, data.size(),
                                           PROT_READ_FLAG | PROT_WRITE_FLAG | (reg->is_executable() ? PROT_EXEC_FLAG : 0));
                if (!p) return Result<void>::err(p.error());
                write_res = backend_->write_raw(addr, data.data(), data.size());
                auto restore_p = backend_->protect(addr, data.size(), p.value());
                if (!write_res) return write_res;
                if (!restore_p) return Result<void>::err(restore_p.error());
                break;
            }
        }
    }

    if (!write_res) return write_res;

    if (record_undo) {
        std::lock_guard<std::mutex> lk(mutex_);
        UndoRecord rec;
        rec.id = next_undo_id_++;
        rec.timestamp_ms = now_ms();
        rec.address = addr;
        rec.old_bytes = std::move(old_bytes);
        rec.new_bytes = data;
        rec.reason = reason;
        undo_history_.push_back(std::move(rec));
    }

    return Result<void>::ok();
}

Result<void> MemoryManager::write_string_utf8(Address addr, const std::string& text,
                                              bool null_terminate, const std::string& reason) {
    std::vector<uint8_t> bytes(text.begin(), text.end());
    if (null_terminate) bytes.push_back(0);
    return write_bytes(addr, bytes, reason, true);
}

Result<void> MemoryManager::rebind_symbol(const std::string& symbol, void* replacement, void** out_orig) {
    return backend_->rebind_got_symbol(symbol, replacement, out_orig);
}

std::vector<UndoRecord> MemoryManager::history(size_t limit) const {
    std::lock_guard<std::mutex> lk(mutex_);
    if (undo_history_.size() <= limit) return undo_history_;
    return std::vector<UndoRecord>(undo_history_.end() - static_cast<ptrdiff_t>(limit), undo_history_.end());
}

Result<UndoRecord> MemoryManager::undo_last() {
    UndoRecord rec;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        if (undo_history_.empty()) {
            return Result<UndoRecord>::err("HISTORY_EMPTY", "No write records available to undo",
                                           "Perform a memory write first");
        }
        rec = undo_history_.back();
        undo_history_.pop_back();
    }
    auto wr = write_bytes(rec.address, rec.old_bytes, "undo", false);
    if (!wr) return Result<UndoRecord>::err(wr.error());
    return Result<UndoRecord>::ok(std::move(rec));
}

Result<size_t> MemoryManager::undo_all() {
    size_t count = 0;
    while (true) {
        auto r = undo_last();
        if (!r) break;
        ++count;
    }
    return Result<size_t>::ok(count);
}

void MemoryManager::clear_history() {
    std::lock_guard<std::mutex> lk(mutex_);
    undo_history_.clear();
}

uint64_t MemoryManager::add_watchpoint(Address addr, Size size, uint32_t interval_ms,
                                       std::function<void(const WatchpointEvent&)> callback) {
    WatchEntry entry;
    entry.info.address = addr;
    entry.info.size = std::max<Size>(1, size);
    entry.info.interval_ms = std::max<uint32_t>(10, interval_ms);
    entry.info.active = true;
    auto init_bytes = read_bytes(addr, entry.info.size);
    if (init_bytes) entry.info.last_bytes = init_bytes.value();
    entry.callback = std::move(callback);

    uint64_t id = 0;
    {
        std::lock_guard<std::mutex> lk(wp_mutex_);
        id = next_wp_id_++;
        entry.info.id = id;
        watchpoints_.emplace(id, std::move(entry));
    }
    start_watchpoint_thread();
    return id;
}

bool MemoryManager::remove_watchpoint(uint64_t id) {
    std::lock_guard<std::mutex> lk(wp_mutex_);
    return watchpoints_.erase(id) > 0;
}

std::vector<WatchpointInfo> MemoryManager::list_watchpoints() const {
    std::lock_guard<std::mutex> lk(wp_mutex_);
    std::vector<WatchpointInfo> out;
    out.reserve(watchpoints_.size());
    for (const auto& kv : watchpoints_) {
        out.push_back(kv.second.info);
    }
    return out;
}

std::vector<WatchpointEvent> MemoryManager::watchpoint_events(uint64_t watch_id, size_t limit) const {
    std::lock_guard<std::mutex> lk(wp_mutex_);
    std::vector<WatchpointEvent> out;
    for (const auto& ev : wp_events_) {
        if (watch_id != 0 && ev.watch_id != watch_id) continue;
        out.push_back(ev);
        if (out.size() >= limit) break;
    }
    return out;
}

void MemoryManager::poll_watchpoints_once() {
    std::vector<std::pair<WatchpointEvent, std::function<void(const WatchpointEvent&)>>> fired;
    {
        std::lock_guard<std::mutex> lk(wp_mutex_);
        for (auto& kv : watchpoints_) {
            auto& w = kv.second;
            if (!w.info.active) continue;
            auto cur = read_bytes(w.info.address, w.info.size);
            if (!cur) continue;
            if (cur.value() != w.info.last_bytes) {
                WatchpointEvent ev;
                ev.watch_id = w.info.id;
                ev.timestamp_ms = now_ms();
                ev.address = w.info.address;
                ev.old_bytes = w.info.last_bytes;
                ev.new_bytes = cur.value();
                w.info.last_bytes = cur.value();
                wp_events_.push_back(ev);
                if (wp_events_.size() > 2048) {
                    wp_events_.erase(wp_events_.begin(), wp_events_.begin() + 512);
                }
                fired.emplace_back(std::move(ev), w.callback);
            }
        }
    }
    for (const auto& item : fired) {
        Logger::instance().info("watchpoint",
                                "WP#" + std::to_string(item.first.watch_id) + " changed at " +
                                    hex_address(item.first.address) + ": [" +
                                    bytes_to_hex(item.first.old_bytes) + "] -> [" +
                                    bytes_to_hex(item.first.new_bytes) + "]");
        if (item.second) item.second(item.first);
    }
}

void MemoryManager::start_watchpoint_thread() {
    bool expected = false;
    if (!wp_running_.compare_exchange_strong(expected, true)) return;
    wp_thread_ = std::thread([this]() {
        while (wp_running_.load()) {
            poll_watchpoints_once();
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
    });
}

void MemoryManager::stop_watchpoint_thread() {
    if (wp_running_.exchange(false)) {
        if (wp_thread_.joinable()) wp_thread_.join();
    }
}

Result<std::string> MemoryManager::create_snapshot(const std::string& snapshot_id, bool writable_only) {
    MemorySnapshot snap;
    snap.timestamp_ms = now_ms();
    auto regions = backend_->list_regions();
    for (const auto& r : regions) {
        if (!r.is_readable()) continue;
        if (writable_only && !r.is_writable()) continue;
        if (r.size == 0 || r.size > 256 * 1024 * 1024) continue;
        auto data = read_bytes(r.start, r.size);
        if (!data) continue;
        snap.chunks.push_back(MemorySnapshot::Chunk{r.start, std::move(data.value())});
    }

    std::lock_guard<std::mutex> lk(snap_mutex_);
    std::string id = snapshot_id.empty() ? ("snap_" + std::to_string(next_snap_seq_++)) : snapshot_id;
    snap.id = id;
    snapshots_[id] = std::move(snap);
    return Result<std::string>::ok(id);
}

Result<std::vector<SnapshotDiffEntry>> MemoryManager::diff_snapshots(const std::string& id_before,
                                                                     const std::string& id_after,
                                                                     Size word_size,
                                                                     size_t max_entries) const {
    if (word_size == 0) word_size = 4;
    std::lock_guard<std::mutex> lk(snap_mutex_);
    auto it_a = snapshots_.find(id_before);
    auto it_b = snapshots_.find(id_after);
    if (it_a == snapshots_.end() || it_b == snapshots_.end()) {
        return Result<std::vector<SnapshotDiffEntry>>::err(
            "SNAPSHOT_NOT_FOUND", "One or both snapshot IDs do not exist",
            "Call snapshot_create first and pass valid IDs");
    }

    std::unordered_map<Address, const MemorySnapshot::Chunk*> map_b;
    for (const auto& ch : it_b->second.chunks) {
        map_b[ch.base] = &ch;
    }

    std::vector<SnapshotDiffEntry> diffs;
    for (const auto& ca : it_a->second.chunks) {
        auto found = map_b.find(ca.base);
        if (found == map_b.end()) continue;
        const auto& cb = *found->second;
        Size len = std::min(ca.data.size(), cb.data.size());
        for (Size off = 0; off + word_size <= len; off += word_size) {
            if (std::memcmp(ca.data.data() + off, cb.data.data() + off, word_size) != 0) {
                SnapshotDiffEntry e;
                e.address = ca.base + off;
                e.before.assign(ca.data.begin() + static_cast<ptrdiff_t>(off),
                                ca.data.begin() + static_cast<ptrdiff_t>(off + word_size));
                e.after.assign(cb.data.begin() + static_cast<ptrdiff_t>(off),
                               cb.data.begin() + static_cast<ptrdiff_t>(off + word_size));
                diffs.push_back(std::move(e));
                if (diffs.size() >= max_entries) {
                    return Result<std::vector<SnapshotDiffEntry>>::ok(std::move(diffs));
                }
            }
        }
    }
    return Result<std::vector<SnapshotDiffEntry>>::ok(std::move(diffs));
}

std::vector<std::string> MemoryManager::list_snapshots() const {
    std::lock_guard<std::mutex> lk(snap_mutex_);
    std::vector<std::string> ids;
    ids.reserve(snapshots_.size());
    for (const auto& kv : snapshots_) ids.push_back(kv.first);
    return ids;
}

bool MemoryManager::delete_snapshot(const std::string& id) {
    std::lock_guard<std::mutex> lk(snap_mutex_);
    return snapshots_.erase(id) > 0;
}

} // namespace memforge::mem
