#include "core/common/logger.hpp"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <system_error>

namespace memforge {

namespace {

// Converts days since 1970-01-01 to a civil (y, m, d) date. Pure arithmetic
// (Howard Hinnant's algorithm): no libc time zone lookups, no locks, no file I/O.
void civil_from_days(int64_t z, int& y, unsigned& m, unsigned& d) {
    z += 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const unsigned doe = static_cast<unsigned>(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t yy = static_cast<int64_t>(yoe) + era * 400;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    d = doy - (153 * mp + 2) / 5 + 1;
    m = mp < 10 ? mp + 3 : mp - 9;
    y = static_cast<int>(yy + (m <= 2 ? 1 : 0));
}

bool starts_with(const std::string& s, const char* prefix) {
    return s.rfind(prefix, 0) == 0;
}

} // namespace

std::string Logger::format_entry(const LogEntry& e) {
    // UTC timestamp + monotonically increasing seq so the exact startup order of
    // functions is unambiguous in the file.
    int64_t ms_total = e.timestamp_ms;
    int64_t secs = ms_total / 1000;
    int ms = static_cast<int>(ms_total % 1000);
    int64_t days = secs / 86400;
    int sod = static_cast<int>(secs % 86400);
    if (sod < 0) { sod += 86400; --days; }
    int year = 1970;
    unsigned month = 1, day = 1;
    civil_from_days(days, year, month, day);

    char ts[48];
    std::snprintf(ts, sizeof(ts), "%04d-%02u-%02uT%02d:%02d:%02d.%03dZ",
                  year, month, day, sod / 3600, (sod / 60) % 60, sod % 60, ms);

    std::string line;
    line.reserve(e.category.size() + e.message.size() + 64);
    line += ts;
    line += " #";
    line += std::to_string(e.seq);
    line += " [";
    line += log_level_to_string(e.level);
    line += "][";
    line += e.category;
    line += "] ";
    // Keep exactly one record per line: multi-line messages (e.g. Lua stack
    // tracebacks) have their line breaks escaped so the file stays grep/parse friendly.
    for (char c : e.message) {
        if (c == '\n') line += "\\n";
        else if (c == '\r') line += "\\r";
        else line += c;
    }
    return line;
}

Logger& Logger::instance() {
    static Logger inst;
    return inst;
}

void Logger::log(LogLevel level, const std::string& category, const std::string& message) {
    if (static_cast<int>(level) < static_cast<int>(min_level_)) {
        return;
    }

    auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    LogEntry entry;
    std::vector<Listener> cbs;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        entry.seq = next_seq_++;
        entry.timestamp_ms = now;
        entry.level = level;
        entry.category = category;
        entry.message = message;

        entries_.push_back(entry);
        while (entries_.size() > max_entries_) {
            entries_.pop_front();
        }
        cbs.reserve(listeners_.size());
        for (const auto& kv : listeners_) {
            cbs.push_back(kv.second);
        }

        // Append to the persistent debug log file while still holding the lock, so
        // writes from concurrent threads are serialized and land in seq order. The
        // stream is never touched by the listener callbacks below, so there is no
        // reentrancy risk from doing this inside the critical section.
        sink_write_locked(entry);
    }

    for (const auto& cb : cbs) {
        if (cb) cb(entry);
    }
}

void Logger::ingest_external(const std::string& source, const std::string& raw_line) {
    LogLevel lvl = LogLevel::Info;
    if (raw_line.find("ERROR") != std::string::npos || raw_line.find("FAIL") != std::string::npos) {
        lvl = LogLevel::Error;
    } else if (raw_line.find("WARN") != std::string::npos) {
        lvl = LogLevel::Warn;
    }
    log(lvl, source, raw_line);
}

std::vector<LogEntry> Logger::get_entries(uint64_t since_seq, size_t limit,
                                          const std::string& category_filter) const {
    std::lock_guard<std::mutex> lk(mutex_);
    std::vector<LogEntry> out;
    for (const auto& e : entries_) {
        if (e.seq <= since_seq) continue;
        if (!category_filter.empty() && e.category != category_filter) continue;
        out.push_back(e);
        if (out.size() >= limit) break;
    }
    return out;
}

void Logger::set_max_entries(size_t max_entries) {
    std::lock_guard<std::mutex> lk(mutex_);
    max_entries_ = std::max<size_t>(64, max_entries);
    while (entries_.size() > max_entries_) {
        entries_.pop_front();
    }
}

void Logger::set_min_level(LogLevel lvl) {
    std::lock_guard<std::mutex> lk(mutex_);
    min_level_ = lvl;
}

void Logger::clear() {
    std::lock_guard<std::mutex> lk(mutex_);
    entries_.clear();
}

bool Logger::enable_file_sink(const std::string& path, bool truncate) {
    auto ofs = std::make_shared<std::ofstream>();
    std::ios_base::openmode mode = std::ios::out | (truncate ? std::ios::trunc : std::ios::app);
    ofs->open(path, mode);
    if (!ofs->is_open()) {
        // Keep in-memory logging working even if the file could not be created.
        log(LogLevel::Warn, "debug", "Could not open debug log file: " + path);
        return false;
    }

    std::error_code ec;
    auto existing = truncate ? std::uintmax_t{0} : std::filesystem::file_size(path, ec);
    if (ec) existing = 0;

    std::shared_ptr<std::ofstream> previous;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        previous = file_sink_;
        file_sink_ = ofs;
        file_sink_path_ = path;
        sink_bytes_ = static_cast<size_t>(existing);
        sink_pending_lines_ = 0;
        sink_suppressed_ = 0;

        // Flush everything already captured (e.g. very early constructor traces) so
        // the file contains the full boot sequence from entry #1. This all happens
        // under the lock, so no concurrent log() can interleave with the backlog.
        sink_write_line_locked("==== MemForge debug log opened (" + path + ") ====", false);
        for (const auto& e : entries_) {
            sink_write_locked(e);
        }
        if (file_sink_) file_sink_->flush();
        sink_pending_lines_ = 0;
    }
    if (previous && previous->is_open()) {
        previous->flush();
        previous->close();
    }
    return true;
}

void Logger::disable_file_sink() {
    std::shared_ptr<std::ofstream> old;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        old = file_sink_;
        file_sink_.reset();
        file_sink_path_.clear();
    }
    if (old && old->is_open()) {
        old->flush();
        old->close();
    }
}

void Logger::set_file_sink_max_bytes(size_t max_bytes) {
    std::lock_guard<std::mutex> lk(mutex_);
    sink_max_bytes_ = std::max<size_t>(1024, max_bytes);
}

void Logger::set_file_sink_noisy_categories(std::vector<std::string> categories) {
    std::lock_guard<std::mutex> lk(mutex_);
    sink_noisy_categories_ = std::move(categories);
}

void Logger::sink_write_line_locked(const std::string& line, bool force_flush) {
    if (!file_sink_ || !file_sink_->is_open()) return;
    (*file_sink_) << line << '\n';
    sink_bytes_ += line.size() + 1;
    // Flush eagerly for trace/debug/warn+ records (what we need after a crash);
    // batch everything else so ordinary logging does not cost one syscall per line.
    if (force_flush || ++sink_pending_lines_ >= 32) {
        file_sink_->flush();
        sink_pending_lines_ = 0;
    }
    if (sink_bytes_ >= sink_max_bytes_) {
        sink_rotate_locked();
    }
}

void Logger::sink_write_locked(const LogEntry& e) {
    if (!file_sink_ || !file_sink_->is_open()) return;

    if (std::find(sink_noisy_categories_.begin(), sink_noisy_categories_.end(), e.category) !=
        sink_noisy_categories_.end()) {
        ++sink_suppressed_;
        if (sink_suppressed_ == 1 || sink_suppressed_ % 1000 == 0) {
            sink_write_line_locked("---- " + std::to_string(sink_suppressed_) +
                                       " high-frequency '" + e.category +
                                       "' entries not written to this file (see MCP detect_tamper_checks / stealth_status) ----",
                                   true);
        }
        return;
    }

    const bool urgent = e.level >= LogLevel::Warn || starts_with(e.category, "trace") ||
                        starts_with(e.category, "debug");
    sink_write_line_locked(format_entry(e), urgent);
}

void Logger::sink_rotate_locked() {
    if (!file_sink_ || file_sink_path_.empty()) return;
    file_sink_->flush();
    file_sink_->close();

    const std::string rotated = file_sink_path_ + ".1";
    std::remove(rotated.c_str()); // rename() fails on Windows if the target exists
    std::rename(file_sink_path_.c_str(), rotated.c_str());

    auto fresh = std::make_shared<std::ofstream>();
    fresh->open(file_sink_path_, std::ios::out | std::ios::trunc);
    sink_bytes_ = 0;
    sink_pending_lines_ = 0;
    if (!fresh->is_open()) {
        // Could not reopen: drop the sink rather than writing into a closed stream.
        file_sink_.reset();
        return;
    }
    file_sink_ = fresh;
    sink_write_line_locked("==== MemForge debug log rotated (previous: " + rotated + ") ====", false);
}

bool Logger::file_sink_enabled() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return file_sink_ && file_sink_->is_open();
}

std::string Logger::file_sink_path() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return file_sink_path_;
}

uint64_t Logger::add_listener(Listener cb) {
    std::lock_guard<std::mutex> lk(mutex_);
    uint64_t id = next_listener_id_++;
    listeners_.emplace_back(id, std::move(cb));
    return id;
}

void Logger::remove_listener(uint64_t id) {
    std::lock_guard<std::mutex> lk(mutex_);
    listeners_.erase(
        std::remove_if(listeners_.begin(), listeners_.end(),
                       [id](const auto& p) { return p.first == id; }),
        listeners_.end());
}

} // namespace memforge
