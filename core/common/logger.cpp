#include "core/common/logger.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <system_error>

#ifdef _WIN32
#include <direct.h>
#include <fcntl.h>
#include <io.h>
#include <share.h>
#include <sys/stat.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#ifdef __APPLE__
#include <os/log.h>
#endif

namespace memforge {

namespace {

thread_local int tl_logger_depth = 0;

struct LoggerCallScope {
    LoggerCallScope() noexcept { ++tl_logger_depth; }
    ~LoggerCallScope() noexcept { --tl_logger_depth; }
};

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

void ensure_parent_dirs(const std::string& file_path) {
    if (file_path.empty()) return;
    std::string norm = file_path;
#ifndef _WIN32
    for (size_t i = 1; i < norm.size(); ++i) {
        if (norm[i] == '/') {
            norm[i] = '\0';
            ::mkdir(norm.c_str(), 0755);
            norm[i] = '/';
        }
    }
#else
    std::error_code ec;
    std::filesystem::path p(file_path);
    if (p.has_parent_path()) {
        std::filesystem::create_directories(p.parent_path(), ec);
    }
#endif
}

int open_os_log_file(const std::string& path, bool truncate, size_t& out_existing_size) {
    out_existing_size = 0;
    if (path.empty()) return -1;
    ensure_parent_dirs(path);

#ifdef _WIN32
    int fd = -1;
    int flags = _O_WRONLY | _O_CREAT | (truncate ? _O_TRUNC : _O_APPEND) | _O_BINARY;
    if (_sopen_s(&fd, path.c_str(), flags, _SH_DENYNO, _S_IREAD | _S_IWRITE) != 0 || fd < 0) {
        return -1;
    }
    if (!truncate) {
        __int64 len = _filelengthi64(fd);
        if (len > 0) out_existing_size = static_cast<size_t>(len);
    }
    return fd;
#else
    int flags = O_WRONLY | O_CREAT | (truncate ? O_TRUNC : O_APPEND) | O_CLOEXEC;
    int fd = ::open(path.c_str(), flags, 0644);
    if (fd < 0) {
        return -1;
    }
    ::fchmod(fd, 0644);
    if (!truncate) {
        struct stat st {};
        if (::fstat(fd, &st) == 0 && st.st_size > 0) {
            out_existing_size = static_cast<size_t>(st.st_size);
        }
    }
    return fd;
#endif
}

void close_os_log_file(int& fd) noexcept {
    if (fd < 0) return;
#ifdef _WIN32
    _close(fd);
#else
    ::close(fd);
#endif
    fd = -1;
}

bool write_os_log_bytes(int fd, const char* data, size_t len) noexcept {
    if (fd < 0 || !data || len == 0) return false;
    size_t written = 0;
    while (written < len) {
#ifdef _WIN32
        unsigned int chunk = static_cast<unsigned int>(std::min<size_t>(len - written, 1u << 20));
        int rc = _write(fd, data + written, chunk);
        if (rc <= 0) return false;
        written += static_cast<size_t>(rc);
#else
        ssize_t rc = ::write(fd, data + written, len - written);
        if (rc < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (rc == 0) return false;
        written += static_cast<size_t>(rc);
#endif
    }
    return true;
}

#ifdef __APPLE__
void emit_apple_os_log(LogLevel lvl, const std::string& formatted) noexcept {
    os_log_type_t type = OS_LOG_TYPE_DEFAULT;
    switch (lvl) {
        case LogLevel::Debug: type = OS_LOG_TYPE_DEBUG; break;
        case LogLevel::Info:  type = OS_LOG_TYPE_INFO;  break;
        case LogLevel::Warn:  type = OS_LOG_TYPE_DEFAULT; break;
        case LogLevel::Error: type = OS_LOG_TYPE_ERROR; break;
    }
    os_log_with_type(OS_LOG_DEFAULT, type, "[MemForge] %{public}s", formatted.c_str());
}
#endif

} // namespace

Logger::~Logger() {
    LoggerCallScope scope;
    std::lock_guard<std::mutex> lk(mutex_);
    close_os_log_file(sink_fd_);
    close_os_log_file(mirror_fd_);
}

bool Logger::in_logger_call() noexcept {
    return tl_logger_depth > 0;
}

std::string Logger::format_entry(const LogEntry& e) {
    int64_t ms_total = e.timestamp_ms;
    int64_t secs = ms_total / 1000;
    int ms = static_cast<int>(ms_total % 1000);
    if (ms < 0) { ms += 1000; --secs; }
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

bool Logger::is_noisy_category_locked(const std::string& category) const {
    return std::find(sink_noisy_categories_.begin(), sink_noisy_categories_.end(), category) !=
           sink_noisy_categories_.end();
}

void Logger::log(LogLevel level, const std::string& category, const std::string& message) {
    if (tl_logger_depth > 0) {
        return;
    }
    LoggerCallScope scope;

    auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    LogEntry entry;
    std::vector<Listener> cbs;
    bool noisy = false;
#ifdef __APPLE__
    std::string apple_line;
#endif
    {
        std::lock_guard<std::mutex> lk(mutex_);
        if (static_cast<int>(level) < static_cast<int>(min_level_)) {
            return;
        }
        noisy = is_noisy_category_locked(category);
        entry.seq = next_seq_++;
        entry.timestamp_ms = now;
        entry.level = level;
        entry.category = category;
        entry.message = message;

        if (!noisy) {
            entries_.push_back(entry);
            while (entries_.size() > max_entries_) {
                entries_.pop_front();
            }
            cbs.reserve(listeners_.size());
            for (const auto& kv : listeners_) {
                cbs.push_back(kv.second);
            }
#ifdef __APPLE__
            apple_line = format_entry(entry);
#endif
        }

        sink_write_locked(entry);
    }

#ifdef __APPLE__
    if (!noisy && !apple_line.empty()) {
        emit_apple_os_log(level, apple_line);
    }
#endif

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
    LoggerCallScope scope;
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
    LoggerCallScope scope;
    std::lock_guard<std::mutex> lk(mutex_);
    max_entries_ = std::max<size_t>(64, max_entries);
    while (entries_.size() > max_entries_) {
        entries_.pop_front();
    }
}

void Logger::set_min_level(LogLevel lvl) {
    LoggerCallScope scope;
    std::lock_guard<std::mutex> lk(mutex_);
    min_level_ = lvl;
}

void Logger::clear() {
    LoggerCallScope scope;
    std::lock_guard<std::mutex> lk(mutex_);
    entries_.clear();
}

bool Logger::enable_file_sink(const std::string& path, bool truncate) {
    int new_fd = -1;
    size_t existing = 0;
    {
        LoggerCallScope scope;
        new_fd = open_os_log_file(path, truncate, existing);
    }
    if (new_fd < 0) {
        log(LogLevel::Warn, "debug", "Could not open debug log file: " + path +
                                         " (errno=" + std::to_string(errno) + ")");
        return false;
    }

    int old_fd = -1;
    {
        LoggerCallScope scope;
        std::lock_guard<std::mutex> lk(mutex_);
        old_fd = sink_fd_;
        sink_fd_ = new_fd;
        file_sink_path_ = path;
        sink_bytes_ = existing;
        sink_suppressed_ = 0;

        std::string banner = "==== MemForge debug log opened (" + path + ") ====\n";
        if (write_os_log_bytes(sink_fd_, banner.data(), banner.size())) {
            sink_bytes_ += banner.size();
        }
        for (const auto& e : entries_) {
            std::string rec = format_entry(e);
            rec.push_back('\n');
            if (write_os_log_bytes(sink_fd_, rec.data(), rec.size())) {
                sink_bytes_ += rec.size();
            }
        }
        if (sink_bytes_ >= sink_max_bytes_) {
            sink_rotate_locked();
        }
    }
    {
        LoggerCallScope scope;
        close_os_log_file(old_fd);
    }
    return true;
}

void Logger::disable_file_sink() {
    int old_sink = -1;
    int old_mirror = -1;
    {
        LoggerCallScope scope;
        std::lock_guard<std::mutex> lk(mutex_);
        old_sink = sink_fd_;
        sink_fd_ = -1;
        file_sink_path_.clear();
        sink_bytes_ = 0;

        old_mirror = mirror_fd_;
        mirror_fd_ = -1;
        mirror_sink_path_.clear();
        mirror_bytes_ = 0;
    }
    LoggerCallScope scope;
    close_os_log_file(old_sink);
    close_os_log_file(old_mirror);
}

bool Logger::enable_mirror_file_sink(const std::string& path, bool truncate) {
    LoggerCallScope scope;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        if (path.empty() || path == file_sink_path_) {
            return false;
        }
        if (mirror_fd_ >= 0 && mirror_sink_path_ == path && !truncate) {
            return true;
        }
    }

    size_t existing = 0;
    int new_fd = open_os_log_file(path, truncate, existing);
    if (new_fd < 0) return false;

    int old_fd = -1;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        old_fd = mirror_fd_;
        mirror_fd_ = new_fd;
        mirror_sink_path_ = path;
        mirror_bytes_ = existing;

        std::string banner = "==== MemForge debug mirror log opened (" + path + ") ====\n";
        if (write_os_log_bytes(mirror_fd_, banner.data(), banner.size())) {
            mirror_bytes_ += banner.size();
        }
        for (const auto& e : entries_) {
            std::string rec = format_entry(e);
            rec.push_back('\n');
            if (write_os_log_bytes(mirror_fd_, rec.data(), rec.size())) {
                mirror_bytes_ += rec.size();
            }
        }
    }
    close_os_log_file(old_fd);
    return true;
}

void Logger::disable_mirror_file_sink() {
    int old_fd = -1;
    {
        LoggerCallScope scope;
        std::lock_guard<std::mutex> lk(mutex_);
        old_fd = mirror_fd_;
        mirror_fd_ = -1;
        mirror_sink_path_.clear();
        mirror_bytes_ = 0;
    }
    LoggerCallScope scope;
    close_os_log_file(old_fd);
}

std::string Logger::mirror_file_sink_path() const {
    LoggerCallScope scope;
    std::lock_guard<std::mutex> lk(mutex_);
    return mirror_sink_path_;
}

void Logger::set_file_sink_max_bytes(size_t max_bytes) {
    LoggerCallScope scope;
    std::lock_guard<std::mutex> lk(mutex_);
    sink_max_bytes_ = std::max<size_t>(1024, max_bytes);
}

void Logger::set_file_sink_noisy_categories(std::vector<std::string> categories) {
    LoggerCallScope scope;
    std::lock_guard<std::mutex> lk(mutex_);
    sink_noisy_categories_ = std::move(categories);
}

void Logger::sink_write_line_locked(const std::string& line) {
    if (sink_fd_ < 0 && mirror_fd_ < 0) return;

    std::string raw;
    raw.reserve(line.size() + 1);
    raw += line;
    raw.push_back('\n');

    if (sink_fd_ >= 0) {
        if (write_os_log_bytes(sink_fd_, raw.data(), raw.size())) {
            sink_bytes_ += raw.size();
            if (sink_bytes_ >= sink_max_bytes_) {
                sink_rotate_locked();
            }
        }
    }

    if (mirror_fd_ >= 0) {
        if (write_os_log_bytes(mirror_fd_, raw.data(), raw.size())) {
            mirror_bytes_ += raw.size();
            if (mirror_bytes_ >= sink_max_bytes_) {
                mirror_rotate_locked();
            }
        }
    }
}

void Logger::sink_write_locked(const LogEntry& e) {
    if (sink_fd_ < 0 && mirror_fd_ < 0) return;

    if (is_noisy_category_locked(e.category)) {
        ++sink_suppressed_;
        if (sink_suppressed_ == 1 || sink_suppressed_ % 1000 == 0) {
            sink_write_line_locked("---- " + std::to_string(sink_suppressed_) +
                                   " high-frequency '" + e.category +
                                   "' entries not written to this file (see MCP detect_tamper_checks / stealth_status) ----");
        }
        return;
    }

    sink_write_line_locked(format_entry(e));
}

void Logger::sink_rotate_locked() {
    if (sink_fd_ < 0 || file_sink_path_.empty()) return;
    close_os_log_file(sink_fd_);

    const std::string rotated = file_sink_path_ + ".1";
    std::remove(rotated.c_str());
    std::rename(file_sink_path_.c_str(), rotated.c_str());

    size_t existing = 0;
    sink_fd_ = open_os_log_file(file_sink_path_, /*truncate=*/true, existing);
    sink_bytes_ = 0;
    if (sink_fd_ < 0) {
        return;
    }
    std::string marker = "==== MemForge debug log rotated (previous: " + rotated + ") ====\n";
    if (write_os_log_bytes(sink_fd_, marker.data(), marker.size())) {
        sink_bytes_ += marker.size();
    }
}

void Logger::mirror_rotate_locked() {
    if (mirror_fd_ < 0 || mirror_sink_path_.empty()) return;
    close_os_log_file(mirror_fd_);

    const std::string rotated = mirror_sink_path_ + ".1";
    std::remove(rotated.c_str());
    std::rename(mirror_sink_path_.c_str(), rotated.c_str());

    size_t existing = 0;
    mirror_fd_ = open_os_log_file(mirror_sink_path_, /*truncate=*/true, existing);
    mirror_bytes_ = 0;
}

bool Logger::file_sink_enabled() const {
    LoggerCallScope scope;
    std::lock_guard<std::mutex> lk(mutex_);
    return sink_fd_ >= 0;
}

std::string Logger::file_sink_path() const {
    LoggerCallScope scope;
    std::lock_guard<std::mutex> lk(mutex_);
    return file_sink_path_;
}

size_t Logger::file_sink_bytes_written() const {
    LoggerCallScope scope;
    std::lock_guard<std::mutex> lk(mutex_);
    return sink_bytes_;
}

uint64_t Logger::add_listener(Listener cb) {
    LoggerCallScope scope;
    std::lock_guard<std::mutex> lk(mutex_);
    uint64_t id = next_listener_id_++;
    listeners_.emplace_back(id, std::move(cb));
    return id;
}

void Logger::remove_listener(uint64_t id) {
    LoggerCallScope scope;
    std::lock_guard<std::mutex> lk(mutex_);
    listeners_.erase(
        std::remove_if(listeners_.begin(), listeners_.end(),
                       [id](const auto& p) { return p.first == id; }),
        listeners_.end());
}

} // namespace memforge
