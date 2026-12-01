#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

namespace memforge {

enum class LogLevel {
    Debug,
    Info,
    Warn,
    Error
};

inline std::string log_level_to_string(LogLevel lvl) {
    switch (lvl) {
        case LogLevel::Debug: return "DEBUG";
        case LogLevel::Info:  return "INFO";
        case LogLevel::Warn:  return "WARN";
        case LogLevel::Error: return "ERROR";
    }
    return "INFO";
}

struct LogEntry {
    uint64_t    seq = 0;
    int64_t     timestamp_ms = 0;
    LogLevel    level = LogLevel::Info;
    std::string category;
    std::string message;
};

/// Central thread-safe ring-buffer logger with unbuffered OS-level persistent file sink.
/// Captures MemForge core, Lua, MCP and redirected Titanox logs so Overlay UI,
/// MCP, and on-disk `memforge_debug.log` stay synchronized even across crashes/SIGKILL.
class Logger {
public:
    static Logger& instance();

    /// Returns true when the current thread is executing inside Logger internals.
    /// Used by fishhook/libc stealth hooks to avoid recursive re-entry or lock inversion.
    static bool in_logger_call() noexcept;

    void log(LogLevel level, const std::string& category, const std::string& message);
    void debug(const std::string& category, const std::string& message) { log(LogLevel::Debug, category, message); }
    void info(const std::string& category, const std::string& message)  { log(LogLevel::Info, category, message); }
    void warn(const std::string& category, const std::string& message)  { log(LogLevel::Warn, category, message); }
    void error(const std::string& category, const std::string& message) { log(LogLevel::Error, category, message); }

    /// Redirect external log lines (e.g. Titanox logs) into MemForge's ring buffer.
    void ingest_external(const std::string& source, const std::string& raw_line);

    /// Returns entries with seq > since_seq (up to limit).
    std::vector<LogEntry> get_entries(uint64_t since_seq = 0, size_t limit = 500,
                                      const std::string& category_filter = "") const;

    void set_max_entries(size_t max_entries);
    void set_min_level(LogLevel lvl);
    void clear();

    /// Persistent primary file sink: every logged entry is written directly to `path`
    /// via unbuffered OS file descriptors (survives crashes and iOS SIGKILL).
    /// Parent directories are created automatically if missing.
    bool enable_file_sink(const std::string& path, bool truncate = false);
    void disable_file_sink();
    bool file_sink_enabled() const;
    std::string file_sink_path() const;
    size_t file_sink_bytes_written() const;

    /// Optional secondary mirror file sink (e.g. mirroring <Documents>/memforge_debug.log
    /// into <Documents>/MemForge/memforge_debug.log on iOS).
    bool enable_mirror_file_sink(const std::string& path, bool truncate = false);
    void disable_mirror_file_sink();
    std::string mirror_file_sink_path() const;

    /// Size cap for the log file (default 8 MiB). When exceeded, rotates to "<path>.1".
    void set_file_sink_max_bytes(size_t max_bytes);

    /// High-frequency categories (default: "stealth.event") summarized in the file sink
    /// and kept out of the in-memory ring buffer so they never evict real logs.
    void set_file_sink_noisy_categories(std::vector<std::string> categories);

    using Listener = std::function<void(const LogEntry&)>;
    uint64_t add_listener(Listener cb);
    void remove_listener(uint64_t id);

    /// Formats a single entry as a stable one-line UTC log record.
    static std::string format_entry(const LogEntry& e);

private:
    Logger() = default;
    ~Logger();

    mutable std::mutex mutex_;
    std::deque<LogEntry> entries_;
    size_t max_entries_ = 4096;
    LogLevel min_level_ = LogLevel::Debug;
    uint64_t next_seq_ = 1;
    uint64_t next_listener_id_ = 1;
    std::vector<std::pair<uint64_t, Listener>> listeners_;

    bool is_noisy_category_locked(const std::string& category) const;
    void sink_write_locked(const LogEntry& e);
    void sink_write_line_locked(const std::string& line);
    void sink_rotate_locked();
    void mirror_rotate_locked();

    int sink_fd_ = -1;
    std::string file_sink_path_;
    size_t sink_bytes_ = 0;

    int mirror_fd_ = -1;
    std::string mirror_sink_path_;
    size_t mirror_bytes_ = 0;

    size_t sink_max_bytes_ = 8u * 1024u * 1024u;
    uint64_t sink_suppressed_ = 0;
    std::vector<std::string> sink_noisy_categories_{"stealth.event"};
};

} // namespace memforge
