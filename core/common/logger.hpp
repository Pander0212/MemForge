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

/// Central thread-safe ring-buffer logger. Captures MemForge core, Lua,
/// MCP and redirected Titanox logs so both Overlay UI and MCP can read them.
class Logger {
public:
    static Logger& instance();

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

    using Listener = std::function<void(const LogEntry&)>;
    uint64_t add_listener(Listener cb);
    void remove_listener(uint64_t id);

private:
    Logger() = default;

    mutable std::mutex mutex_;
    std::deque<LogEntry> entries_;
    size_t max_entries_ = 4096;
    LogLevel min_level_ = LogLevel::Debug;
    uint64_t next_seq_ = 1;
    uint64_t next_listener_id_ = 1;
    std::vector<std::pair<uint64_t, Listener>> listeners_;
};

} // namespace memforge
