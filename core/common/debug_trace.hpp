#pragma once

#include "core/common/logger.hpp"

#include <atomic>
#include <string>

namespace memforge {

class DebugTrace {
public:
    static DebugTrace& instance();

    bool enabled() const { return enabled_.load(std::memory_order_relaxed); }
    void set_enabled(bool on) { enabled_.store(on, std::memory_order_relaxed); }

    bool init_file(const std::string& path, bool truncate = false, bool force = false);
    bool init_mirror_file(const std::string& path, bool truncate = false);

    bool file_ready() const { return Logger::instance().file_sink_enabled(); }
    std::string file_path() const;
    size_t file_bytes() const { return Logger::instance().file_sink_bytes_written(); }

    void event(const std::string& where, const std::string& detail = "");

    class ScopedTrace {
    public:
        explicit ScopedTrace(const char* fn, const char* detail = "");
        ~ScopedTrace();
        ScopedTrace(const ScopedTrace&) = delete;
        ScopedTrace& operator=(const ScopedTrace&) = delete;

    private:
        const char* fn_;
        bool active_;
    };

private:
    DebugTrace() = default;

    std::atomic<bool> enabled_{true};
};

} // namespace memforge

#define MF_TRACE(...) \
    do { \
        if (::memforge::DebugTrace::instance().enabled()) { \
            ::memforge::DebugTrace::instance().event(__VA_ARGS__); \
        } \
    } while (0)

#define MF_TRACE_CONCAT_INNER(a, b) a##b
#define MF_TRACE_CONCAT(a, b) MF_TRACE_CONCAT_INNER(a, b)

#define MF_TRACE_FN(...) \
    ::memforge::DebugTrace::ScopedTrace MF_TRACE_CONCAT(_mf_scoped_trace_, __LINE__)( \
        __func__, "" __VA_ARGS__)
