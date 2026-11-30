#pragma once

#include "core/common/logger.hpp"

#include <atomic>
#include <string>

namespace memforge {

/// Always-on startup/debug tracer.
///
/// Unlike the rest of MemForge's logging (which only lives in the in-memory ring
/// buffer until something reads it), DebugTrace is enabled from the very first
/// constructor and mirrors every trace into a persistent on-disk log file. This
/// makes it possible to see exactly which functions run during dylib load/boot
/// and in which order, even if the host app crashes before the overlay or MCP
/// server ever comes up.
///
/// Trace lines land in the "trace" (point events) / "trace.fn" (scoped
/// enter/exit) categories at Debug level, so they also show up in the Overlay
/// Log tab and via the MCP `debug_log` tool.
class DebugTrace {
public:
    static DebugTrace& instance();

    /// Enabled by default. The MF_TRACE macros check this flag before evaluating
    /// their arguments, so a disabled tracer costs one relaxed atomic load.
    bool enabled() const { return enabled_.load(std::memory_order_relaxed); }
    void set_enabled(bool on) { enabled_.store(on, std::memory_order_relaxed); }

    /// Opens/attaches the persistent debug log file. No-op (returns true) if a file
    /// is already active, unless `force` re-points it. On success the already-captured
    /// backlog is flushed first so the file holds the full boot sequence.
    /// `truncate` starts the file fresh (default: keep appending across launches;
    /// the file is size-capped and rotated by the Logger).
    bool init_file(const std::string& path, bool truncate = false, bool force = false);

    /// Live state of the Logger's file sink (never cached here, so it cannot go stale).
    bool file_ready() const { return Logger::instance().file_sink_enabled(); }
    std::string file_path() const;

    /// Point-in-time trace event (a function was reached / a thing happened).
    void event(const std::string& where, const std::string& detail = "");

    /// Scoped RAII tracer: logs "-> enter <fn>" on construction and
    /// "<- leave <fn>" on destruction, so call nesting is visible.
    class ScopedTrace {
    public:
        ScopedTrace(const char* fn, const char* detail);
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

// --- Convenience macros -----------------------------------------------------
// MF_TRACE("boot", "starting MCP server")  -> point event (detail optional)
// MF_TRACE_FN("what this function does")   -> scoped enter/leave for this function;
//                                             the description must be a string literal.
// Arguments are only evaluated when tracing is enabled.

#define MF_TRACE(where, ...) \
    do { \
        if (::memforge::DebugTrace::instance().enabled()) { \
            ::memforge::DebugTrace::instance().event((where), ##__VA_ARGS__); \
        } \
    } while (0)

#define MF_TRACE_CONCAT_INNER(a, b) a##b
#define MF_TRACE_CONCAT(a, b) MF_TRACE_CONCAT_INNER(a, b)

#define MF_TRACE_FN(...) \
    ::memforge::DebugTrace::ScopedTrace MF_TRACE_CONCAT(_mf_scoped_trace_, __LINE__)( \
        __func__, "" __VA_ARGS__)
