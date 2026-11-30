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
/// Log tab and via the MCP `read_logs` resource.
class DebugTrace {
public:
    static DebugTrace& instance();

    /// Enabled by default. When disabled, all trace macros become near-zero-cost.
    bool enabled() const { return enabled_.load(std::memory_order_relaxed); }
    void set_enabled(bool on) { enabled_.store(on, std::memory_order_relaxed); }

    /// Opens/attaches the persistent debug log file. Safe to call multiple times;
    /// the first successful call wins unless `force` re-points it. On the first
    /// successful init the full already-captured backlog is flushed to the file.
    /// `truncate` starts the file fresh (default: keep appending across launches).
    bool init_file(const std::string& path, bool truncate = false, bool force = false);

    bool file_ready() const { return file_ready_.load(std::memory_order_relaxed); }
    std::string file_path() const;

    /// Point-in-time trace event (a function was reached / a thing happened).
    void event(const std::string& where, const std::string& detail = "");

    /// Scoped RAII tracer: logs "-> enter <fn>" on construction and
    /// "<- leave <fn>" on destruction, so call nesting/duration is visible.
    class ScopedTrace {
    public:
        ScopedTrace(const char* fn, const std::string& detail);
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
    std::atomic<bool> file_ready_{false};
};

} // namespace memforge

// --- Convenience macros -----------------------------------------------------
// MF_TRACE("boot", "starting MCP server")   -> point event
// MF_TRACE_FN("il2cpp background init")      -> scoped enter/leave for this fn
//
// The __VA_ARGS__ detail is optional.

#define MF_TRACE(where, ...) \
    ::memforge::DebugTrace::instance().event((where), ##__VA_ARGS__)

#define MF_TRACE_CONCAT_INNER(a, b) a##b
#define MF_TRACE_CONCAT(a, b) MF_TRACE_CONCAT_INNER(a, b)

#define MF_TRACE_FN(...) \
    ::memforge::DebugTrace::ScopedTrace MF_TRACE_CONCAT(_mf_scoped_trace_, __LINE__)( \
        __func__, std::string(__VA_ARGS__ ""))
