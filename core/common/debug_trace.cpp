#include "core/common/debug_trace.hpp"

namespace memforge {

DebugTrace& DebugTrace::instance() {
    static DebugTrace inst;
    return inst;
}

bool DebugTrace::init_file(const std::string& path, bool truncate, bool force) {
    if (!force && Logger::instance().file_sink_enabled()) {
        return true;
    }
    bool ok = Logger::instance().enable_file_sink(path, truncate);
    if (ok) {
        Logger::instance().info("debug", "DebugTrace file sink active: " + path);
    }
    return ok;
}

bool DebugTrace::init_mirror_file(const std::string& path, bool truncate) {
    bool ok = Logger::instance().enable_mirror_file_sink(path, truncate);
    if (ok) {
        Logger::instance().info("debug", "DebugTrace mirror sink active: " + path);
    }
    return ok;
}

std::string DebugTrace::file_path() const {
    return Logger::instance().file_sink_path();
}

void DebugTrace::event(const std::string& where, const std::string& detail) {
    if (!enabled_.load(std::memory_order_relaxed)) return;
    if (detail.empty()) {
        Logger::instance().log(LogLevel::Debug, "trace", where);
    } else {
        Logger::instance().log(LogLevel::Debug, "trace", where + ": " + detail);
    }
}

DebugTrace::ScopedTrace::ScopedTrace(const char* fn, const char* detail)
    : fn_(fn), active_(DebugTrace::instance().enabled()) {
    if (active_) {
        std::string msg = std::string("-> enter ") + (fn_ ? fn_ : "?");
        if (detail && *detail) msg += std::string(" (") + detail + ")";
        Logger::instance().log(LogLevel::Debug, "trace.fn", msg);
    }
}

DebugTrace::ScopedTrace::~ScopedTrace() {
    if (active_) {
        Logger::instance().log(LogLevel::Debug, "trace.fn",
                               std::string("<- leave ") + (fn_ ? fn_ : "?"));
    }
}

} // namespace memforge
