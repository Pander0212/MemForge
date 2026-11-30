#include "core/common/logger.hpp"

#include <algorithm>

namespace memforge {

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
