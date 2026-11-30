#include "core/common/logger.hpp"

#include <algorithm>
#include <cstdio>
#include <ctime>

namespace memforge {

std::string Logger::format_entry(const LogEntry& e) {
    // Human-readable local wall-clock timestamp + monotonically increasing seq so
    // the exact startup order of functions is unambiguous in the file.
    std::time_t secs = static_cast<std::time_t>(e.timestamp_ms / 1000);
    int ms = static_cast<int>(e.timestamp_ms % 1000);
    std::tm tmv{};
#if defined(_WIN32)
    localtime_s(&tmv, &secs);
#else
    localtime_r(&secs, &tmv);
#endif
    char ts[32];
    std::snprintf(ts, sizeof(ts), "%02d:%02d:%02d.%03d",
                  tmv.tm_hour, tmv.tm_min, tmv.tm_sec, ms);

    std::string line;
    line.reserve(e.category.size() + e.message.size() + 48);
    line += ts;
    line += " #";
    line += std::to_string(e.seq);
    line += " [";
    line += log_level_to_string(e.level);
    line += "][";
    line += e.category;
    line += "] ";
    line += e.message;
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
        if (file_sink_ && file_sink_->is_open()) {
            (*file_sink_) << format_entry(entry) << '\n';
            file_sink_->flush();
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

bool Logger::enable_file_sink(const std::string& path, bool truncate) {
    auto ofs = std::make_shared<std::ofstream>();
    std::ios_base::openmode mode = std::ios::out | (truncate ? std::ios::trunc : std::ios::app);
    ofs->open(path, mode);
    if (!ofs->is_open()) {
        // Keep in-memory logging working even if the file could not be created.
        log(LogLevel::Warn, "debug", "Could not open debug log file: " + path);
        return false;
    }

    {
        std::lock_guard<std::mutex> lk(mutex_);
        // Flush everything already captured (e.g. very early constructor traces)
        // so the file contains the full boot sequence from entry #1. This runs
        // under the lock and *before* file_sink_ is published, so no concurrent
        // log() can touch the stream until the backlog has been written in order.
        (*ofs) << "==== MemForge debug log opened (" << path << ") ====\n";
        for (const auto& e : entries_) {
            (*ofs) << format_entry(e) << '\n';
        }
        ofs->flush();
        file_sink_ = ofs;
        file_sink_path_ = path;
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
