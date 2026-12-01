#include "scanner/memory_scanner.hpp"
#include "core/common/logger.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstring>
#include <iomanip>
#include <sstream>

namespace memforge::scanner {

namespace {

struct ParsedPattern {
    std::vector<uint8_t> bytes;
    std::vector<uint8_t> mask; // 1 = exact, 0 = wildcard
};

Result<ParsedPattern> parse_aob_pattern(const std::string& pat) {
    ParsedPattern out;
    std::istringstream iss(pat);
    std::string tok;
    while (iss >> tok) {
        if (tok == "?" || tok == "??" || tok == "*") {
            out.bytes.push_back(0);
            out.mask.push_back(0);
        } else if (tok.size() == 2) {
            auto b = hex_to_bytes(tok);
            if (!b || b.value().size() != 1) {
                return Result<ParsedPattern>::err("INVALID_PATTERN",
                                                  "Invalid pattern token: '" + tok + "'",
                                                  "Use space-separated hex bytes or ?? wildcards, e.g. 1F 20 ?? D6");
            }
            out.bytes.push_back(b.value()[0]);
            out.mask.push_back(1);
        } else {
            return Result<ParsedPattern>::err("INVALID_PATTERN",
                                              "Unexpected token length in pattern: '" + tok + "'",
                                              "Separate each 2-character hex byte with spaces");
        }
    }
    if (out.bytes.empty()) {
        return Result<ParsedPattern>::err("EMPTY_PATTERN", "AOB pattern is empty",
                                          "Provide at least one byte like '1F 20 ?? D6'");
    }
    return Result<ParsedPattern>::ok(std::move(out));
}

double bytes_to_double(ValueType t, const uint8_t* p, size_t n) {
    auto load = [&](auto& v) {
        if (n >= sizeof(v)) std::memcpy(&v, p, sizeof(v));
    };
    switch (t) {
        case ValueType::Int8:    { int8_t v = 0; load(v); return static_cast<double>(v); }
        case ValueType::UInt8:   { uint8_t v = 0; load(v); return static_cast<double>(v); }
        case ValueType::Int16:   { int16_t v = 0; load(v); return static_cast<double>(v); }
        case ValueType::UInt16:  { uint16_t v = 0; load(v); return static_cast<double>(v); }
        case ValueType::Int32:   { int32_t v = 0; load(v); return static_cast<double>(v); }
        case ValueType::UInt32:  { uint32_t v = 0; load(v); return static_cast<double>(v); }
        case ValueType::Int64:   { int64_t v = 0; load(v); return static_cast<double>(v); }
        case ValueType::UInt64:  { uint64_t v = 0; load(v); return static_cast<double>(v); }
        case ValueType::Float32: { float v = 0; load(v); return static_cast<double>(v); }
        case ValueType::Float64: { double v = 0; load(v); return v; }
        case ValueType::Bool:    { uint8_t v = 0; load(v); return v ? 1.0 : 0.0; }
        default:                 return 0.0;
    }
}

bool match_value(const ScanQuery& q, const uint8_t* cur, size_t len, const uint8_t* prev = nullptr) {
    if (q.mode == ScanMode::UnknownInitial) return true;
    if (q.mode == ScanMode::StringUTF8 || q.mode == ScanMode::StringUTF16) {
        return len == q.value_bytes.size() && std::memcmp(cur, q.value_bytes.data(), len) == 0;
    }
    if (q.mode == ScanMode::Exact) {
        if (len != q.value_bytes.size()) return false;
        if (std::memcmp(cur, q.value_bytes.data(), len) == 0) return true;
        // For Float32/Float64 exact UI queries, also accept sub-1e-4 rounding representations
        // (e.g. game stores 99.99999f when HUD shows 100).
        if (q.type == ValueType::Float32 || q.type == ValueType::Float64) {
            double c = bytes_to_double(q.type, cur, len);
            double target = bytes_to_double(q.type, q.value_bytes.data(), len);
            if (std::isfinite(c) && std::isfinite(target)) {
                double eps = std::max(1e-4, std::fabs(target) * 1e-5);
                return std::fabs(c - target) <= eps;
            }
        }
        return false;
    }

    double c = bytes_to_double(q.type, cur, len);
    if (!std::isfinite(c)) return false;

    if (q.mode == ScanMode::FuzzyFloat) {
        double target = bytes_to_double(q.type, q.value_bytes.data(), q.value_bytes.size());
        return std::fabs(c - target) <= q.fuzzy_tolerance;
    }
    if (q.mode == ScanMode::Range) {
        double lo = bytes_to_double(q.type, q.value_bytes.data(), q.value_bytes.size());
        double hi = bytes_to_double(q.type, q.value_max_bytes.data(), q.value_max_bytes.size());
        if (lo > hi) std::swap(lo, hi);
        return c >= lo && c <= hi;
    }
    if (q.mode == ScanMode::GreaterThan) {
        if (prev && q.value_bytes.empty()) {
            double p = bytes_to_double(q.type, prev, len);
            return std::isfinite(p) && c > p;
        }
        double target = bytes_to_double(q.type, q.value_bytes.data(), q.value_bytes.size());
        return c > target;
    }
    if (q.mode == ScanMode::LessThan) {
        if (prev && q.value_bytes.empty()) {
            double p = bytes_to_double(q.type, prev, len);
            return std::isfinite(p) && c < p;
        }
        double target = bytes_to_double(q.type, q.value_bytes.data(), q.value_bytes.size());
        return c < target;
    }
    if (prev) {
        double p = bytes_to_double(q.type, prev, len);
        if (q.mode == ScanMode::Changed)   return std::memcmp(cur, prev, len) != 0;
        if (q.mode == ScanMode::Unchanged) return std::memcmp(cur, prev, len) == 0;
        if (q.mode == ScanMode::IncreasedBy) {
            double delta = bytes_to_double(q.type, q.value_bytes.data(), q.value_bytes.size());
            return std::isfinite(p) && std::fabs((c - p) - delta) <= q.fuzzy_tolerance;
        }
        if (q.mode == ScanMode::DecreasedBy) {
            double delta = bytes_to_double(q.type, q.value_bytes.data(), q.value_bytes.size());
            return std::isfinite(p) && std::fabs((p - c) - delta) <= q.fuzzy_tolerance;
        }
    }
    return false;
}

std::string trim_copy(const std::string& s) {
    size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

std::string format_clean_float(double v, int max_decimals) {
    if (!std::isfinite(v)) return "NaN";
    double av = std::fabs(v);
    if (av > 0.0 && (av < 1e-4 || av >= 1e12)) {
        std::ostringstream oss;
        oss << std::scientific << std::setprecision(4) << v;
        return oss.str();
    }
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(max_decimals) << v;
    std::string s = oss.str();
    if (s.find('.') != std::string::npos) {
        while (!s.empty() && s.back() == '0') s.pop_back();
        if (!s.empty() && s.back() == '.') s.pop_back();
    }
    if (s == "-0") s = "0";
    return s;
}

} // namespace

// ---------------------- ScanResultStore ----------------------

ScanResultStore::ScanResultStore(size_t spill_threshold, std::filesystem::path spill_dir)
    : spill_threshold_(std::max<size_t>(100, spill_threshold)),
      spill_dir_(std::move(spill_dir)) {}

ScanResultStore::~ScanResultStore() {
    clear();
}

void ScanResultStore::clear() {
    mem_hits_.clear();
    total_count_ = 0;
    if (spilled_ && !spill_file_.empty()) {
        std::error_code ec;
        std::filesystem::remove(spill_file_, ec);
    }
    spilled_ = false;
    spill_file_.clear();
}

void ScanResultStore::spill_memory_to_disk() {
    if (spilled_) return;
    std::error_code ec;
    std::filesystem::create_directories(spill_dir_, ec);
    spill_file_ = spill_dir_ / ("memforge_scan_" + std::to_string(++spill_seq_) + "_" +
                                std::to_string(reinterpret_cast<uintptr_t>(this)) + ".bin");
    std::ofstream ofs(spill_file_, std::ios::binary | std::ios::trunc);
    if (!ofs) return;
    for (const auto& h : mem_hits_) {
        uint64_t addr = static_cast<uint64_t>(h.address);
        uint8_t vt = static_cast<uint8_t>(h.type);
        uint32_t sz = static_cast<uint32_t>(h.value_bytes.size());
        ofs.write(reinterpret_cast<const char*>(&addr), sizeof(addr));
        ofs.write(reinterpret_cast<const char*>(&vt), sizeof(vt));
        ofs.write(reinterpret_cast<const char*>(&sz), sizeof(sz));
        if (sz > 0) ofs.write(reinterpret_cast<const char*>(h.value_bytes.data()), sz);
    }
    mem_hits_.clear();
    mem_hits_.shrink_to_fit();
    spilled_ = true;
}

void ScanResultStore::append_batch(const std::vector<ScanHit>& hits) {
    if (hits.empty()) return;
    if (!spilled_ && (total_count_ + hits.size() > spill_threshold_)) {
        spill_memory_to_disk();
    }
    if (spilled_) {
        std::ofstream ofs(spill_file_, std::ios::binary | std::ios::app);
        for (const auto& h : hits) {
            uint64_t addr = static_cast<uint64_t>(h.address);
            uint8_t vt = static_cast<uint8_t>(h.type);
            uint32_t sz = static_cast<uint32_t>(h.value_bytes.size());
            ofs.write(reinterpret_cast<const char*>(&addr), sizeof(addr));
            ofs.write(reinterpret_cast<const char*>(&vt), sizeof(vt));
            ofs.write(reinterpret_cast<const char*>(&sz), sizeof(sz));
            if (sz > 0) ofs.write(reinterpret_cast<const char*>(h.value_bytes.data()), sz);
        }
    } else {
        mem_hits_.insert(mem_hits_.end(), hits.begin(), hits.end());
    }
    total_count_ += hits.size();
}

std::vector<ScanHit> ScanResultStore::page(size_t offset, size_t limit) const {
    std::vector<ScanHit> out;
    if (offset >= total_count_ || limit == 0) return out;
    if (!spilled_) {
        size_t end = std::min(total_count_, offset + limit);
        out.assign(mem_hits_.begin() + static_cast<ptrdiff_t>(offset),
                   mem_hits_.begin() + static_cast<ptrdiff_t>(end));
        return out;
    }
    std::ifstream ifs(spill_file_, std::ios::binary);
    if (!ifs) return out;
    size_t idx = 0;
    while (ifs.good() && out.size() < limit) {
        uint64_t addr = 0;
        uint8_t vt = 0;
        uint32_t sz = 0;
        if (!ifs.read(reinterpret_cast<char*>(&addr), sizeof(addr))) break;
        if (!ifs.read(reinterpret_cast<char*>(&vt), sizeof(vt))) break;
        if (!ifs.read(reinterpret_cast<char*>(&sz), sizeof(sz))) break;
        if (idx < offset) {
            ifs.seekg(sz, std::ios::cur);
            ++idx;
            continue;
        }
        ScanHit h;
        h.address = static_cast<Address>(addr);
        h.type = static_cast<ValueType>(vt);
        h.value_bytes.resize(sz);
        if (sz > 0) ifs.read(reinterpret_cast<char*>(h.value_bytes.data()), sz);
        out.push_back(std::move(h));
        ++idx;
    }
    return out;
}

void ScanResultStore::for_each(const std::function<void(const ScanHit&)>& fn) const {
    if (!spilled_) {
        for (const auto& h : mem_hits_) fn(h);
        return;
    }
    std::ifstream ifs(spill_file_, std::ios::binary);
    while (ifs.good()) {
        uint64_t addr = 0;
        uint8_t vt = 0;
        uint32_t sz = 0;
        if (!ifs.read(reinterpret_cast<char*>(&addr), sizeof(addr))) break;
        if (!ifs.read(reinterpret_cast<char*>(&vt), sizeof(vt))) break;
        if (!ifs.read(reinterpret_cast<char*>(&sz), sizeof(sz))) break;
        ScanHit h;
        h.address = static_cast<Address>(addr);
        h.type = static_cast<ValueType>(vt);
        h.value_bytes.resize(sz);
        if (sz > 0) ifs.read(reinterpret_cast<char*>(h.value_bytes.data()), sz);
        fn(h);
    }
}

// ---------------------- MemoryScanner ----------------------

MemoryScanner::MemoryScanner(mem::MemoryManager& mem, const MemForgeConfig& cfg)
    : mem_(mem),
      cfg_(cfg),
      pool_(cfg.scanner_threads),
      store_(cfg.scanner_disk_spill_threshold, std::filesystem::path(cfg.storage_root) / "scan_tmp") {}

MemoryScanner::~MemoryScanner() {
    stop_freeze_thread();
}

Result<size_t> MemoryScanner::first_scan(const ScanQuery& query) {
    if (query.mode == ScanMode::BytePattern || query.type == ValueType::BytePattern) {
        auto addrs = aob_scan(query.pattern, query.executable_only, 100000);
        if (!addrs) return Result<size_t>::err(addrs.error());
        std::lock_guard<std::mutex> lk(scan_mutex_);
        store_.clear();
        last_scan_type_ = ValueType::BytePattern;
        last_scan_is_auto_ = false;
        std::vector<ScanHit> hits;
        hits.reserve(addrs.value().size());
        for (Address a : addrs.value()) {
            hits.push_back(ScanHit{a, {}, ValueType::BytePattern});
        }
        store_.append_batch(hits);
        return Result<size_t>::ok(store_.count());
    }

    Size val_size = value_type_size(query.type);
    if (val_size == 0) val_size = query.value_bytes.size();
    if (val_size == 0) {
        return Result<size_t>::err("INVALID_SCAN_VALUE", "Scan value size cannot be 0",
                                   "Provide a non-empty target value or fixed-size type");
    }

    Size step = query.alignment;
    if (step == 0) {
        step = (query.type == ValueType::StringUTF8 || query.type == ValueType::StringUTF16)
                   ? 1
                   : std::min<Size>(val_size, 4);
    }

    auto regions = mem_.list_regions();
    struct WorkItem {
        Address start;
        Size    size;
    };
    std::vector<WorkItem> chunks;
    Size chunk_sz = std::max<Size>(4096, cfg_.scanner_chunk_bytes);

    for (const auto& r : regions) {
        if (!r.is_readable()) continue;
        if (query.writable_only && !r.is_writable()) continue;
        if (query.executable_only && !r.is_executable()) continue;
        for (Size off = 0; off < r.size; off += chunk_sz) {
            Size len = std::min<Size>(chunk_sz, r.size - off);
            chunks.push_back(WorkItem{r.start + off, len});
        }
    }

    std::vector<std::future<std::vector<ScanHit>>> futures;
    futures.reserve(chunks.size());

    for (const auto& ch : chunks) {
        futures.push_back(pool_.enqueue([this, ch, query, val_size, step]() {
            std::vector<ScanHit> local_hits;
            auto bytes_res = mem_.read_bytes(ch.start, ch.size);
            if (!bytes_res) return local_hits;
            const auto& buf = bytes_res.value();
            if (buf.size() < val_size) return local_hits;
            for (Size i = 0; i + val_size <= buf.size(); i += step) {
                if (match_value(query, buf.data() + i, val_size, nullptr)) {
                    ScanHit h;
                    h.address = ch.start + i;
                    h.type = query.type;
                    h.value_bytes.assign(buf.begin() + static_cast<ptrdiff_t>(i),
                                         buf.begin() + static_cast<ptrdiff_t>(i + val_size));
                    local_hits.push_back(std::move(h));
                }
            }
            return local_hits;
        }));
    }

    std::lock_guard<std::mutex> lk(scan_mutex_);
    store_.clear();
    last_scan_type_ = query.type;
    last_scan_is_auto_ = false;
    for (auto& fut : futures) {
        store_.append_batch(fut.get());
    }
    Logger::instance().info("scanner", "First scan complete: " + std::to_string(store_.count()) +
                                           " hits (type=" + value_type_to_string(query.type) +
                                           ", spilled=" + (store_.is_spilled_to_disk() ? "true" : "false") + ")");
    return Result<size_t>::ok(store_.count());
}

Result<size_t> MemoryScanner::first_scan_auto(const std::string& value_str, bool writable_only) {
    std::string trimmed = trim_copy(value_str);
    if (trimmed.empty()) {
        return Result<size_t>::err("EMPTY_VALUE", "Auto scan requires a target value");
    }

    struct AutoProbe {
        ScanQuery query;
        Size      size;
    };
    std::vector<AutoProbe> probes;
    const ValueType candidate_types[] = {
        ValueType::Int32, ValueType::Float32, ValueType::Int64, ValueType::Float64
    };
    for (ValueType vt : candidate_types) {
        auto enc = encode_value(vt, trimmed);
        if (!enc) continue;
        ScanQuery q;
        q.mode = ScanMode::Exact;
        q.type = vt;
        q.value_bytes = std::move(enc.value());
        q.writable_only = writable_only;
        probes.push_back(AutoProbe{std::move(q), value_type_size(vt)});
    }
    if (probes.empty()) {
        return Result<size_t>::err("PARSE_ERROR", "Could not parse '" + trimmed + "' as numeric value");
    }

    auto regions = mem_.list_regions();
    struct WorkItem {
        Address start;
        Size    size;
    };
    std::vector<WorkItem> chunks;
    Size chunk_sz = std::max<Size>(4096, cfg_.scanner_chunk_bytes);
    for (const auto& r : regions) {
        if (!r.is_readable()) continue;
        if (writable_only && !r.is_writable()) continue;
        for (Size off = 0; off < r.size; off += chunk_sz) {
            chunks.push_back(WorkItem{r.start + off, std::min<Size>(chunk_sz, r.size - off)});
        }
    }

    std::vector<std::future<std::vector<ScanHit>>> futures;
    futures.reserve(chunks.size());

    for (const auto& ch : chunks) {
        futures.push_back(pool_.enqueue([this, ch, probes]() {
            std::vector<ScanHit> local_hits;
            auto bytes_res = mem_.read_bytes(ch.start, ch.size);
            if (!bytes_res) return local_hits;
            const auto& buf = bytes_res.value();
            if (buf.size() < 4) return local_hits;
            for (Size i = 0; i + 4 <= buf.size(); i += 4) {
                for (const auto& pr : probes) {
                    if (i + pr.size > buf.size()) continue;
                    if (pr.size == 8 && ((ch.start + i) % 8 != 0) && (i % 8 != 0)) {
                        // Still allow 4-byte aligned 64-bit fields (common in packed Unity/C++ structs)
                    }
                    if (match_value(pr.query, buf.data() + i, pr.size, nullptr)) {
                        ScanHit h;
                        h.address = ch.start + i;
                        h.type = pr.query.type;
                        h.value_bytes.assign(buf.begin() + static_cast<ptrdiff_t>(i),
                                             buf.begin() + static_cast<ptrdiff_t>(i + pr.size));
                        local_hits.push_back(std::move(h));
                    }
                }
            }
            return local_hits;
        }));
    }

    std::lock_guard<std::mutex> lk(scan_mutex_);
    store_.clear();
    last_scan_type_ = probes.front().query.type;
    last_scan_is_auto_ = true;
    for (auto& fut : futures) {
        store_.append_batch(fut.get());
    }
    Logger::instance().info("scanner", "Auto scan ('" + trimmed + "') complete: " +
                                           std::to_string(store_.count()) + " hits across i32/f32/i64/f64");
    return Result<size_t>::ok(store_.count());
}

Result<size_t> MemoryScanner::next_scan(const ScanQuery& query, const std::string& raw_value_str) {
    std::lock_guard<std::mutex> lk(scan_mutex_);
    if (store_.count() == 0) {
        return Result<size_t>::err("NO_PREVIOUS_SCAN", "No active scan results to refine",
                                   "Run first_scan before calling next_scan");
    }

    // Pre-encode per-type value_bytes when refining an Auto scan with a target value
    std::unordered_map<int, std::vector<uint8_t>> auto_encoded;
    if (last_scan_is_auto_ && !raw_value_str.empty()) {
        for (ValueType vt : {ValueType::Int32, ValueType::Float32, ValueType::Int64, ValueType::Float64}) {
            if (auto enc = encode_value(vt, raw_value_str)) {
                auto_encoded[static_cast<int>(vt)] = std::move(enc.value());
            }
        }
    }

    ScanResultStore next_store(cfg_.scanner_disk_spill_threshold,
                               std::filesystem::path(cfg_.storage_root) / "scan_tmp");
    std::vector<ScanHit> batch;
    batch.reserve(4096);

    store_.for_each([&](const ScanHit& prev) {
        ValueType hit_type = last_scan_is_auto_ ? prev.type : query.type;
        Size len = prev.value_bytes.size();
        if (len == 0) len = value_type_size(hit_type);
        if (len == 0) return;

        ScanQuery hit_q = query;
        hit_q.type = hit_type;
        if (last_scan_is_auto_ && !raw_value_str.empty()) {
            auto it = auto_encoded.find(static_cast<int>(hit_type));
            if (it == auto_encoded.end()) return;
            hit_q.value_bytes = it->second;
        }

        auto cur = mem_.read_bytes(prev.address, len);
        if (!cur) return;
        if (match_value(hit_q, cur.value().data(), len, prev.value_bytes.data())) {
            batch.push_back(ScanHit{prev.address, std::move(cur.value()), hit_type});
            if (batch.size() >= 4096) {
                next_store.append_batch(batch);
                batch.clear();
            }
        }
    });
    if (!batch.empty()) next_store.append_batch(batch);

    store_.clear();
    std::vector<ScanHit> transfer;
    ValueType surviving_type = last_scan_type_;
    bool multiple_types = false;
    bool first_seen = true;

    next_store.for_each([&](const ScanHit& h) {
        if (first_seen) {
            surviving_type = h.type;
            first_seen = false;
        } else if (h.type != surviving_type) {
            multiple_types = true;
        }
        transfer.push_back(h);
        if (transfer.size() >= 4096) {
            store_.append_batch(transfer);
            transfer.clear();
        }
    });
    if (!transfer.empty()) store_.append_batch(transfer);

    if (!first_seen) {
        last_scan_type_ = surviving_type;
        if (!multiple_types) {
            last_scan_is_auto_ = false; // Converged to a single concrete ValueType!
        }
    }

    Logger::instance().info("scanner", "Next scan complete: " + std::to_string(store_.count()) + " hits");
    return Result<size_t>::ok(store_.count());
}

Result<std::vector<Address>> MemoryScanner::aob_scan(const std::string& pattern,
                                                     bool executable_only,
                                                     size_t max_results) const {
    auto parsed_res = parse_aob_pattern(pattern);
    if (!parsed_res) return Result<std::vector<Address>>::err(parsed_res.error());
    const auto& p = parsed_res.value();

    std::vector<Address> matches;
    auto regions = mem_.list_regions();
    for (const auto& r : regions) {
        if (!r.is_readable()) continue;
        if (executable_only && !r.is_executable()) continue;
        if (r.size < p.bytes.size()) continue;
        auto data_res = mem_.read_bytes(r.start, r.size);
        if (!data_res) continue;
        const auto& buf = data_res.value();

        for (Size i = 0; i + p.bytes.size() <= buf.size(); ++i) {
            bool ok = true;
            for (Size j = 0; j < p.bytes.size(); ++j) {
                if (p.mask[j] && buf[i + j] != p.bytes[j]) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                matches.push_back(r.start + i);
                if (matches.size() >= max_results) return Result<std::vector<Address>>::ok(std::move(matches));
            }
        }
    }
    return Result<std::vector<Address>>::ok(std::move(matches));
}

Result<std::vector<GroupScanHit>> MemoryScanner::group_scan(const std::vector<GroupScanTerm>& terms,
                                                            Size max_distance,
                                                            size_t max_results) const {
    if (terms.size() < 2) {
        return Result<std::vector<GroupScanHit>>::err("INVALID_GROUP", "Group scan requires at least 2 terms",
                                                      "Provide 2 or more values located within max_distance bytes");
    }

    auto match_term = [](const GroupScanTerm& t, const uint8_t* p, Size avail) -> bool {
        Size sz = t.value_bytes.size();
        if (sz == 0 || avail < sz) return false;
        if (t.fuzzy_tolerance > 0.0 && (t.type == ValueType::Float32 || t.type == ValueType::Float64)) {
            double c = bytes_to_double(t.type, p, sz);
            double target = bytes_to_double(t.type, t.value_bytes.data(), sz);
            return std::isfinite(c) && std::fabs(c - target) <= t.fuzzy_tolerance;
        }
        return std::memcmp(p, t.value_bytes.data(), sz) == 0;
    };

    std::vector<GroupScanHit> hits;
    auto regions = mem_.list_regions();
    for (const auto& r : regions) {
        if (!r.is_readable() || !r.is_writable()) continue;
        auto data_res = mem_.read_bytes(r.start, r.size);
        if (!data_res) continue;
        const auto& buf = data_res.value();

        const auto& t0 = terms[0];
        Size sz0 = t0.value_bytes.size();
        for (Size i = 0; i + sz0 <= buf.size(); i += 4) {
            if (!match_term(t0, buf.data() + i, buf.size() - i)) continue;

            GroupScanHit candidate;
            candidate.base_address = r.start + i;
            candidate.term_addresses.push_back(r.start + i);

            Size win_start = (i > max_distance) ? (i - max_distance) : 0;
            Size win_end = std::min<Size>(buf.size(), i + max_distance + sz0);

            bool all_found = true;
            for (size_t k = 1; k < terms.size(); ++k) {
                const auto& tk = terms[k];
                Size szk = tk.value_bytes.size();
                bool found_k = false;
                for (Size j = win_start; j + szk <= win_end; j += 4) {
                    if (r.start + j == r.start + i) continue;
                    if (match_term(tk, buf.data() + j, win_end - j)) {
                        candidate.term_addresses.push_back(r.start + j);
                        found_k = true;
                        break;
                    }
                }
                if (!found_k) {
                    all_found = false;
                    break;
                }
            }
            if (all_found) {
                hits.push_back(std::move(candidate));
                if (hits.size() >= max_results) return Result<std::vector<GroupScanHit>>::ok(std::move(hits));
            }
        }
    }
    return Result<std::vector<GroupScanHit>>::ok(std::move(hits));
}

size_t MemoryScanner::result_count() const {
    std::lock_guard<std::mutex> lk(scan_mutex_);
    return store_.count();
}

bool MemoryScanner::is_spilled_to_disk() const {
    std::lock_guard<std::mutex> lk(scan_mutex_);
    return store_.is_spilled_to_disk();
}

ValueType MemoryScanner::last_scan_type() const {
    std::lock_guard<std::mutex> lk(scan_mutex_);
    return last_scan_type_;
}

bool MemoryScanner::is_auto_scan() const {
    std::lock_guard<std::mutex> lk(scan_mutex_);
    return last_scan_is_auto_;
}

std::vector<ScanHit> MemoryScanner::get_results(size_t offset, size_t limit) const {
    std::lock_guard<std::mutex> lk(scan_mutex_);
    return store_.page(offset, limit);
}

void MemoryScanner::reset_scan() {
    std::lock_guard<std::mutex> lk(scan_mutex_);
    store_.clear();
    last_scan_is_auto_ = false;
}

Result<size_t> MemoryScanner::batch_edit(const std::vector<Address>& addresses,
                                         const std::vector<uint8_t>& value_bytes,
                                         const std::string& reason) {
    size_t ok_count = 0;
    for (Address a : addresses) {
        if (mem_.write_bytes(a, value_bytes, reason)) {
            ++ok_count;
        }
    }
    return Result<size_t>::ok(ok_count);
}

Result<std::vector<PointerChainResult>> MemoryScanner::pointer_scan(Address target_address,
                                                                    size_t max_depth,
                                                                    Offset max_offset,
                                                                    size_t max_results) const {
    if (max_depth == 0 || max_depth > 6) {
        return Result<std::vector<PointerChainResult>>::err("INVALID_DEPTH", "max_depth must be 1..6",
                                                            "Use depth 2..4 for typical game object hierarchies");
    }

    struct PtrLoc {
        Address loc;
        Address pointee;
    };
    std::vector<PtrLoc> ptrs;
    auto regions = mem_.list_regions();
    auto modules = mem_.list_modules();

    for (const auto& r : regions) {
        if (!r.is_readable() || r.size < 8) continue;
        auto data = mem_.read_bytes(r.start, r.size);
        if (!data) continue;
        const auto& buf = data.value();
        for (Size off = 0; off + 8 <= buf.size(); off += 8) {
            Address val = 0;
            std::memcpy(&val, buf.data() + off, sizeof(Address));
            if (mem_.is_valid_pointer(val, 4)) {
                ptrs.push_back(PtrLoc{r.start + off, val});
            }
        }
    }

    auto find_static_module = [&](Address loc) -> std::optional<std::pair<std::string, Offset>> {
        for (const auto& m : modules) {
            if (loc >= m.base && loc < m.base + m.size) {
                return std::make_pair(m.name, static_cast<Offset>(loc - m.base));
            }
        }
        return std::nullopt;
    };

    std::vector<PointerChainResult> results;

    std::function<void(Address, std::vector<Offset>&, size_t)> dfs =
        [&](Address want_addr, std::vector<Offset>& rev_offsets, size_t depth) {
            if (results.size() >= max_results) return;
            if (depth > max_depth) return;

            for (const auto& p : ptrs) {
                if (want_addr >= p.pointee && (want_addr - p.pointee) <= max_offset) {
                    Offset step_off = static_cast<Offset>(want_addr - p.pointee);
                    rev_offsets.push_back(step_off);

                    auto mod = find_static_module(p.loc);
                    if (mod.has_value()) {
                        PointerChainResult res;
                        res.base_module = mod->first;
                        res.base_offset = mod->second;
                        res.static_base_address = p.loc;
                        res.offsets.assign(rev_offsets.rbegin(), rev_offsets.rend());
                        res.resolved_address = target_address;
                        results.push_back(std::move(res));
                        if (results.size() >= max_results) {
                            rev_offsets.pop_back();
                            return;
                        }
                    } else if (depth < max_depth) {
                        dfs(p.loc, rev_offsets, depth + 1);
                    }
                    rev_offsets.pop_back();
                }
            }
        };

    std::vector<Offset> rev;
    dfs(target_address, rev, 1);
    return Result<std::vector<PointerChainResult>>::ok(std::move(results));
}

Result<ValueRangeProbeResult> MemoryScanner::value_range_probe(Address addr, ValueType type) {
    Size sz = value_type_size(type);
    if (sz == 0) {
        return Result<ValueRangeProbeResult>::err("UNSUPPORTED_TYPE", "Range probe supports numeric types only",
                                                  "Use int8..int64, float, or double");
    }
    auto orig_res = mem_.read_bytes(addr, sz);
    if (!orig_res) return Result<ValueRangeProbeResult>::err(orig_res.error());
    const auto orig = orig_res.value();
    double orig_val = bytes_to_double(type, orig.data(), sz);

    double safe_min = 0.0;
    double safe_max = 100.0;
    if (type == ValueType::Float32 || type == ValueType::Float64) {
        safe_min = (orig_val < 0.0) ? orig_val * 2.0 : 0.0;
        safe_max = std::max(100.0, std::fabs(orig_val) * 10.0);
    } else if (type == ValueType::Int8 || type == ValueType::UInt8) {
        safe_min = 0.0;
        safe_max = (type == ValueType::Int8) ? 127.0 : 255.0;
    } else {
        safe_min = 0.0;
        safe_max = std::max(1000.0, std::min(1'000'000.0, std::fabs(orig_val) * 100.0));
    }

    std::string probe_str = (type == ValueType::Float32 || type == ValueType::Float64)
                                ? std::to_string(safe_max)
                                : std::to_string(static_cast<int64_t>(safe_max));
    auto probe_bytes = encode_value(type, probe_str);
    if (!probe_bytes) return Result<ValueRangeProbeResult>::err(probe_bytes.error());

    auto w1 = mem_.write_bytes(addr, probe_bytes.value(), "range_probe", false);
    if (!w1) return Result<ValueRangeProbeResult>::err(w1.error());

    auto readback = mem_.read_bytes(addr, sz);
    auto restore = mem_.write_bytes(addr, orig, "range_probe_restore", false);

    ValueRangeProbeResult out;
    out.address = addr;
    out.type = type;
    out.original_value = orig_val;
    out.safe_min = safe_min;
    out.safe_max = safe_max;
    out.restored_ok = restore.is_ok();
    out.notes = (readback && readback.value() == probe_bytes.value())
                    ? "Writable and verified via readback; original value restored"
                    : "Value clamped or overwritten by game logic during probe; restored original";
    return Result<ValueRangeProbeResult>::ok(std::move(out));
}

uint64_t MemoryScanner::add_freeze(Address addr, ValueType type, const std::vector<uint8_t>& value_bytes,
                                   uint32_t interval_ms, const std::string& label, FreezeMode mode) {
    uint64_t id = 0;
    {
        std::lock_guard<std::mutex> lk(freeze_mutex_);
        // Deduplicate by address: update existing freeze on the same address in-place
        for (auto& kv : freezes_) {
            if (kv.second.address == addr) {
                kv.second.type = type;
                kv.second.value_bytes = value_bytes;
                kv.second.interval_ms = std::max<uint32_t>(10, interval_ms);
                kv.second.active = true;
                kv.second.mode = mode;
                if (!label.empty()) kv.second.label = label;
                id = kv.first;
                break;
            }
        }
        if (id == 0) {
            id = next_freeze_id_++;
            FreezeEntry e;
            e.id = id;
            e.address = addr;
            e.type = type;
            e.value_bytes = value_bytes;
            e.interval_ms = std::max<uint32_t>(10, interval_ms);
            e.active = true;
            e.label = label;
            e.mode = mode;
            freezes_.emplace(id, std::move(e));
        }
    }
    // Apply immediately once so UI reflects frozen value without waiting for next tick
    tick_freezes_once();
    start_freeze_thread();
    return id;
}

bool MemoryScanner::remove_freeze(uint64_t id) {
    std::lock_guard<std::mutex> lk(freeze_mutex_);
    return freezes_.erase(id) > 0;
}

bool MemoryScanner::remove_freeze_at(Address addr) {
    std::lock_guard<std::mutex> lk(freeze_mutex_);
    bool removed = false;
    for (auto it = freezes_.begin(); it != freezes_.end();) {
        if (it->second.address == addr) {
            it = freezes_.erase(it);
            removed = true;
        } else {
            ++it;
        }
    }
    return removed;
}

bool MemoryScanner::set_freeze_active(uint64_t id, bool active) {
    std::lock_guard<std::mutex> lk(freeze_mutex_);
    auto it = freezes_.find(id);
    if (it == freezes_.end()) return false;
    it->second.active = active;
    return true;
}

std::optional<FreezeEntry> MemoryScanner::get_freeze_at(Address addr) const {
    std::lock_guard<std::mutex> lk(freeze_mutex_);
    for (const auto& kv : freezes_) {
        if (kv.second.address == addr && kv.second.active) {
            return kv.second;
        }
    }
    return std::nullopt;
}

std::vector<FreezeEntry> MemoryScanner::list_freezes() const {
    std::lock_guard<std::mutex> lk(freeze_mutex_);
    std::vector<FreezeEntry> out;
    out.reserve(freezes_.size());
    for (const auto& kv : freezes_) out.push_back(kv.second);
    return out;
}

void MemoryScanner::tick_freezes_once() {
    std::vector<FreezeEntry> active_list;
    {
        std::lock_guard<std::mutex> lk(freeze_mutex_);
        for (const auto& kv : freezes_) {
            if (kv.second.active) active_list.push_back(kv.second);
        }
    }
    for (const auto& f : active_list) {
        if (f.value_bytes.empty()) continue;
        if (f.mode == FreezeMode::Exact) {
            mem_.write_bytes(f.address, f.value_bytes, "freeze", false);
        } else {
            auto cur = mem_.read_bytes(f.address, f.value_bytes.size());
            if (!cur) continue;
            double cur_v = bytes_to_double(f.type, cur.value().data(), cur.value().size());
            double tgt_v = bytes_to_double(f.type, f.value_bytes.data(), f.value_bytes.size());
            if (f.mode == FreezeMode::AllowIncrease && cur_v < tgt_v) {
                mem_.write_bytes(f.address, f.value_bytes, "freeze_min", false);
            } else if (f.mode == FreezeMode::AllowDecrease && cur_v > tgt_v) {
                mem_.write_bytes(f.address, f.value_bytes, "freeze_max", false);
            }
        }
    }
}

void MemoryScanner::start_freeze_thread() {
    bool expected = false;
    if (!freeze_running_.compare_exchange_strong(expected, true)) return;
    freeze_thread_ = std::thread([this]() {
        while (freeze_running_.load()) {
            tick_freezes_once();
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
    });
}

void MemoryScanner::stop_freeze_thread() {
    if (freeze_running_.exchange(false)) {
        if (freeze_thread_.joinable()) freeze_thread_.join();
    }
}

Result<std::vector<uint8_t>> MemoryScanner::encode_value(ValueType type, const std::string& raw_s) {
    std::string s = trim_copy(raw_s);
    auto pack = [](auto v) {
        std::vector<uint8_t> b(sizeof(v));
        std::memcpy(b.data(), &v, sizeof(v));
        return Result<std::vector<uint8_t>>::ok(std::move(b));
    };
    auto parse_signed = [&](int64_t& out) -> bool {
        if (s.empty()) return false;
        size_t idx = 0;
        out = std::stoll(s, &idx, 0);
        return idx == s.size();
    };
    auto parse_unsigned = [&](uint64_t& out) -> bool {
        if (s.empty() || s[0] == '-') return false;
        size_t idx = 0;
        out = std::stoull(s, &idx, 0);
        return idx == s.size();
    };
    try {
        switch (type) {
            case ValueType::Int8: {
                int64_t v = 0;
                if (!parse_signed(v) || v < -128 || v > 127)
                    return Result<std::vector<uint8_t>>::err("PARSE_ERROR", "Invalid int8: '" + s + "'");
                return pack(static_cast<int8_t>(v));
            }
            case ValueType::UInt8: {
                uint64_t v = 0;
                if (!parse_unsigned(v) || v > 255)
                    return Result<std::vector<uint8_t>>::err("PARSE_ERROR", "Invalid uint8: '" + s + "'");
                return pack(static_cast<uint8_t>(v));
            }
            case ValueType::Int16: {
                int64_t v = 0;
                if (!parse_signed(v) || v < -32768 || v > 32767)
                    return Result<std::vector<uint8_t>>::err("PARSE_ERROR", "Invalid int16: '" + s + "'");
                return pack(static_cast<int16_t>(v));
            }
            case ValueType::UInt16: {
                uint64_t v = 0;
                if (!parse_unsigned(v) || v > 65535)
                    return Result<std::vector<uint8_t>>::err("PARSE_ERROR", "Invalid uint16: '" + s + "'");
                return pack(static_cast<uint16_t>(v));
            }
            case ValueType::Int32: {
                int64_t v = 0;
                if (!parse_signed(v) || v < INT32_MIN || v > INT32_MAX)
                    return Result<std::vector<uint8_t>>::err("PARSE_ERROR", "Invalid int32: '" + s + "'");
                return pack(static_cast<int32_t>(v));
            }
            case ValueType::UInt32: {
                uint64_t v = 0;
                if (!parse_unsigned(v) || v > UINT32_MAX)
                    return Result<std::vector<uint8_t>>::err("PARSE_ERROR", "Invalid uint32: '" + s + "'");
                return pack(static_cast<uint32_t>(v));
            }
            case ValueType::Int64: {
                int64_t v = 0;
                if (!parse_signed(v))
                    return Result<std::vector<uint8_t>>::err("PARSE_ERROR", "Invalid int64: '" + s + "'");
                return pack(v);
            }
            case ValueType::UInt64: {
                uint64_t v = 0;
                if (!parse_unsigned(v))
                    return Result<std::vector<uint8_t>>::err("PARSE_ERROR", "Invalid uint64: '" + s + "'");
                return pack(v);
            }
            case ValueType::Float32: {
                size_t idx = 0;
                // Accept German comma decimal input (e.g. "12,5") seamlessly
                std::string norm = s;
                std::replace(norm.begin(), norm.end(), ',', '.');
                float v = std::stof(norm, &idx);
                if (idx != norm.size())
                    return Result<std::vector<uint8_t>>::err("PARSE_ERROR", "Invalid float: '" + s + "'");
                return pack(v);
            }
            case ValueType::Float64: {
                size_t idx = 0;
                std::string norm = s;
                std::replace(norm.begin(), norm.end(), ',', '.');
                double v = std::stod(norm, &idx);
                if (idx != norm.size())
                    return Result<std::vector<uint8_t>>::err("PARSE_ERROR", "Invalid double: '" + s + "'");
                return pack(v);
            }
            case ValueType::Bool: {
                uint8_t b = (s == "true" || s == "1" || s == "yes" || s == "on") ? 1 : 0;
                return pack(b);
            }
            case ValueType::StringUTF8: {
                std::vector<uint8_t> out(raw_s.begin(), raw_s.end());
                return Result<std::vector<uint8_t>>::ok(std::move(out));
            }
            case ValueType::StringUTF16: {
                std::vector<uint8_t> out;
                out.reserve(raw_s.size() * 2);
                for (unsigned char c : raw_s) {
                    out.push_back(c);
                    out.push_back(0);
                }
                return Result<std::vector<uint8_t>>::ok(std::move(out));
            }
            case ValueType::BytePattern:
                return hex_to_bytes(s);
            default:
                return Result<std::vector<uint8_t>>::err("UNSUPPORTED_ENCODE",
                                                         "Use dedicated Vector/Quaternion helpers");
        }
    } catch (const std::exception& ex) {
        return Result<std::vector<uint8_t>>::err("PARSE_ERROR",
                                                 "Failed to parse value '" + s + "': " + ex.what(),
                                                 "Ensure value matches type " + value_type_to_string(type));
    }
}

std::string MemoryScanner::decode_value(ValueType type, const std::vector<uint8_t>& bytes) {
    if (bytes.empty()) return "";
    if (type == ValueType::StringUTF8) {
        size_t len = 0;
        while (len < bytes.size() && bytes[len] != 0) ++len;
        return std::string(reinterpret_cast<const char*>(bytes.data()), len);
    }
    if (type == ValueType::StringUTF16) {
        std::string out;
        for (size_t i = 0; i + 1 < bytes.size(); i += 2) {
            uint16_t ch = static_cast<uint16_t>(bytes[i]) | (static_cast<uint16_t>(bytes[i + 1]) << 8);
            if (ch == 0) break;
            if (ch >= 0x20 && ch < 0x7F) out.push_back(static_cast<char>(ch));
            else out.push_back('?');
        }
        return out;
    }
    if (type == ValueType::BytePattern) {
        return bytes_to_hex(bytes);
    }
    if (type == ValueType::Bool) {
        return bytes[0] ? "true" : "false";
    }
    if (type == ValueType::Float32 && bytes.size() >= 4) {
        float v = 0;
        std::memcpy(&v, bytes.data(), 4);
        return format_clean_float(static_cast<double>(v), 4);
    }
    if (type == ValueType::Float64 && bytes.size() >= 8) {
        double v = 0;
        std::memcpy(&v, bytes.data(), 8);
        return format_clean_float(v, 6);
    }
    if (type == ValueType::UInt64 && bytes.size() >= 8) {
        uint64_t v = 0;
        std::memcpy(&v, bytes.data(), 8);
        return std::to_string(v);
    }
    if (type == ValueType::Int64 && bytes.size() >= 8) {
        int64_t v = 0;
        std::memcpy(&v, bytes.data(), 8);
        return std::to_string(v);
    }
    if (type == ValueType::UInt32 && bytes.size() >= 4) {
        uint32_t v = 0;
        std::memcpy(&v, bytes.data(), 4);
        return std::to_string(v);
    }
    if (type == ValueType::Int32 && bytes.size() >= 4) {
        int32_t v = 0;
        std::memcpy(&v, bytes.data(), 4);
        return std::to_string(v);
    }
    if (type == ValueType::UInt16 && bytes.size() >= 2) {
        uint16_t v = 0;
        std::memcpy(&v, bytes.data(), 2);
        return std::to_string(v);
    }
    if (type == ValueType::Int16 && bytes.size() >= 2) {
        int16_t v = 0;
        std::memcpy(&v, bytes.data(), 2);
        return std::to_string(v);
    }
    if (type == ValueType::UInt8) {
        return std::to_string(static_cast<unsigned>(bytes[0]));
    }
    if (type == ValueType::Int8) {
        return std::to_string(static_cast<int>(static_cast<int8_t>(bytes[0])));
    }
    return std::to_string(static_cast<int64_t>(bytes_to_double(type, bytes.data(), bytes.size())));
}

} // namespace memforge::scanner
