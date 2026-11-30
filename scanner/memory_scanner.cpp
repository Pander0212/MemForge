#include "scanner/memory_scanner.hpp"
#include "core/common/logger.hpp"

#include <algorithm>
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
    if (q.mode == ScanMode::Exact || q.mode == ScanMode::StringUTF8 || q.mode == ScanMode::StringUTF16) {
        return len == q.value_bytes.size() && std::memcmp(cur, q.value_bytes.data(), len) == 0;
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
        return c >= lo && c <= hi;
    }
    if (q.mode == ScanMode::GreaterThan) {
        if (prev && q.value_bytes.empty()) {
            double p = bytes_to_double(q.type, prev, len);
            return c > p;
        }
        double target = bytes_to_double(q.type, q.value_bytes.data(), q.value_bytes.size());
        return c > target;
    }
    if (q.mode == ScanMode::LessThan) {
        if (prev && q.value_bytes.empty()) {
            double p = bytes_to_double(q.type, prev, len);
            return c < p;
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
            return std::fabs((c - p) - delta) <= q.fuzzy_tolerance;
        }
        if (q.mode == ScanMode::DecreasedBy) {
            double delta = bytes_to_double(q.type, q.value_bytes.data(), q.value_bytes.size());
            return std::fabs((p - c) - delta) <= q.fuzzy_tolerance;
        }
    }
    return false;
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
        uint32_t sz = static_cast<uint32_t>(h.value_bytes.size());
        ofs.write(reinterpret_cast<const char*>(&addr), sizeof(addr));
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
            uint32_t sz = static_cast<uint32_t>(h.value_bytes.size());
            ofs.write(reinterpret_cast<const char*>(&addr), sizeof(addr));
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
        uint32_t sz = 0;
        if (!ifs.read(reinterpret_cast<char*>(&addr), sizeof(addr))) break;
        if (!ifs.read(reinterpret_cast<char*>(&sz), sizeof(sz))) break;
        if (idx < offset) {
            ifs.seekg(sz, std::ios::cur);
            ++idx;
            continue;
        }
        ScanHit h;
        h.address = static_cast<Address>(addr);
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
        uint32_t sz = 0;
        if (!ifs.read(reinterpret_cast<char*>(&addr), sizeof(addr))) break;
        if (!ifs.read(reinterpret_cast<char*>(&sz), sizeof(sz))) break;
        ScanHit h;
        h.address = static_cast<Address>(addr);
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
        std::vector<ScanHit> hits;
        hits.reserve(addrs.value().size());
        for (Address a : addrs.value()) {
            hits.push_back(ScanHit{a, {}});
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
    for (auto& fut : futures) {
        store_.append_batch(fut.get());
    }
    Logger::instance().info("scanner", "First scan complete: " + std::to_string(store_.count()) +
                                           " hits (spilled=" + (store_.is_spilled_to_disk() ? "true" : "false") + ")");
    return Result<size_t>::ok(store_.count());
}

Result<size_t> MemoryScanner::next_scan(const ScanQuery& query) {
    std::lock_guard<std::mutex> lk(scan_mutex_);
    if (store_.count() == 0) {
        return Result<size_t>::err("NO_PREVIOUS_SCAN", "No active scan results to refine",
                                   "Run first_scan before calling next_scan");
    }

    ScanResultStore next_store(cfg_.scanner_disk_spill_threshold,
                               std::filesystem::path(cfg_.storage_root) / "scan_tmp");
    std::vector<ScanHit> batch;
    batch.reserve(4096);

    store_.for_each([&](const ScanHit& prev) {
        Size len = prev.value_bytes.size();
        if (len == 0) len = value_type_size(query.type);
        if (len == 0) return;
        auto cur = mem_.read_bytes(prev.address, len);
        if (!cur) return;
        if (match_value(query, cur.value().data(), len, prev.value_bytes.data())) {
            batch.push_back(ScanHit{prev.address, std::move(cur.value())});
            if (batch.size() >= 4096) {
                next_store.append_batch(batch);
                batch.clear();
            }
        }
    });
    if (!batch.empty()) next_store.append_batch(batch);

    store_.clear();
    std::vector<ScanHit> transfer;
    next_store.for_each([&](const ScanHit& h) {
        transfer.push_back(h);
        if (transfer.size() >= 4096) {
            store_.append_batch(transfer);
            transfer.clear();
        }
    });
    if (!transfer.empty()) store_.append_batch(transfer);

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

std::vector<ScanHit> MemoryScanner::get_results(size_t offset, size_t limit) const {
    std::lock_guard<std::mutex> lk(scan_mutex_);
    return store_.page(offset, limit);
}

void MemoryScanner::reset_scan() {
    std::lock_guard<std::mutex> lk(scan_mutex_);
    store_.clear();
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

    // Build pointer map: read all 8-byte aligned valid pointers across readable regions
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

    // Compute conservative slider bounds around current value, verify write+readback, then restore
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

    // Probe writing safe_max and reading back
    auto probe_bytes = encode_value(type, std::to_string(safe_max));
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
                                   uint32_t interval_ms, const std::string& label) {
    uint64_t id = 0;
    {
        std::lock_guard<std::mutex> lk(freeze_mutex_);
        id = next_freeze_id_++;
        FreezeEntry e;
        e.id = id;
        e.address = addr;
        e.type = type;
        e.value_bytes = value_bytes;
        e.interval_ms = std::max<uint32_t>(10, interval_ms);
        e.active = true;
        e.label = label;
        freezes_.emplace(id, std::move(e));
    }
    start_freeze_thread();
    return id;
}

bool MemoryScanner::remove_freeze(uint64_t id) {
    std::lock_guard<std::mutex> lk(freeze_mutex_);
    return freezes_.erase(id) > 0;
}

bool MemoryScanner::set_freeze_active(uint64_t id, bool active) {
    std::lock_guard<std::mutex> lk(freeze_mutex_);
    auto it = freezes_.find(id);
    if (it == freezes_.end()) return false;
    it->second.active = active;
    return true;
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
        mem_.write_bytes(f.address, f.value_bytes, "freeze", false);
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

Result<std::vector<uint8_t>> MemoryScanner::encode_value(ValueType type, const std::string& s) {
    auto pack = [](auto v) {
        std::vector<uint8_t> b(sizeof(v));
        std::memcpy(b.data(), &v, sizeof(v));
        return Result<std::vector<uint8_t>>::ok(std::move(b));
    };
    try {
        switch (type) {
            case ValueType::Int8:    return pack(static_cast<int8_t>(std::stoi(s)));
            case ValueType::UInt8:   return pack(static_cast<uint8_t>(std::stoul(s)));
            case ValueType::Int16:   return pack(static_cast<int16_t>(std::stoi(s)));
            case ValueType::UInt16:  return pack(static_cast<uint16_t>(std::stoul(s)));
            case ValueType::Int32:   return pack(static_cast<int32_t>(std::stoll(s)));
            case ValueType::UInt32:  return pack(static_cast<uint32_t>(std::stoull(s)));
            case ValueType::Int64:   return pack(static_cast<int64_t>(std::stoll(s)));
            case ValueType::UInt64:  return pack(static_cast<uint64_t>(std::stoull(s)));
            case ValueType::Float32: return pack(static_cast<float>(std::stof(s)));
            case ValueType::Float64: return pack(static_cast<double>(std::stod(s)));
            case ValueType::Bool: {
                uint8_t b = (s == "true" || s == "1") ? 1 : 0;
                return pack(b);
            }
            case ValueType::StringUTF8: {
                std::vector<uint8_t> out(s.begin(), s.end());
                return Result<std::vector<uint8_t>>::ok(std::move(out));
            }
            case ValueType::StringUTF16: {
                std::vector<uint8_t> out;
                out.reserve(s.size() * 2);
                for (unsigned char c : s) {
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
        return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    }
    if (type == ValueType::BytePattern) {
        return bytes_to_hex(bytes);
    }
    if (type == ValueType::Bool) {
        return bytes[0] ? "true" : "false";
    }
    if (type == ValueType::Float32 || type == ValueType::Float64) {
        std::ostringstream oss;
        oss << std::fixed << std::setprecision(4) << bytes_to_double(type, bytes.data(), bytes.size());
        return oss.str();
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
    return std::to_string(static_cast<int64_t>(bytes_to_double(type, bytes.data(), bytes.size())));
}

} // namespace memforge::scanner
