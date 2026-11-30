#include "core/disasm/disasm_engine.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstring>
#include <iomanip>
#include <sstream>

#ifdef MEMFORGE_HAS_CAPSTONE
#include <capstone/capstone.h>
#endif

#ifdef MEMFORGE_HAS_KEYSTONE
#include <keystone/keystone.h>
#endif

namespace memforge::disasm {

namespace {
std::string trim(const std::string& s) {
    size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

std::string to_upper(std::string s) {
    for (char& c : s) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return s;
}

bool is_plausible_float(float f) {
    if (!std::isfinite(f)) return false;
    if (f == 0.0f) return false;
    float a = std::fabs(f);
    return a >= 1e-4f && a <= 1e7f;
}

bool is_printable_ascii_run(const uint8_t* p, size_t max_len, size_t& out_len) {
    out_len = 0;
    for (size_t i = 0; i < max_len; ++i) {
        if (p[i] == 0) break;
        if (p[i] < 0x20 || p[i] > 0x7E) return false;
        ++out_len;
    }
    return out_len >= 4;
}
} // namespace

DisasmEngine::DisasmEngine(mem::MemoryManager& mem) : mem_(mem) {}

Instruction DisasmEngine::decode_arm64_fallback(Address addr, uint32_t w) const {
    Instruction ins;
    ins.address = addr;
    ins.raw_word = w;
    ins.bytes = {
        static_cast<uint8_t>(w & 0xFF),
        static_cast<uint8_t>((w >> 8) & 0xFF),
        static_cast<uint8_t>((w >> 16) & 0xFF),
        static_cast<uint8_t>((w >> 24) & 0xFF)
    };

    std::ostringstream op;
    if (w == 0xD503201F) {
        ins.mnemonic = "nop";
    } else if (w == 0xD65F03C0) {
        ins.mnemonic = "ret";
    } else if ((w & 0xFC000000u) == 0x14000000u) {
        int32_t imm26 = static_cast<int32_t>((w & 0x03FFFFFFu) << 6) >> 4;
        ins.mnemonic = "b";
        op << hex_address(static_cast<Address>(static_cast<int64_t>(addr) + imm26));
    } else if ((w & 0xFC000000u) == 0x94000000u) {
        int32_t imm26 = static_cast<int32_t>((w & 0x03FFFFFFu) << 6) >> 4;
        ins.mnemonic = "bl";
        op << hex_address(static_cast<Address>(static_cast<int64_t>(addr) + imm26));
    } else if ((w & 0x7F800000u) == 0x52800000u) {
        // MOVZ Wd/Xd, #imm16, LSL #shift
        bool is64 = (w >> 31) != 0;
        uint32_t rd = w & 0x1Fu;
        uint32_t imm16 = (w >> 5) & 0xFFFFu;
        uint32_t hw = (w >> 21) & 0x3u;
        ins.mnemonic = "mov";
        op << (is64 ? "x" : "w") << rd << ", #" << imm16;
        if (hw > 0) op << ", lsl #" << (hw * 16);
    } else if ((w & 0x7FE0FC00u) == 0x0B000000u) {
        // ADD (shifted register)
        bool is64 = (w >> 31) != 0;
        uint32_t rd = w & 0x1Fu;
        uint32_t rn = (w >> 5) & 0x1Fu;
        uint32_t rm = (w >> 16) & 0x1Fu;
        ins.mnemonic = "add";
        const char* pfx = is64 ? "x" : "w";
        op << pfx << rd << ", " << pfx << rn << ", " << pfx << rm;
    } else if ((w & 0x7F000000u) == 0x11000000u) {
        // ADD (immediate) / MOV Xd, SP
        bool is64 = (w >> 31) != 0;
        uint32_t rd = w & 0x1Fu;
        uint32_t rn = (w >> 5) & 0x1Fu;
        uint32_t imm12 = (w >> 10) & 0xFFFu;
        if (imm12 == 0 && (rd == 31 || rn == 31)) {
            ins.mnemonic = "mov";
            op << (rd == 31 ? "sp" : ((is64 ? "x" : "w") + std::to_string(rd))) << ", "
               << (rn == 31 ? "sp" : ((is64 ? "x" : "w") + std::to_string(rn)));
        } else {
            ins.mnemonic = "add";
            const char* pfx = is64 ? "x" : "w";
            op << pfx << rd << ", " << pfx << rn << ", #" << imm12;
        }
    } else if (w == 0xA9BF7BFD) {
        ins.mnemonic = "stp";
        op << "x29, x30, [sp, #-16]!";
    } else if (w == 0xA8C17BFD) {
        ins.mnemonic = "ldp";
        op << "x29, x30, [sp], #16";
    } else {
        ins.mnemonic = ".word";
        op << "0x" << std::hex << std::uppercase << std::setw(8) << std::setfill('0') << w;
    }

    ins.operands = op.str();
    ins.text = ins.operands.empty() ? ins.mnemonic : (ins.mnemonic + " " + ins.operands);
    return ins;
}

Result<std::vector<Instruction>> DisasmEngine::disassemble(Address addr, size_t count) const {
    if (count == 0 || count > 1024) {
        return Result<std::vector<Instruction>>::err("INVALID_COUNT", "Instruction count must be 1..1024",
                                                     "Pass a reasonable count like 16 or 32");
    }
    auto bytes_res = mem_.read_bytes(addr, count * 4);
    if (!bytes_res) return Result<std::vector<Instruction>>::err(bytes_res.error());
    const auto& raw = bytes_res.value();

#ifdef MEMFORGE_HAS_CAPSTONE
    csh handle;
    if (cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &handle) == CS_ERR_OK) {
        cs_insn* insn = nullptr;
        size_t decoded = cs_disasm(handle, raw.data(), raw.size(), addr, count, &insn);
        std::vector<Instruction> out;
        out.reserve(decoded);
        for (size_t i = 0; i < decoded; ++i) {
            Instruction item;
            item.address = static_cast<Address>(insn[i].address);
            item.bytes.assign(insn[i].bytes, insn[i].bytes + insn[i].size);
            if (insn[i].size == 4) std::memcpy(&item.raw_word, insn[i].bytes, 4);
            item.mnemonic = insn[i].mnemonic;
            item.operands = insn[i].op_str;
            item.text = item.operands.empty() ? item.mnemonic : (item.mnemonic + " " + item.operands);
            out.push_back(std::move(item));
        }
        cs_free(insn, decoded);
        cs_close(&handle);
        if (!out.empty()) return Result<std::vector<Instruction>>::ok(std::move(out));
    }
#endif

    std::vector<Instruction> out;
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        uint32_t w = 0;
        std::memcpy(&w, raw.data() + i * 4, 4);
        out.push_back(decode_arm64_fallback(addr + i * 4, w));
    }
    return Result<std::vector<Instruction>>::ok(std::move(out));
}

Result<std::vector<uint8_t>> DisasmEngine::assemble_single_fallback(const std::string& line) const {
    std::string u = to_upper(trim(line));
    if (u.empty()) return Result<std::vector<uint8_t>>::ok({});

    auto emit32 = [](uint32_t w) {
        return std::vector<uint8_t>{
            static_cast<uint8_t>(w & 0xFF),
            static_cast<uint8_t>((w >> 8) & 0xFF),
            static_cast<uint8_t>((w >> 16) & 0xFF),
            static_cast<uint8_t>((w >> 24) & 0xFF)
        };
    };

    if (u == "NOP") return Result<std::vector<uint8_t>>::ok(emit32(0xD503201Fu));
    if (u == "RET") return Result<std::vector<uint8_t>>::ok(emit32(0xD65F03C0u));

    // Support: MOV W<d>, #<imm16> or MOV X<d>, #<imm16>
    if (u.rfind("MOV ", 0) == 0) {
        std::string rest = trim(u.substr(4));
        auto comma = rest.find(',');
        if (comma != std::string::npos) {
            std::string reg = trim(rest.substr(0, comma));
            std::string imm_s = trim(rest.substr(comma + 1));
            if ((reg.size() >= 2) && (reg[0] == 'W' || reg[0] == 'X') && !imm_s.empty()) {
                bool is64 = (reg[0] == 'X');
                int rd = std::stoi(reg.substr(1));
                if (imm_s[0] == '#') imm_s = imm_s.substr(1);
                unsigned long imm = std::stoul(imm_s, nullptr, 0);
                if (rd >= 0 && rd <= 30 && imm <= 0xFFFFu) {
                    uint32_t w = (is64 ? 0xD2800000u : 0x52800000u) |
                                 (static_cast<uint32_t>(imm) << 5) |
                                 static_cast<uint32_t>(rd);
                    return Result<std::vector<uint8_t>>::ok(emit32(w));
                }
            }
        }
    }

    return Result<std::vector<uint8_t>>::err(
        "ASM_UNSUPPORTED",
        "Fallback assembler does not recognize instruction: '" + line + "'",
        "Link Keystone (-DMEMFORGE_USE_KEYSTONE=ON) for full ARM64 assembly or use NOP / RET / MOV W0, #imm");
}

Result<std::vector<uint8_t>> DisasmEngine::assemble(const std::string& asm_code, Address base_addr) const {
    if (trim(asm_code).empty()) {
        return Result<std::vector<uint8_t>>::err("EMPTY_ASM", "Assembly input is empty",
                                                 "Provide ARM64 instructions like 'mov w0, #1; ret'");
    }

#ifdef MEMFORGE_HAS_KEYSTONE
    ks_engine* ks = nullptr;
    if (ks_open(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, &ks) == KS_ERR_OK) {
        unsigned char* encode = nullptr;
        size_t size = 0;
        size_t count = 0;
        int rc = ks_asm(ks, asm_code.c_str(), base_addr, &encode, &size, &count);
        if (rc == 0 && encode && size > 0) {
            std::vector<uint8_t> out(encode, encode + size);
            ks_free(encode);
            ks_close(ks);
            return Result<std::vector<uint8_t>>::ok(std::move(out));
        }
        std::string err_msg = ks_strerror(ks_errno(ks));
        if (encode) ks_free(encode);
        ks_close(ks);
        return Result<std::vector<uint8_t>>::err("KEYSTONE_ERROR", err_msg,
                                                 "Check ARM64 assembly syntax");
    }
#endif
    (void)base_addr;

    std::vector<uint8_t> all;
    std::string cur;
    for (size_t i = 0; i <= asm_code.size(); ++i) {
        char c = (i < asm_code.size()) ? asm_code[i] : ';';
        if (c == ';' || c == '\n') {
            std::string part = trim(cur);
            cur.clear();
            if (part.empty()) continue;
            auto r = assemble_single_fallback(part);
            if (!r) return r;
            all.insert(all.end(), r.value().begin(), r.value().end());
        } else {
            cur.push_back(c);
        }
    }
    return Result<std::vector<uint8_t>>::ok(std::move(all));
}

Result<std::string> DisasmEngine::make_signature(Address addr, Size byte_len) const {
    if (byte_len < 4 || byte_len > 256) {
        return Result<std::string>::err("INVALID_LENGTH", "Signature length must be 4..256 bytes",
                                        "Use 16 to 32 bytes aligned to 4 bytes for ARM64");
    }
    byte_len = (byte_len / 4) * 4;
    auto bytes_res = mem_.read_bytes(addr, byte_len);
    if (!bytes_res) return Result<std::string>::err(bytes_res.error());
    const auto& raw = bytes_res.value();

    std::ostringstream oss;
    for (Size off = 0; off + 4 <= raw.size(); off += 4) {
        uint32_t w = 0;
        std::memcpy(&w, raw.data() + off, 4);

        // Mask PC-relative branch (B/BL) and ADRP/ADR immediates so AOB survives updates
        bool is_branch = ((w & 0xFC000000u) == 0x14000000u) || ((w & 0xFC000000u) == 0x94000000u);
        bool is_adrp   = ((w & 0x1F000000u) == 0x10000000u);

        for (Size b = 0; b < 4; ++b) {
            if (off > 0 || b > 0) oss << ' ';
            if ((is_branch && b < 3) || (is_adrp && b < 3)) {
                oss << "??";
            } else {
                oss << std::hex << std::uppercase << std::setw(2) << std::setfill('0')
                    << static_cast<int>(raw[off + b]);
            }
        }
    }
    return Result<std::string>::ok(oss.str());
}

std::vector<CodeCave> DisasmEngine::find_code_caves(Size min_size, size_t max_results) const {
    std::vector<CodeCave> caves;
    auto regions = mem_.list_regions();
    auto modules = mem_.list_modules();

    auto find_mod_name = [&](Address a) -> std::string {
        for (const auto& m : modules) {
            if (a >= m.base && a < m.base + m.size) return m.name;
        }
        return "";
    };

    const uint8_t arm64_nop[4] = {0x1F, 0x20, 0x03, 0xD5};

    for (const auto& r : regions) {
        if (!r.is_readable() || !r.is_executable()) continue;
        if (r.size < min_size || r.size > 64 * 1024 * 1024) continue;
        auto data_res = mem_.read_bytes(r.start, r.size);
        if (!data_res) continue;
        const auto& data = data_res.value();

        // Scan for contiguous ARM64 NOP caves
        Size run = 0;
        Size run_start = 0;
        for (Size i = 0; i + 4 <= data.size(); i += 4) {
            if (std::memcmp(data.data() + i, arm64_nop, 4) == 0) {
                if (run == 0) run_start = i;
                run += 4;
            } else {
                if (run >= min_size) {
                    caves.push_back(CodeCave{r.start + run_start, run, "arm64_nop", find_mod_name(r.start + run_start)});
                    if (caves.size() >= max_results) return caves;
                }
                run = 0;
            }
        }
        if (run >= min_size) {
            caves.push_back(CodeCave{r.start + run_start, run, "arm64_nop", find_mod_name(r.start + run_start)});
            if (caves.size() >= max_results) return caves;
        }

        // Scan for zero-byte padding caves
        run = 0;
        run_start = 0;
        for (Size i = 0; i < data.size(); ++i) {
            if (data[i] == 0x00) {
                if (run == 0) run_start = i;
                ++run;
            } else {
                if (run >= min_size) {
                    caves.push_back(CodeCave{r.start + run_start, run, "zero", find_mod_name(r.start + run_start)});
                    if (caves.size() >= max_results) return caves;
                }
                run = 0;
            }
        }
        if (run >= min_size) {
            caves.push_back(CodeCave{r.start + run_start, run, "zero", find_mod_name(r.start + run_start)});
            if (caves.size() >= max_results) return caves;
        }
    }
    return caves;
}

Result<std::vector<StructFieldGuess>> DisasmEngine::analyze_struct(Address addr, Size size) const {
    if (size == 0 || size > 4096) {
        return Result<std::vector<StructFieldGuess>>::err("INVALID_SIZE", "Struct size must be 1..4096",
                                                          "Pass size such as 64, 128, or 256");
    }
    auto bytes_res = mem_.read_bytes(addr, size);
    if (!bytes_res) return Result<std::vector<StructFieldGuess>>::err(bytes_res.error());
    const auto& buf = bytes_res.value();

    std::vector<StructFieldGuess> fields;
    Size off = 0;
    while (off < buf.size()) {
        // 1. Check printable ASCII string
        size_t str_len = 0;
        if (is_printable_ascii_run(buf.data() + off, buf.size() - off, str_len)) {
            StructFieldGuess g;
            g.offset = off;
            g.address = addr + off;
            g.guessed_type = ValueType::StringUTF8;
            g.formatted_value = std::string(reinterpret_cast<const char*>(buf.data() + off), str_len);
            g.semantic_hint = "string";
            g.confidence = 0.90;
            fields.push_back(std::move(g));
            off += ((str_len + 4) / 4) * 4;
            continue;
        }

        // 2. Check 8-byte valid pointer
        if (off % 8 == 0 && off + 8 <= buf.size()) {
            uint64_t ptr = 0;
            std::memcpy(&ptr, buf.data() + off, 8);
            if (mem_.is_valid_pointer(static_cast<Address>(ptr), 4)) {
                StructFieldGuess g;
                g.offset = off;
                g.address = addr + off;
                g.guessed_type = ValueType::UInt64;
                g.formatted_value = hex_address(static_cast<Address>(ptr));
                g.semantic_hint = "pointer";
                g.confidence = 0.95;
                fields.push_back(std::move(g));
                off += 8;
                continue;
            }
        }

        // 3. Check 4-byte float vs int32 vs bool
        if (off + 4 <= buf.size()) {
            float f = 0;
            int32_t i32 = 0;
            std::memcpy(&f, buf.data() + off, 4);
            std::memcpy(&i32, buf.data() + off, 4);

            StructFieldGuess g;
            g.offset = off;
            g.address = addr + off;

            if (is_plausible_float(f) && (std::abs(i32) > 1000000)) {
                g.guessed_type = ValueType::Float32;
                std::ostringstream oss;
                oss << std::fixed << std::setprecision(3) << f;
                g.formatted_value = oss.str();
                if (f >= 0.0f && f <= 100.0f) {
                    g.semantic_hint = "health_or_percent";
                    g.confidence = 0.78;
                } else {
                    g.semantic_hint = "coordinate_or_stat";
                    g.confidence = 0.72;
                }
            } else if (i32 == 0 || i32 == 1) {
                g.guessed_type = ValueType::Bool;
                g.formatted_value = (i32 != 0) ? "true" : "false";
                g.semantic_hint = "flag_or_zero";
                g.confidence = 0.50;
            } else {
                g.guessed_type = ValueType::Int32;
                g.formatted_value = std::to_string(i32);
                g.semantic_hint = (i32 > 0 && i32 <= 100000000) ? "currency_or_stat" : "int32";
                g.confidence = 0.75;
            }
            fields.push_back(std::move(g));
            off += 4;
            continue;
        }
        break;
    }

    return Result<std::vector<StructFieldGuess>>::ok(std::move(fields));
}

Result<ValueClassification> DisasmEngine::classify_value(Address addr) const {
    auto fields_res = analyze_struct(addr, 16);
    if (!fields_res) return Result<ValueClassification>::err(fields_res.error());
    if (fields_res.value().empty()) {
        return Result<ValueClassification>::err("CLASSIFY_EMPTY", "Unable to inspect bytes at address");
    }
    const auto& first = fields_res.value().front();
    ValueClassification vc;
    vc.address = addr;
    vc.likely_type = first.guessed_type;
    vc.formatted_value = first.formatted_value;
    vc.confidence = first.confidence;

    if (first.semantic_hint == "pointer") {
        vc.semantic_category = "pointer";
        vc.rationale = "8-byte value points into a mapped readable region";
    } else if (first.semantic_hint == "string") {
        vc.semantic_category = "string";
        vc.rationale = "Contiguous printable ASCII characters";
    } else if (first.semantic_hint == "health_or_percent") {
        vc.semantic_category = "percentage_or_health";
        vc.rationale = "IEEE-754 float in [0, 100] range";
    } else if (first.semantic_hint == "coordinate_or_stat") {
        vc.semantic_category = "coordinate";
        vc.rationale = "Plausible IEEE-754 floating-point magnitude";
    } else if (first.semantic_hint == "flag_or_zero") {
        vc.semantic_category = "boolean_flag";
        vc.rationale = "Value is 0 or 1";
    } else {
        vc.semantic_category = "currency";
        vc.rationale = "Positive 32-bit integer typical for gold/ammo/score counters";
    }
    return Result<ValueClassification>::ok(std::move(vc));
}

Result<std::vector<StructFieldGuess>> DisasmEngine::find_related(Address addr, Size window_before, Size window_after) const {
    auto reg = mem_.query_region(addr);
    if (!reg.has_value()) {
        return Result<std::vector<StructFieldGuess>>::err("INVALID_ADDRESS", "Address not mapped",
                                                          "Verify address via list_regions");
    }
    Address start = (addr >= reg->start + window_before) ? (addr - window_before) : reg->start;
    start &= ~static_cast<Address>(3);
    Size total = std::min<Size>(window_before + window_after, static_cast<Size>(reg->end() - start));
    return analyze_struct(start, total);
}

} // namespace memforge::disasm
