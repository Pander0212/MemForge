#pragma once

#include "core/common/types.hpp"
#include "core/mem/memory_manager.hpp"

#include <string>
#include <vector>

namespace memforge::disasm {

struct Instruction {
    Address              address = 0;
    uint32_t             raw_word = 0;
    std::vector<uint8_t> bytes;
    std::string          mnemonic;
    std::string          operands;
    std::string          text;
};

struct CodeCave {
    Address     address = 0;
    Size        size = 0;
    std::string pattern_kind; // "zero" or "arm64_nop"
    std::string module_name;
};

struct StructFieldGuess {
    Offset      offset = 0;
    Address     address = 0;
    ValueType   guessed_type = ValueType::Int32;
    std::string formatted_value;
    std::string semantic_hint; // e.g. "currency_or_stat", "health_or_percent", "pointer", "coordinate", "flag", "string"
    double      confidence = 0.0;
};

struct ValueClassification {
    Address     address = 0;
    ValueType   likely_type = ValueType::Int32;
    std::string semantic_category; // "currency", "percentage_or_health", "boolean_flag", "coordinate", "pointer", "string", "generic"
    std::string formatted_value;
    double      confidence = 0.0;
    std::string rationale;
};

/// ARM64 Disassembler (Capstone + built-in fallback), Assembler (Keystone + built-in fallback),
/// AOB Signature Generator, Code-Cave Finder, and Struct/Value Analyzer.
class DisasmEngine {
public:
    explicit DisasmEngine(mem::MemoryManager& mem);

    /// Disassemble `count` ARM64 instructions starting at `addr`.
    Result<std::vector<Instruction>> disassemble(Address addr, size_t count = 16) const;

    /// Assemble one or more semicolon/newline-separated ARM64 instructions into machine bytes.
    Result<std::vector<uint8_t>> assemble(const std::string& asm_code, Address base_addr = 0) const;

    /// Generate an ASLR/update-resilient AOB wildcard signature starting at `addr`.
    Result<std::string> make_signature(Address addr, Size byte_len = 24) const;

    /// Search executable regions for contiguous padding/NOP caves of at least `min_size` bytes.
    std::vector<CodeCave> find_code_caves(Size min_size = 32, size_t max_results = 32) const;

    /// Inspect `size` bytes at `addr` and infer struct field layout, types, and semantic hints.
    Result<std::vector<StructFieldGuess>> analyze_struct(Address addr, Size size = 128) const;

    /// Classify a single address into likely type + semantic role (currency, percent, flag, coord, ptr).
    Result<ValueClassification> classify_value(Address addr) const;

    /// Discover neighboring fields likely belonging to the same struct around `addr`.
    Result<std::vector<StructFieldGuess>> find_related(Address addr, Size window_before = 32, Size window_after = 64) const;

private:
    Instruction decode_arm64_fallback(Address addr, uint32_t word) const;
    Result<std::vector<uint8_t>> assemble_single_fallback(const std::string& line) const;

    mem::MemoryManager& mem_;
};

} // namespace memforge::disasm
