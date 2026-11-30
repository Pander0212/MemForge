#pragma once

#include <cstdint>
#include <cstring>
#include <optional>
#include <sstream>
#include <string>
#include <vector>
#include <iomanip>

namespace memforge {

using Address = std::uintptr_t;
using Offset  = std::uint64_t;
using Size    = std::size_t;

/// Data types supported across Scanner, Hex Editor, Patcher, Lua and MCP.
enum class ValueType {
    Int8,
    UInt8,
    Int16,
    UInt16,
    Int32,
    UInt32,
    Int64,
    UInt64,
    Float32,
    Float64,
    Bool,
    StringUTF8,
    StringUTF16,
    BytePattern,
    Vector2,
    Vector3,
    Quaternion
};

inline std::string value_type_to_string(ValueType t) {
    switch (t) {
        case ValueType::Int8:        return "int8";
        case ValueType::UInt8:       return "uint8";
        case ValueType::Int16:       return "int16";
        case ValueType::UInt16:      return "uint16";
        case ValueType::Int32:       return "int32";
        case ValueType::UInt32:      return "uint32";
        case ValueType::Int64:       return "int64";
        case ValueType::UInt64:      return "uint64";
        case ValueType::Float32:     return "float";
        case ValueType::Float64:     return "double";
        case ValueType::Bool:        return "bool";
        case ValueType::StringUTF8:  return "utf8";
        case ValueType::StringUTF16: return "utf16";
        case ValueType::BytePattern: return "pattern";
        case ValueType::Vector2:     return "vec2";
        case ValueType::Vector3:     return "vec3";
        case ValueType::Quaternion:  return "quat";
    }
    return "unknown";
}

inline std::optional<ValueType> value_type_from_string(const std::string& s) {
    if (s == "int8" || s == "i8")          return ValueType::Int8;
    if (s == "uint8" || s == "u8" || s == "byte") return ValueType::UInt8;
    if (s == "int16" || s == "i16")        return ValueType::Int16;
    if (s == "uint16" || s == "u16")       return ValueType::UInt16;
    if (s == "int32" || s == "i32" || s == "int") return ValueType::Int32;
    if (s == "uint32" || s == "u32")       return ValueType::UInt32;
    if (s == "int64" || s == "i64" || s == "long") return ValueType::Int64;
    if (s == "uint64" || s == "u64")       return ValueType::UInt64;
    if (s == "float" || s == "f32" || s == "float32") return ValueType::Float32;
    if (s == "double" || s == "f64" || s == "float64") return ValueType::Float64;
    if (s == "bool")                       return ValueType::Bool;
    if (s == "utf8" || s == "string")      return ValueType::StringUTF8;
    if (s == "utf16")                      return ValueType::StringUTF16;
    if (s == "pattern" || s == "aob" || s == "bytes") return ValueType::BytePattern;
    if (s == "vec2" || s == "vector2")     return ValueType::Vector2;
    if (s == "vec3" || s == "vector3")     return ValueType::Vector3;
    if (s == "quat" || s == "quaternion")  return ValueType::Quaternion;
    return std::nullopt;
}

inline Size value_type_size(ValueType t) {
    switch (t) {
        case ValueType::Int8:
        case ValueType::UInt8:
        case ValueType::Bool:       return 1;
        case ValueType::Int16:
        case ValueType::UInt16:     return 2;
        case ValueType::Int32:
        case ValueType::UInt32:
        case ValueType::Float32:    return 4;
        case ValueType::Int64:
        case ValueType::UInt64:
        case ValueType::Float64:
        case ValueType::Vector2:    return 8;
        case ValueType::Vector3:    return 12;
        case ValueType::Quaternion: return 16;
        default:                    return 0;
    }
}

/// Unity-compatible math structs usable in Scanner, IL2CPP and Lua.
struct Vector2 {
    float x = 0, y = 0;
    Vector2() = default;
    Vector2(float x_, float y_) : x(x_), y(y_) {}
};
struct Vector3 {
    float x = 0, y = 0, z = 0;
    Vector3() = default;
    Vector3(float x_, float y_, float z_) : x(x_), y(y_), z(z_) {}
};
struct Quaternion {
    float x = 0, y = 0, z = 0, w = 1;
    Quaternion() = default;
    Quaternion(float x_, float y_, float z_, float w_) : x(x_), y(y_), z(z_), w(w_) {}
};

/// Write strategy per section 3e (configurable per app).
enum class WriteMethod {
    MethodA_NoProtect,         ///< GOT/lazy-pointer rebind or direct RW data write (preferred)
    MethodB_DirectSymbol,      ///< Resolve original via dlsym(RTLD_NEXT) / fresh dyld / MIG stub
    MethodC_NeutralizeDetector,///< Neutralize registered detector function before writing
    MethodD_RestoreAfterWrite  ///< Fallback: minimal-window protect -> write -> restore flags
};

inline std::string write_method_to_string(WriteMethod m) {
    switch (m) {
        case WriteMethod::MethodA_NoProtect:          return "got";
        case WriteMethod::MethodB_DirectSymbol:       return "rtld";
        case WriteMethod::MethodC_NeutralizeDetector: return "patch_detector";
        case WriteMethod::MethodD_RestoreAfterWrite:  return "restore";
    }
    return "got";
}

inline std::optional<WriteMethod> write_method_from_string(const std::string& s) {
    if (s == "got" || s == "A" || s == "a" || s == "no_protect") return WriteMethod::MethodA_NoProtect;
    if (s == "rtld" || s == "B" || s == "b" || s == "direct")    return WriteMethod::MethodB_DirectSymbol;
    if (s == "patch_detector" || s == "C" || s == "c")           return WriteMethod::MethodC_NeutralizeDetector;
    if (s == "restore" || s == "D" || s == "d")                  return WriteMethod::MethodD_RestoreAfterWrite;
    return std::nullopt;
}

/// Memory protection bitmask (platform-independent).
enum MemProt : uint32_t {
    PROT_NONE_FLAG  = 0,
    PROT_READ_FLAG  = 1u << 0,
    PROT_WRITE_FLAG = 1u << 1,
    PROT_EXEC_FLAG  = 1u << 2
};

struct MemoryRegion {
    Address     start = 0;
    Size        size = 0;
    uint32_t    protection = PROT_NONE_FLAG;
    uint32_t    max_protection = PROT_NONE_FLAG;
    std::string name;
    bool        is_writable() const { return (protection & PROT_WRITE_FLAG) != 0; }
    bool        is_readable() const { return (protection & PROT_READ_FLAG) != 0; }
    bool        is_executable() const { return (protection & PROT_EXEC_FLAG) != 0; }
    Address     end() const { return start + size; }
};

struct ModuleInfo {
    std::string name;
    std::string path;
    Address     base = 0;
    intptr_t    slide = 0;
    Size        size = 0;
};

/// Structured error with actionable suggestion (for MCP AI self-correction loop).
struct Error {
    std::string code;
    std::string message;
    std::string suggestion;

    static Error make(std::string code, std::string message, std::string suggestion = "") {
        return Error{std::move(code), std::move(message), std::move(suggestion)};
    }
};

template <typename T>
class Result {
public:
    static Result<T> ok(T val) {
        Result<T> r;
        r.value_ = std::move(val);
        return r;
    }
    static Result<T> err(Error e) {
        Result<T> r;
        r.error_ = std::move(e);
        return r;
    }
    static Result<T> err(std::string code, std::string msg, std::string suggestion = "") {
        return err(Error::make(std::move(code), std::move(msg), std::move(suggestion)));
    }

    bool is_ok() const { return value_.has_value(); }
    bool is_err() const { return error_.has_value(); }
    explicit operator bool() const { return is_ok(); }

    const T& value() const { return *value_; }
    T& value() { return *value_; }
    const T* operator->() const { return &(*value_); }
    T* operator->() { return &(*value_); }
    const Error& error() const { return *error_; }

private:
    std::optional<T>     value_;
    std::optional<Error> error_;
};

template <>
class Result<void> {
public:
    static Result<void> ok() { return Result<void>{}; }
    static Result<void> err(Error e) {
        Result<void> r;
        r.error_ = std::move(e);
        return r;
    }
    static Result<void> err(std::string code, std::string msg, std::string suggestion = "") {
        return err(Error::make(std::move(code), std::move(msg), std::move(suggestion)));
    }

    bool is_ok() const { return !error_.has_value(); }
    bool is_err() const { return error_.has_value(); }
    explicit operator bool() const { return is_ok(); }
    const Error& error() const { return *error_; }

private:
    std::optional<Error> error_;
};

inline std::string hex_address(Address addr) {
    std::ostringstream oss;
    oss << "0x" << std::hex << std::uppercase << addr;
    return oss.str();
}

inline std::string bytes_to_hex(const std::vector<uint8_t>& data) {
    std::ostringstream oss;
    for (size_t i = 0; i < data.size(); ++i) {
        if (i > 0) oss << ' ';
        oss << std::hex << std::uppercase << std::setw(2) << std::setfill('0')
            << static_cast<int>(data[i]);
    }
    return oss.str();
}

inline Result<std::vector<uint8_t>> hex_to_bytes(const std::string& hex) {
    std::vector<uint8_t> out;
    std::string cleaned;
    cleaned.reserve(hex.size());
    for (char c : hex) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ',') continue;
        cleaned.push_back(c);
    }
    if (cleaned.size() % 2 != 0) {
        return Result<std::vector<uint8_t>>::err(
            "INVALID_HEX", "Hex string must have an even number of nibbles",
            "Provide space-separated 2-character hex bytes like '1F 20 03 D5'");
    }
    for (size_t i = 0; i < cleaned.size(); i += 2) {
        char hi = cleaned[i];
        char lo = cleaned[i + 1];
        auto nibble = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
            if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
            return -1;
        };
        int h = nibble(hi), l = nibble(lo);
        if (h < 0 || l < 0) {
            return Result<std::vector<uint8_t>>::err(
                "INVALID_HEX", "Non-hex character encountered in byte string",
                "Use only characters 0-9 and A-F");
        }
        out.push_back(static_cast<uint8_t>((h << 4) | l));
    }
    return Result<std::vector<uint8_t>>::ok(std::move(out));
}

} // namespace memforge
