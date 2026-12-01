#include "scripting/lua_engine.hpp"
#include "core/common/logger.hpp"

#define SOL_ALL_SAFETIES_ON 1
#include <sol/sol.hpp>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <regex>
#include <sstream>

namespace memforge::scripting {

namespace {
int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

struct HookGuardState {
    std::atomic<bool>* cancel = nullptr;
    std::chrono::steady_clock::time_point deadline;
    bool timed_out = false;
};

static const char* kGuardRegKey = "memforge_guard_state";

void lua_cancel_and_timeout_hook(lua_State* L, lua_Debug*) {
    lua_pushlightuserdata(L, const_cast<char*>(kGuardRegKey));
    lua_gettable(L, LUA_REGISTRYINDEX);
    auto* st = static_cast<HookGuardState*>(lua_touserdata(L, -1));
    lua_pop(L, 1);
    if (!st) return;
    if (st->cancel && st->cancel->load(std::memory_order_relaxed)) {
        luaL_error(L, "Script cancelled by user");
    }
    if (std::chrono::steady_clock::now() > st->deadline) {
        st->timed_out = true;
        luaL_error(L, "Script execution timed out");
    }
}

nlohmann::json sol_object_to_json(const sol::object& obj) {
    if (!obj.valid() || obj.is<sol::lua_nil_t>()) return nullptr;
    if (obj.is<bool>()) return obj.as<bool>();
    if (obj.is<int64_t>()) return obj.as<int64_t>();
    if (obj.is<double>()) return obj.as<double>();
    if (obj.is<std::string>()) return obj.as<std::string>();
    if (obj.is<sol::table>()) {
        sol::table tbl = obj.as<sol::table>();
        bool is_array = true;
        size_t expected = 1;
        for (auto& kv : tbl) {
            if (!kv.first.is<size_t>() || kv.first.as<size_t>() != expected++) {
                is_array = false;
                break;
            }
        }
        if (is_array && expected > 1) {
            nlohmann::json arr = nlohmann::json::array();
            for (auto& kv : tbl) arr.push_back(sol_object_to_json(kv.second));
            return arr;
        }
        nlohmann::json obj_j = nlohmann::json::object();
        for (auto& kv : tbl) {
            std::string k;
            if (kv.first.is<std::string>()) k = kv.first.as<std::string>();
            else if (kv.first.is<int64_t>()) k = std::to_string(kv.first.as<int64_t>());
            else if (kv.first.is<double>()) k = std::to_string(kv.first.as<double>());
            else if (kv.first.is<bool>()) k = kv.first.as<bool>() ? "true" : "false";
            else k = "<key>";
            obj_j[k] = sol_object_to_json(kv.second);
        }
        return obj_j;
    }
    return "<userdata/function>";
}

} // namespace

LuaEngine::LuaEngine(const MemForgeConfig& cfg,
                     mem::MemoryManager& mem,
                     scanner::MemoryScanner& scanner,
                     patcher::PatchManager& patcher,
                     hook::HookManager& hooks,
                     il2cpp::Il2CppManager& il2cpp)
    : cfg_(cfg), mem_(mem), scanner_(scanner), patcher_(patcher), hooks_(hooks), il2cpp_(il2cpp) {}

LuaEngine::~LuaEngine() {
    stop_all();
}

void LuaEngine::set_platform_hooks(PlatformHooks hooks) {
    platform_ = std::move(hooks);
}

std::string LuaEngine::scripts_dir() const {
    return (std::filesystem::path(cfg_.storage_root) / "scripts" / cfg_.bundle_id).string();
}

std::string LuaEngine::api_docs() const {
    return R"(# MemForge Lua 5.4 API Reference

Call this reference before writing or executing scripts. All scripts run in isolated Lua 5.4 worker threads with cooperative cancellation, timeout protection, and line-numbered error reporting.

## Memory (`mem`)
- `mem.read(addr, type)` -> number|string|bool (types: `int8`,`uint8`,`int16`,`uint16`,`int32`,`uint32`,`int64`,`uint64`,`float`,`double`,`bool`,`utf8`,`utf16`)
- `mem.write(addr, type, val)` -> boolean, err?
- `mem.scan(type, val)` -> table of matching integer addresses
- `mem.freeze(addr, type, val, interval_ms?)` -> freeze_id
- `mem.patch(id, module, offset, hex_bytes)` -> boolean, err?
- `mem.nop(addr, count)` -> boolean, err?
- `mem.write_method("got"|"rtld"|"patch_detector"|"restore")` -> boolean

## Modules (`module`)
- `module.base(name)` -> integer base address (or nil if not loaded)

## IL2CPP / Unity (`il2cpp`)
- `il2cpp.class(name)` -> table `{full_name, assembly, base_class}` or nil
- `il2cpp.field(class_name, field_name, obj_addr)` -> value or nil
- `il2cpp.set_field(class_name, field_name, value, obj_addr)` -> boolean, err?
- `il2cpp.method(class_name, method_name)` -> RVA integer or nil
- `il2cpp.call(class_name, method_name, obj_addr, ...)` -> result table

## Input & Screen (`input`, `screen`)
- `input.tap(x, y)`
- `input.swipe(x1, y1, x2, y2, duration_ms)`
- `input.hold(x, y, duration_ms)`
- `screen.pixel(x, y)` -> RGBA uint32
- `screen.capture()` -> base64 PNG string

## Time, Events & UI (`time`, `on`, `log`, `ui`, `menu`)
- `time.sleep(ms)` (cancellation-aware)
- `on.frame(fn)` -> registers frame tick callback
- `on.change(addr, fn)` -> registers memory watchpoint callback
- `log(...)` -> logs message to script run log and MemForge logger
- `ui.toast(msg)` -> displays toast in overlay
- `menu.toggle(label, on_fn, off_fn)` -> control_id
- `menu.slider(label, get_fn, set_fn, min, max)` -> control_id
- `menu.button(label, fn)` -> control_id

## Hooks (`hook`)
- `hook.symbol(name, fn)` -> hook_id
- `hook.address(addr, fn)` -> hook_id
- `hook.vtable(obj, index, fn)` -> hook_id
- `hook.remove(id)` -> boolean

## Math Types
- `Vector2.new(x, y)`, `Vector3.new(x, y, z)`, `Quaternion.new(x, y, z, w)`
)";
}

Result<ScriptMeta> LuaEngine::save_script(const std::string& name, const std::string& code) {
    if (name.empty() || name.find("..") != std::string::npos || name.find('/') != std::string::npos ||
        name.find('\\') != std::string::npos) {
        return Result<ScriptMeta>::err("INVALID_SCRIPT_NAME", "Script name contains invalid characters",
                                       "Use a plain filename like 'auto_farm.lua'");
    }

    std::filesystem::path dir(scripts_dir());
    std::filesystem::path hist_dir = dir / ".versions";
    std::error_code ec;
    std::filesystem::create_directories(hist_dir, ec);

    std::filesystem::path main_path = dir / name;
    int next_version = 1;

    // Count existing versions and archive previous version if overwriting
    for (const auto& entry : std::filesystem::directory_iterator(hist_dir, ec)) {
        std::string fn = entry.path().filename().string();
        if (fn.rfind(name + ".v", 0) == 0) {
            try {
                int v = std::stoi(fn.substr(name.size() + 2));
                if (v >= next_version) next_version = v + 1;
            } catch (...) {}
        }
    }

    if (std::filesystem::exists(main_path)) {
        std::filesystem::copy_file(main_path, hist_dir / (name + ".v" + std::to_string(next_version)),
                                   std::filesystem::copy_options::overwrite_existing, ec);
        ++next_version;
    }

    std::ofstream ofs(main_path, std::ios::trunc);
    if (!ofs) {
        return Result<ScriptMeta>::err("SAVE_FAILED", "Could not write script file: " + main_path.string());
    }
    ofs << code;

    ScriptMeta meta;
    meta.name = name;
    meta.version = next_version;
    meta.path = main_path.string();
    meta.updated_ms = now_ms();
    return Result<ScriptMeta>::ok(std::move(meta));
}

std::vector<ScriptMeta> LuaEngine::list_scripts() const {
    std::vector<ScriptMeta> out;
    std::filesystem::path dir(scripts_dir());
    std::error_code ec;
    if (!std::filesystem::exists(dir, ec)) return out;
    for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
        if (!entry.is_regular_file()) continue;
        ScriptMeta m;
        m.name = entry.path().filename().string();
        m.path = entry.path().string();
        m.version = 1;
        out.push_back(std::move(m));
    }
    return out;
}

Result<std::string> LuaEngine::get_script(const std::string& name) const {
    std::filesystem::path p = std::filesystem::path(scripts_dir()) / name;
    std::ifstream ifs(p);
    if (!ifs) {
        return Result<std::string>::err("SCRIPT_NOT_FOUND", "Script '" + name + "' does not exist",
                                        "Call lua_script_list to see available scripts");
    }
    std::ostringstream ss;
    ss << ifs.rdbuf();
    return Result<std::string>::ok(ss.str());
}

Result<void> LuaEngine::delete_script(const std::string& name) {
    std::filesystem::path p = std::filesystem::path(scripts_dir()) / name;
    std::error_code ec;
    if (!std::filesystem::remove(p, ec)) {
        return Result<void>::err("SCRIPT_NOT_FOUND", "Script '" + name + "' not found");
    }
    return Result<void>::ok();
}

int LuaEngine::extract_lua_error_line(const std::string& err) {
    std::regex re(":(\\d+):");
    std::smatch m;
    if (std::regex_search(err, m, re) && m.size() > 1) {
        try { return std::stoi(m[1].str()); } catch (...) {}
    }
    return 0;
}

void LuaEngine::append_run_log(RunContext& ctx, const std::string& level, const std::string& msg) {
    std::lock_guard<std::mutex> lk(ctx.log_mutex);
    ScriptRunLog l;
    l.seq = ctx.next_log_seq++;
    l.timestamp_ms = now_ms();
    l.level = level;
    l.message = msg;
    ctx.logs.push_back(std::move(l));
    Logger::instance().log(level == "error" ? LogLevel::Error : LogLevel::Info, "lua:" + ctx.status.run_id, msg);
}

static void bind_memforge_api(sol::state& lua,
                              mem::MemoryManager& mem,
                              scanner::MemoryScanner& scanner,
                              patcher::PatchManager& patcher,
                              hook::HookManager& hooks,
                              il2cpp::Il2CppManager& il2cpp,
                              const PlatformHooks& platform,
                              std::mutex& menu_mutex,
                              std::vector<LuaMenuControl>& menu_controls,
                              std::function<void(const std::string&, const std::string&)> log_fn,
                              std::atomic<bool>* cancel_flag,
                              std::chrono::steady_clock::time_point deadline) {
    lua.open_libraries(sol::lib::base, sol::lib::math, sol::lib::string,
                       sol::lib::table, sol::lib::coroutine, sol::lib::utf8, sol::lib::os);

    // Vector2 / Vector3 / Quaternion usertypes
    lua.new_usertype<Vector2>("Vector2",
        sol::constructors<Vector2(), Vector2(float, float)>(),
        "x", &Vector2::x, "y", &Vector2::y);
    lua.new_usertype<Vector3>("Vector3",
        sol::constructors<Vector3(), Vector3(float, float, float)>(),
        "x", &Vector3::x, "y", &Vector3::y, "z", &Vector3::z);
    lua.new_usertype<Quaternion>("Quaternion",
        sol::constructors<Quaternion(), Quaternion(float, float, float, float)>(),
        "x", &Quaternion::x, "y", &Quaternion::y, "z", &Quaternion::z, "w", &Quaternion::w);

    // log(...)
    lua.set_function("log", [log_fn](sol::variadic_args va, sol::this_state s) {
        sol::state_view sv(s);
        std::ostringstream oss;
        bool first = true;
        for (auto v : va) {
            if (!first) oss << ' ';
            first = false;
            sol::protected_function tostring = sv["tostring"];
            sol::protected_function_result r = tostring(v);
            if (r.valid()) oss << r.get<std::string>();
        }
        log_fn("info", oss.str());
    });

    // mem table
    sol::table mem_tbl = lua.create_named_table("mem");
    mem_tbl.set_function("read", [&mem](uint64_t addr, const std::string& type_s, sol::this_state s) -> sol::object {
        sol::state_view sv(s);
        auto vt_opt = value_type_from_string(type_s);
        if (!vt_opt) return sol::lua_nil;
        ValueType vt = *vt_opt;
        if (vt == ValueType::StringUTF8) {
            auto r = mem.read_string_utf8(static_cast<Address>(addr));
            return r ? sol::make_object(sv, r.value()) : sol::lua_nil;
        }
        if (vt == ValueType::StringUTF16) {
            auto r = mem.read_string_utf16(static_cast<Address>(addr));
            return r ? sol::make_object(sv, r.value()) : sol::lua_nil;
        }
        Size sz = value_type_size(vt);
        auto raw = mem.read_bytes(static_cast<Address>(addr), sz);
        if (!raw) return sol::lua_nil;
        const auto& b = raw.value();
        switch (vt) {
            case ValueType::Int8:    { int8_t v=0; std::memcpy(&v, b.data(), 1); return sol::make_object(sv, v); }
            case ValueType::UInt8:   { uint8_t v=0; std::memcpy(&v, b.data(), 1); return sol::make_object(sv, v); }
            case ValueType::Int16:   { int16_t v=0; std::memcpy(&v, b.data(), 2); return sol::make_object(sv, v); }
            case ValueType::UInt16:  { uint16_t v=0; std::memcpy(&v, b.data(), 2); return sol::make_object(sv, v); }
            case ValueType::Int32:   { int32_t v=0; std::memcpy(&v, b.data(), 4); return sol::make_object(sv, v); }
            case ValueType::UInt32:  { uint32_t v=0; std::memcpy(&v, b.data(), 4); return sol::make_object(sv, v); }
            case ValueType::Int64:   { int64_t v=0; std::memcpy(&v, b.data(), 8); return sol::make_object(sv, v); }
            case ValueType::UInt64:  { uint64_t v=0; std::memcpy(&v, b.data(), 8); return sol::make_object(sv, v); }
            case ValueType::Float32: { float v=0; std::memcpy(&v, b.data(), 4); return sol::make_object(sv, v); }
            case ValueType::Float64: { double v=0; std::memcpy(&v, b.data(), 8); return sol::make_object(sv, v); }
            case ValueType::Bool:    return sol::make_object(sv, b[0] != 0);
            case ValueType::Vector2: { Vector2 v{}; std::memcpy(&v, b.data(), 8); return sol::make_object(sv, v); }
            case ValueType::Vector3: { Vector3 v{}; std::memcpy(&v, b.data(), 12); return sol::make_object(sv, v); }
            case ValueType::Quaternion: { Quaternion v{}; std::memcpy(&v, b.data(), 16); return sol::make_object(sv, v); }
            default: return sol::lua_nil;
        }
    });

    mem_tbl.set_function("write", [&mem](uint64_t addr, const std::string& type_s, sol::object val) -> std::tuple<bool, std::string> {
        auto vt_opt = value_type_from_string(type_s);
        if (!vt_opt) return {false, "Unknown type: " + type_s};
        ValueType vt = *vt_opt;
        std::string s_val;
        if (val.is<bool>()) s_val = val.as<bool>() ? "1" : "0";
        else if (val.is<int64_t>()) s_val = std::to_string(val.as<int64_t>());
        else if (val.is<double>()) s_val = std::to_string(val.as<double>());
        else if (val.is<std::string>()) s_val = val.as<std::string>();
        else return {false, "Unsupported Lua value type"};

        auto enc = scanner::MemoryScanner::encode_value(vt, s_val);
        if (!enc) return {false, enc.error().message};
        auto r = mem.write_bytes(static_cast<Address>(addr), enc.value(), "lua_write", true);
        if (!r) return {false, r.error().message};
        return {true, ""};
    });

    mem_tbl.set_function("scan", [&scanner](const std::string& type_s, sol::object val, sol::this_state s) -> sol::table {
        sol::state_view sv(s);
        sol::table out = sv.create_table();
        auto vt_opt = value_type_from_string(type_s);
        if (!vt_opt) return out;
        scanner::ScanQuery q;
        q.type = *vt_opt;
        if (q.type == ValueType::BytePattern) {
            q.mode = scanner::ScanMode::BytePattern;
            q.pattern = val.as<std::string>();
        } else {
            q.mode = scanner::ScanMode::Exact;
            std::string sv_str = val.is<std::string>() ? val.as<std::string>()
                                 : (val.is<int64_t>() ? std::to_string(val.as<int64_t>())
                                                      : std::to_string(val.as<double>()));
            auto enc = scanner::MemoryScanner::encode_value(q.type, sv_str);
            if (!enc) return out;
            q.value_bytes = std::move(enc.value());
        }
        auto r = scanner.first_scan(q);
        if (!r) return out;
        auto hits = scanner.get_results(0, 500);
        int idx = 1;
        for (const auto& h : hits) out[idx++] = static_cast<uint64_t>(h.address);
        return out;
    });

    mem_tbl.set_function("freeze", [&scanner](uint64_t addr, const std::string& type_s, sol::object val, sol::optional<uint32_t> interval) -> uint64_t {
        auto vt_opt = value_type_from_string(type_s);
        if (!vt_opt) return 0;
        std::string s_val = val.is<int64_t>() ? std::to_string(val.as<int64_t>()) : std::to_string(val.as<double>());
        auto enc = scanner::MemoryScanner::encode_value(*vt_opt, s_val);
        if (!enc) return 0;
        return scanner.add_freeze(static_cast<Address>(addr), *vt_opt, enc.value(), interval.value_or(50), "lua_freeze");
    });

    mem_tbl.set_function("patch", [&patcher](const std::string& id, const std::string& mod, uint64_t off, const std::string& hex) -> std::tuple<bool, std::string> {
        auto bytes = hex_to_bytes(hex);
        if (!bytes) return {false, bytes.error().message};
        auto c = patcher.create_patch(id, id, mod, off, bytes.value());
        if (!c) return {false, c.error().message};
        auto e = patcher.set_enabled(id, true);
        if (!e) return {false, e.error().message};
        return {true, ""};
    });

    mem_tbl.set_function("nop", [&patcher](uint64_t addr, size_t count) -> std::tuple<bool, std::string> {
        auto r = patcher.nop_instructions("lua_nop_" + std::to_string(addr), static_cast<Address>(addr), count);
        if (!r) return {false, r.error().message};
        return {true, ""};
    });

    mem_tbl.set_function("write_method", [&mem](const std::string& m) -> bool {
        auto parsed = write_method_from_string(m);
        if (!parsed) return false;
        mem.set_write_method(*parsed);
        return true;
    });

    // module table
    sol::table mod_tbl = lua.create_named_table("module");
    mod_tbl.set_function("base", [&mem](const std::string& name, sol::this_state s) -> sol::object {
        sol::state_view sv(s);
        auto m = mem.get_module(name);
        if (!m) return sol::lua_nil;
        return sol::make_object(sv, static_cast<uint64_t>(m->base));
    });

    // il2cpp table
    sol::table il_tbl = lua.create_named_table("il2cpp");
    il_tbl.set_function("class", [&il2cpp](const std::string& name, sol::this_state s) -> sol::object {
        sol::state_view sv(s);
        auto r = il2cpp.find_class(name);
        if (!r) return sol::lua_nil;
        sol::table t = sv.create_table();
        t["full_name"] = r.value().full_name;
        t["assembly"] = r.value().assembly_name;
        t["base_class"] = r.value().base_class;
        return t;
    });
    il_tbl.set_function("field", [&il2cpp](const std::string& cls, const std::string& field, sol::optional<uint64_t> obj, sol::this_state s) -> sol::object {
        sol::state_view sv(s);
        auto r = il2cpp.get_field(cls, field, static_cast<Address>(obj.value_or(0)));
        if (!r) return sol::lua_nil;
        return sol::make_object(sv, r.value().value("value", ""));
    });
    il_tbl.set_function("set_field", [&il2cpp](const std::string& cls, const std::string& field, const std::string& val, sol::optional<uint64_t> obj) -> std::tuple<bool, std::string> {
        auto r = il2cpp.set_field(cls, field, val, static_cast<Address>(obj.value_or(0)));
        if (!r) return {false, r.error().message};
        return {true, ""};
    });
    il_tbl.set_function("method", [&il2cpp](const std::string& cls, const std::string& method, sol::this_state s) -> sol::object {
        sol::state_view sv(s);
        auto r = il2cpp.find_class(cls);
        if (!r) return sol::lua_nil;
        for (const auto& m : r.value().methods) {
            if (m.name == method) return sol::make_object(sv, static_cast<uint64_t>(m.rva));
        }
        return sol::lua_nil;
    });
    il_tbl.set_function("call", [&il2cpp](const std::string& cls, const std::string& method, uint64_t obj, sol::variadic_args va) -> bool {
        std::vector<std::string> args;
        for (auto v : va) {
            if (v.is<std::string>()) args.push_back(v.as<std::string>());
            else if (v.is<int64_t>()) args.push_back(std::to_string(v.as<int64_t>()));
            else if (v.is<double>()) args.push_back(std::to_string(v.as<double>()));
        }
        auto r = il2cpp.call_method(cls, method, static_cast<Address>(obj), args);
        return r.is_ok();
    });

    // input & screen tables
    sol::table inp_tbl = lua.create_named_table("input");
    inp_tbl.set_function("tap", [platform, log_fn](float x, float y) {
        if (platform.tap) platform.tap(x, y);
        else log_fn("info", "input.tap(" + std::to_string(x) + ", " + std::to_string(y) + ")");
    });
    inp_tbl.set_function("swipe", [platform, log_fn](float x1, float y1, float x2, float y2, int ms) {
        if (platform.swipe) platform.swipe(x1, y1, x2, y2, ms);
        else log_fn("info", "input.swipe(" + std::to_string(x1) + "," + std::to_string(y1) + "->" + std::to_string(x2) + "," + std::to_string(y2) + ")");
    });
    inp_tbl.set_function("hold", [platform, log_fn](float x, float y, int ms) {
        if (platform.hold) platform.hold(x, y, ms);
        else log_fn("info", "input.hold(" + std::to_string(x) + "," + std::to_string(y) + "," + std::to_string(ms) + "ms)");
    });

    sol::table scr_tbl = lua.create_named_table("screen");
    scr_tbl.set_function("pixel", [platform](int x, int y) -> uint32_t {
        return platform.pixel ? platform.pixel(x, y) : 0u;
    });
    scr_tbl.set_function("capture", [platform]() -> std::string {
        return platform.capture_png_base64 ? platform.capture_png_base64() : "";
    });

    // time table (cancellation-aware sleep)
    sol::table time_tbl = lua.create_named_table("time");
    time_tbl.set_function("sleep", [cancel_flag, deadline](int ms, sol::this_state s) {
        auto end = std::min(std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(0, ms)), deadline);
        while (std::chrono::steady_clock::now() < end) {
            if (cancel_flag && cancel_flag->load(std::memory_order_relaxed)) {
                luaL_error(s, "Script cancelled during sleep");
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        if (std::chrono::steady_clock::now() >= deadline && ms > 0) {
            luaL_error(s, "Script execution timed out during sleep");
        }
    });

    // on table (frame & watchpoint change hooks)
    sol::table on_tbl = lua.create_named_table("on");
    on_tbl.set_function("frame", [log_fn](sol::function) {
        log_fn("info", "Registered on.frame callback");
    });
    on_tbl.set_function("change", [&mem, log_fn](uint64_t addr, sol::function) -> uint64_t {
        uint64_t wp = mem.add_watchpoint(static_cast<Address>(addr), 4, 50,
                                         [log_fn](const mem::WatchpointEvent& ev) {
                                             log_fn("info", "on.change triggered at " + hex_address(ev.address));
                                         });
        return wp;
    });

    // ui table
    sol::table ui_tbl = lua.create_named_table("ui");
    ui_tbl.set_function("toast", [platform, log_fn](const std::string& msg) {
        if (platform.toast) platform.toast(msg);
        log_fn("info", "[TOAST] " + msg);
    });

    // menu table (declarative controls)
    sol::table menu_tbl = lua.create_named_table("menu");
    menu_tbl.set_function("toggle", [&menu_mutex, &menu_controls](const std::string& label, sol::function, sol::function) -> std::string {
        std::lock_guard<std::mutex> lk(menu_mutex);
        std::string id = "lua_toggle_" + std::to_string(menu_controls.size() + 1);
        menu_controls.push_back(LuaMenuControl{id, "toggle", label, 0, 1, 0, false});
        return id;
    });
    menu_tbl.set_function("slider", [&menu_mutex, &menu_controls](const std::string& label, sol::function, sol::function, double min_v, double max_v) -> std::string {
        std::lock_guard<std::mutex> lk(menu_mutex);
        std::string id = "lua_slider_" + std::to_string(menu_controls.size() + 1);
        menu_controls.push_back(LuaMenuControl{id, "slider", label, min_v, max_v, min_v, false});
        return id;
    });
    menu_tbl.set_function("button", [&menu_mutex, &menu_controls](const std::string& label, sol::function) -> std::string {
        std::lock_guard<std::mutex> lk(menu_mutex);
        std::string id = "lua_button_" + std::to_string(menu_controls.size() + 1);
        menu_controls.push_back(LuaMenuControl{id, "button", label, 0, 0, 0, false});
        return id;
    });

    // hook table
    sol::table hook_tbl = lua.create_named_table("hook");
    hook_tbl.set_function("symbol", [&hooks, log_fn](const std::string& name, sol::function) -> uint64_t {
        log_fn("info", "Lua hook.symbol requested for " + name);
        (void)hooks;
        return 0;
    });
    hook_tbl.set_function("address", [&hooks, log_fn](uint64_t addr, sol::function) -> uint64_t {
        log_fn("info", "Lua hook.address requested for " + hex_address(static_cast<Address>(addr)));
        (void)hooks;
        return 0;
    });
    hook_tbl.set_function("vtable", [&hooks, log_fn](uint64_t obj, size_t idx, sol::function) -> uint64_t {
        log_fn("info", "Lua hook.vtable requested for " + hex_address(static_cast<Address>(obj)) + "[" + std::to_string(idx) + "]");
        (void)hooks;
        return 0;
    });
    hook_tbl.set_function("remove", [&hooks](uint64_t id) -> bool {
        return hooks.remove_hook(id).is_ok();
    });
}

Result<std::string> LuaEngine::run_code(const std::string& code,
                                        const std::string& script_name,
                                        const nlohmann::json& args,
                                        uint32_t timeout_ms) {
    auto ctx = std::make_shared<RunContext>();
    std::string run_id;
    {
        std::lock_guard<std::mutex> lk(runs_mutex_);
        run_id = "run_" + std::to_string(next_run_seq_++);
        ctx->status.run_id = run_id;
        ctx->status.script_name = script_name;
        ctx->status.state = "running";
        ctx->status.started_ms = now_ms();
        ctx->deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max<uint32_t>(50, timeout_ms));
        runs_[run_id] = ctx;
    }

    ctx->worker = std::thread([this, ctx, code, args]() {
        sol::state lua;
        HookGuardState guard{&ctx->cancel_requested, ctx->deadline, false};
        lua_pushlightuserdata(lua.lua_state(), const_cast<char*>(kGuardRegKey));
        lua_pushlightuserdata(lua.lua_state(), &guard);
        lua_settable(lua.lua_state(), LUA_REGISTRYINDEX);
        lua_sethook(lua.lua_state(), &lua_cancel_and_timeout_hook, LUA_MASKCOUNT, 5000);

        bind_memforge_api(
            lua, mem_, scanner_, patcher_, hooks_, il2cpp_, platform_,
            menu_mutex_, menu_controls_,
            [this, ctx](const std::string& lvl, const std::string& msg) { append_run_log(*ctx, lvl, msg); },
            &ctx->cancel_requested, ctx->deadline);

        // Expose `args` table to script
        sol::table lua_args = lua.create_table();
        if (args.is_object()) {
            for (auto it = args.begin(); it != args.end(); ++it) {
                if (it.value().is_string()) lua_args[it.key()] = it.value().get<std::string>();
                else if (it.value().is_number_integer()) lua_args[it.key()] = it.value().get<int64_t>();
                else if (it.value().is_number_float()) lua_args[it.key()] = it.value().get<double>();
                else if (it.value().is_boolean()) lua_args[it.key()] = it.value().get<bool>();
            }
        }
        lua["args"] = lua_args;

        sol::load_result chunk = lua.load(code);
        if (!chunk.valid()) {
            sol::error err = chunk;
            std::string msg = err.what();
            append_run_log(*ctx, "error", "Syntax error: " + msg);
            std::lock_guard<std::mutex> lk(runs_mutex_);
            ctx->status.state = "error";
            ctx->status.error_message = msg;
            ctx->status.error_line = extract_lua_error_line(msg);
            ctx->status.finished_ms = now_ms();
            return;
        }

        sol::protected_function fn = chunk;
        sol::protected_function_result res = fn();
        std::lock_guard<std::mutex> lk(runs_mutex_);
        ctx->status.finished_ms = now_ms();
        if (!res.valid()) {
            sol::error err = res;
            std::string msg = err.what();
            append_run_log(*ctx, "error", msg);
            if (ctx->cancel_requested.load()) {
                ctx->status.state = "stopped";
            } else if (guard.timed_out || msg.find("timed out") != std::string::npos) {
                ctx->status.state = "timeout";
            } else {
                ctx->status.state = "error";
            }
            ctx->status.error_message = msg;
            ctx->status.error_line = extract_lua_error_line(msg);
        } else {
            ctx->status.state = "completed";
        }
    });

    return Result<std::string>::ok(run_id);
}

Result<std::string> LuaEngine::run_saved(const std::string& name,
                                         const nlohmann::json& args,
                                         uint32_t timeout_ms) {
    auto code = get_script(name);
    if (!code) return Result<std::string>::err(code.error());
    return run_code(code.value(), name, args, timeout_ms);
}

Result<ScriptRunStatus> LuaEngine::status(const std::string& run_id) const {
    std::lock_guard<std::mutex> lk(runs_mutex_);
    auto it = runs_.find(run_id);
    if (it == runs_.end()) {
        return Result<ScriptRunStatus>::err("RUN_NOT_FOUND", "Unknown run_id: " + run_id);
    }
    return Result<ScriptRunStatus>::ok(it->second->status);
}

Result<std::vector<ScriptRunLog>> LuaEngine::logs(const std::string& run_id, uint64_t since_seq) const {
    std::shared_ptr<RunContext> ctx;
    {
        std::lock_guard<std::mutex> lk(runs_mutex_);
        auto it = runs_.find(run_id);
        if (it == runs_.end()) {
            return Result<std::vector<ScriptRunLog>>::err("RUN_NOT_FOUND", "Unknown run_id: " + run_id);
        }
        ctx = it->second;
    }
    std::lock_guard<std::mutex> lk(ctx->log_mutex);
    std::vector<ScriptRunLog> out;
    for (const auto& l : ctx->logs) {
        if (l.seq > since_seq) out.push_back(l);
    }
    return Result<std::vector<ScriptRunLog>>::ok(std::move(out));
}

Result<void> LuaEngine::stop(const std::string& run_id) {
    std::shared_ptr<RunContext> ctx;
    {
        std::lock_guard<std::mutex> lk(runs_mutex_);
        auto it = runs_.find(run_id);
        if (it == runs_.end()) {
            return Result<void>::err("RUN_NOT_FOUND", "Unknown run_id: " + run_id);
        }
        ctx = it->second;
    }
    ctx->cancel_requested.store(true, std::memory_order_relaxed);
    if (ctx->worker.joinable()) ctx->worker.join();
    return Result<void>::ok();
}

void LuaEngine::stop_all() {
    std::vector<std::shared_ptr<RunContext>> all;
    {
        std::lock_guard<std::mutex> lk(runs_mutex_);
        for (auto& kv : runs_) {
            kv.second->cancel_requested.store(true, std::memory_order_relaxed);
            all.push_back(kv.second);
        }
    }
    for (auto& ctx : all) {
        if (ctx->worker.joinable()) ctx->worker.join();
    }
}

Result<nlohmann::json> LuaEngine::eval(const std::string& expr, uint32_t timeout_ms) {
    sol::state lua;
    std::atomic<bool> cancel{false};
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max<uint32_t>(50, timeout_ms));
    HookGuardState guard{&cancel, deadline, false};
    lua_pushlightuserdata(lua.lua_state(), const_cast<char*>(kGuardRegKey));
    lua_pushlightuserdata(lua.lua_state(), &guard);
    lua_settable(lua.lua_state(), LUA_REGISTRYINDEX);
    lua_sethook(lua.lua_state(), &lua_cancel_and_timeout_hook, LUA_MASKCOUNT, 5000);

    std::vector<std::string> captured_logs;
    bind_memforge_api(
        lua, mem_, scanner_, patcher_, hooks_, il2cpp_, platform_,
        menu_mutex_, menu_controls_,
        [&captured_logs](const std::string&, const std::string& msg) { captured_logs.push_back(msg); },
        &cancel, deadline);

    // Try `return <expr>` first; fall back to executing as statements
    sol::load_result chunk = lua.load("return " + expr);
    if (!chunk.valid()) {
        chunk = lua.load(expr);
    }
    if (!chunk.valid()) {
        sol::error err = chunk;
        std::string msg = err.what();
        return Result<nlohmann::json>::err(
            "LUA_SYNTAX_ERROR",
            "Line " + std::to_string(extract_lua_error_line(msg)) + ": " + msg,
            "Review Lua 5.4 syntax and check lua_api_docs");
    }

    sol::protected_function fn = chunk;
    sol::protected_function_result res = fn();
    if (!res.valid()) {
        sol::error err = res;
        std::string msg = err.what();
        return Result<nlohmann::json>::err(
            "LUA_RUNTIME_ERROR",
            "Line " + std::to_string(extract_lua_error_line(msg)) + ": " + msg,
            "Inspect stacktrace line number and verify addresses/types via lua_api_docs");
    }

    sol::object ret = res.get<sol::object>();
    return Result<nlohmann::json>::ok({
        {"result", sol_object_to_json(ret)},
        {"logs", captured_logs}
    });
}

std::vector<LuaMenuControl> LuaEngine::list_menu_controls() const {
    std::lock_guard<std::mutex> lk(menu_mutex_);
    return menu_controls_;
}

} // namespace memforge::scripting
