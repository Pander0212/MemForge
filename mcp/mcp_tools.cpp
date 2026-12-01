#include "mcp/mcp_server.hpp"
#include "core/common/debug_trace.hpp"
#include "core/common/logger.hpp"

#include <algorithm>
#include <cctype>

namespace memforge::mcp {

namespace {
nlohmann::json obj_schema(nlohmann::json props = nlohmann::json::object(),
                          std::vector<std::string> req = {}) {
    nlohmann::json s = {
        {"type", "object"},
        {"properties", std::move(props)}
    };
    if (!req.empty()) s["required"] = std::move(req);
    return s;
}

Address parse_address_arg(const nlohmann::json& args, const std::string& key) {
    if (!args.contains(key)) return 0;
    const auto& v = args[key];
    if (v.is_number_unsigned()) return static_cast<Address>(v.get<uint64_t>());
    if (v.is_number_integer())  return static_cast<Address>(v.get<int64_t>());
    if (v.is_string()) {
        std::string s = v.get<std::string>();
        try { return static_cast<Address>(std::stoull(s, nullptr, 0)); } catch (...) { return 0; }
    }
    return 0;
}
} // namespace

void McpServer::register_all_tools() {
    // ==================== Core Process & Memory Tools ====================
    add_tool({"get_process_info", "Returns bundle ID, app version, active write method, and detected engine.",
              obj_schema(), false, [this](const nlohmann::json&) -> Result<nlohmann::json> {
                  return Result<nlohmann::json>::ok({
                      {"bundle_id", rt_.config().bundle_id},
                      {"app_version", rt_.config().app_version},
                      {"write_method", write_method_to_string(rt_.memory().write_method())},
                      {"il2cpp_available", rt_.il2cpp().is_available()},
                      {"active_engine", rt_.engines().active_adapter().name()},
                      {"speed_multiplier", rt_.hooks().speed_multiplier()},
                      {"module_count", rt_.memory().list_modules().size()},
                      {"region_count", rt_.memory().list_regions().size()}
                  });
              }});

    add_tool({"list_modules", "Lists loaded Mach-O images / modules with base address, ASLR slide, and size.",
              obj_schema(), false, [this](const nlohmann::json&) -> Result<nlohmann::json> {
                  nlohmann::json arr = nlohmann::json::array();
                  for (const auto& m : rt_.memory().list_modules()) {
                      arr.push_back({
                          {"name", m.name}, {"path", m.path},
                          {"base", hex_address(m.base)}, {"base_int", static_cast<uint64_t>(m.base)},
                          {"slide", m.slide}, {"size", m.size}
                      });
                  }
                  return Result<nlohmann::json>::ok({{"modules", std::move(arr)}});
              }});

    add_tool({"list_regions", "Lists mapped virtual memory regions with permissions.",
              obj_schema({{"writable_only", {{"type", "boolean"}}}}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  bool w_only = args.value("writable_only", false);
                  nlohmann::json arr = nlohmann::json::array();
                  for (const auto& r : rt_.memory().list_regions()) {
                      if (w_only && !r.is_writable()) continue;
                      arr.push_back({
                          {"start", hex_address(r.start)}, {"size", r.size},
                          {"read", r.is_readable()}, {"write", r.is_writable()}, {"exec", r.is_executable()},
                          {"name", r.name}
                      });
                  }
                  return Result<nlohmann::json>::ok({{"count", arr.size()}, {"regions", std::move(arr)}});
              }});

    add_tool({"mem_read", "Reads typed data or raw hex bytes from memory.",
              obj_schema({{"address", {{"type", "string"}}}, {"type", {{"type", "string"}}}, {"size", {{"type", "integer"}}}}, {"address"}),
              false, [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  Address addr = parse_address_arg(args, "address");
                  std::string type_s = args.value("type", "int32");
                  auto vt = value_type_from_string(type_s).value_or(ValueType::Int32);
                  if (vt == ValueType::StringUTF8) {
                      auto r = rt_.memory().read_string_utf8(addr, args.value("size", 256));
                      if (!r) return Result<nlohmann::json>::err(r.error());
                      return Result<nlohmann::json>::ok({{"address", hex_address(addr)}, {"type", "utf8"}, {"value", r.value()}});
                  }
                  Size sz = value_type_size(vt);
                  if (sz == 0) sz = args.value("size", 16);
                  auto raw = rt_.memory().read_bytes(addr, sz);
                  if (!raw) return Result<nlohmann::json>::err(raw.error());
                  return Result<nlohmann::json>::ok({
                      {"address", hex_address(addr)},
                      {"type", type_s},
                      {"value", scanner::MemoryScanner::decode_value(vt, raw.value())},
                      {"hex", bytes_to_hex(raw.value())}
                  });
              }});

    add_tool({"mem_write", "Writes typed value or hex bytes using the active write strategy (Methods A-D).",
              obj_schema({{"address", {{"type", "string"}}}, {"type", {{"type", "string"}}}, {"value", {{"type", "string"}}}}, {"address", "value"}),
              true, [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  Address addr = parse_address_arg(args, "address");
                  std::string type_s = args.value("type", "int32");
                  auto vt = value_type_from_string(type_s).value_or(ValueType::Int32);
                  auto enc = scanner::MemoryScanner::encode_value(vt, args.value("value", ""));
                  if (!enc) return Result<nlohmann::json>::err(enc.error());
                  auto wr = rt_.memory().write_bytes(addr, enc.value(), "mcp_mem_write", true);
                  if (!wr) return Result<nlohmann::json>::err(wr.error());
                  return Result<nlohmann::json>::ok({{"written", true}, {"address", hex_address(addr)}, {"bytes", bytes_to_hex(enc.value())}});
              }});

    add_tool({"mem_scan", "Runs a first memory scan (exact, range, fuzzy, unknown, pattern, string).",
              obj_schema({{"type", {{"type", "string"}}}, {"value", {{"type", "string"}}}, {"mode", {{"type", "string"}}}, {"tolerance", {{"type", "number"}}}}, {"type"}),
              false, [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  scanner::ScanQuery q;
                  q.type = value_type_from_string(args.value("type", "int32")).value_or(ValueType::Int32);
                  std::string mode = args.value("mode", "exact");
                  if (mode == "unknown") q.mode = scanner::ScanMode::UnknownInitial;
                  else if (mode == "fuzzy") q.mode = scanner::ScanMode::FuzzyFloat;
                  else if (mode == "range") q.mode = scanner::ScanMode::Range;
                  else if (mode == "pattern") q.mode = scanner::ScanMode::BytePattern;
                  else q.mode = scanner::ScanMode::Exact;
                  q.fuzzy_tolerance = args.value("tolerance", 0.01);
                  if (q.mode == scanner::ScanMode::BytePattern) {
                      q.pattern = args.value("value", "");
                  } else if (q.mode != scanner::ScanMode::UnknownInitial) {
                      auto enc = scanner::MemoryScanner::encode_value(q.type, args.value("value", "0"));
                      if (!enc) return Result<nlohmann::json>::err(enc.error());
                      q.value_bytes = std::move(enc.value());
                  }
                  auto cnt = rt_.scanner().first_scan(q);
                  if (!cnt) return Result<nlohmann::json>::err(cnt.error());
                  nlohmann::json sample = nlohmann::json::array();
                  for (const auto& h : rt_.scanner().get_results(0, 50)) {
                      sample.push_back({{"address", hex_address(h.address)}, {"value", scanner::MemoryScanner::decode_value(q.type, h.value_bytes)}});
                  }
                  return Result<nlohmann::json>::ok({{"count", cnt.value()}, {"sample", std::move(sample)}});
              }});

    add_tool({"mem_next_scan", "Refines active scan results (exact, changed, unchanged, greater, less, increased_by).",
              obj_schema({{"mode", {{"type", "string"}}}, {"type", {{"type", "string"}}}, {"value", {{"type", "string"}}}}, {"mode"}),
              false, [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  scanner::ScanQuery q;
                  q.type = value_type_from_string(args.value("type", "int32")).value_or(ValueType::Int32);
                  std::string mode = args.value("mode", "exact");
                  if (mode == "changed") q.mode = scanner::ScanMode::Changed;
                  else if (mode == "unchanged") q.mode = scanner::ScanMode::Unchanged;
                  else if (mode == "greater") q.mode = scanner::ScanMode::GreaterThan;
                  else if (mode == "less") q.mode = scanner::ScanMode::LessThan;
                  else if (mode == "increased_by") q.mode = scanner::ScanMode::IncreasedBy;
                  else if (mode == "decreased_by") q.mode = scanner::ScanMode::DecreasedBy;
                  else q.mode = scanner::ScanMode::Exact;
                  if (args.contains("value") && !args["value"].get<std::string>().empty()) {
                      auto enc = scanner::MemoryScanner::encode_value(q.type, args["value"].get<std::string>());
                      if (!enc) return Result<nlohmann::json>::err(enc.error());
                      q.value_bytes = std::move(enc.value());
                  }
                  auto cnt = rt_.scanner().next_scan(q);
                  if (!cnt) return Result<nlohmann::json>::err(cnt.error());
                  nlohmann::json sample = nlohmann::json::array();
                  for (const auto& h : rt_.scanner().get_results(0, 50)) {
                      sample.push_back({{"address", hex_address(h.address)}, {"value", scanner::MemoryScanner::decode_value(q.type, h.value_bytes)}});
                  }
                  return Result<nlohmann::json>::ok({{"count", cnt.value()}, {"sample", std::move(sample)}});
              }});

    add_tool({"detect_tamper_checks", "Checks Mach/VM APIs and reports observed app tamper checks (dyld scans, binary reads, tweak-path stats, hook prologue checks).",
              obj_schema(), false, [this](const nlohmann::json&) -> Result<nlohmann::json> {
                  nlohmann::json arr = nlohmann::json::array();
                  for (const auto& f : rt_.memory().detect_tamper_checks()) {
                      arr.push_back({{"api", f.api_name}, {"address", hex_address(f.symbol_address)},
                                     {"monitored", f.appears_hooked}, {"detail", f.detail}});
                  }
                  auto tel = rt_.stealth().telemetry_summary(100);
                  nlohmann::json events = nlohmann::json::array();
                  for (const auto& ev : tel.recent_events) {
                      events.push_back({
                          {"ts", ev.timestamp_ms},
                          {"category", ev.category},
                          {"target", ev.target},
                          {"intercepted", ev.intercepted},
                          {"action", ev.action_taken}
                      });
                  }
                  return Result<nlohmann::json>::ok({
                      {"mach_api_findings", std::move(arr)},
                      {"observed_app_checks", {
                          {"dyld_scans", tel.dyld_scans},
                          {"dladdr_dlsym_queries", tel.dladdr_dlsym_queries},
                          {"binary_file_reads", tel.binary_file_reads},
                          {"tweak_path_checks", tel.tweak_path_checks},
                          {"hook_prologue_checks", tel.hook_prologue_checks},
                          {"url_scheme_queries", tel.url_scheme_queries},
                          {"env_queries", tel.env_queries},
                          {"recent_events", std::move(events)}
                      }}
                  });
              }});

    add_tool({"stealth_enable", "Enables one or more per-app stealth methods (hide_dyld, filter_dladdr, shadow_file, neutralize_hash, hide_paths, prefer_got, all) and persists them to the Cheat Table.",
              obj_schema({{"methods", {{"type", "array"}, {"items", {{"type", "string"}}}}}}, {"methods"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  if (!args.contains("methods") || !args["methods"].is_array()) {
                      return Result<nlohmann::json>::err("INVALID_ARG", "Parameter 'methods' must be an array of method names",
                                                         "Pass e.g. [\"hide_dyld\",\"shadow_file\",\"hide_paths\"] or [\"all\"]");
                  }
                  auto methods = args["methods"].get<std::vector<std::string>>();
                  auto r = rt_.stealth().enable_methods(methods);
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  rt_.offsets().active_table().stealth = rt_.stealth().get_config();
                  return Result<nlohmann::json>::ok({
                      {"enabled", true},
                      {"active_methods", r.value()}
                  });
              }});

    add_tool({"stealth_hide_image", "Adds a library/image name or substring to hide from _dyld_* and dladdr/dlsym checks.",
              obj_schema({{"name", {{"type", "string"}}}}, {"name"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  std::string name = args.value("name", "");
                  if (name.empty()) {
                      return Result<nlohmann::json>::err("INVALID_ARG", "Image name must be non-empty",
                                                         "Provide a dylib filename or substring like 'libAppCoreSupport'");
                  }
                  rt_.stealth().hide_image(name);
                  rt_.offsets().active_table().stealth = rt_.stealth().get_config();
                  return Result<nlohmann::json>::ok({
                      {"hidden", name},
                      {"hidden_images", rt_.stealth().hidden_images()}
                  });
              }});

    add_tool({"stealth_fake_file_check", "Adds filesystem paths that stat/access/fopen/open/NSFileManager will report as not found (ENOENT).",
              obj_schema({{"paths", {{"type", "array"}, {"items", {{"type", "string"}}}}}}, {"paths"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  if (!args.contains("paths") || !args["paths"].is_array()) {
                      return Result<nlohmann::json>::err("INVALID_ARG", "Parameter 'paths' must be an array of paths",
                                                         "Pass an array of file/directory paths to hide");
                  }
                  auto paths = args["paths"].get<std::vector<std::string>>();
                  rt_.stealth().add_fake_file_checks(paths);
                  rt_.offsets().active_table().stealth = rt_.stealth().get_config();
                  return Result<nlohmann::json>::ok({
                      {"added_count", paths.size()},
                      {"hidden_paths", rt_.stealth().hidden_paths()}
                  });
              }});

    add_tool({"stealth_status", "Returns active stealth methods, hidden images/paths, shadow files, and tamper-check telemetry.",
              obj_schema(), false, [this](const nlohmann::json&) -> Result<nlohmann::json> {
                  return Result<nlohmann::json>::ok(rt_.stealth().status_json());
              }});

    add_tool({"debug_log", "Returns persistent debug/trace log status and recent log lines from disk and ring buffer.",
              obj_schema({
                  {"tail", {{"type", "integer"}, {"description", "Max lines to return (1..4096, default 200)"}}},
                  {"enable_trace", {{"type", "boolean"}, {"description", "Optional toggle for verbose DebugTrace"}}}
              }), false,
              [](const nlohmann::json& args) -> Result<nlohmann::json> {
                  if (args.contains("enable_trace") && args["enable_trace"].is_boolean()) {
                      DebugTrace::instance().set_enabled(args["enable_trace"].get<bool>());
                  }
                  int64_t tail = 200;
                  if (args.contains("tail")) {
                      if (!args["tail"].is_number_integer()) {
                          return Result<nlohmann::json>::err("INVALID_ARG", "Parameter 'tail' must be an integer",
                                                             "Pass an integer between 1 and 4096");
                      }
                      tail = std::clamp<int64_t>(args["tail"].get<int64_t>(), 1, 4096);
                  }
                  auto entries = Logger::instance().get_entries(0, 4096);
                  size_t start = entries.size() > static_cast<size_t>(tail)
                                     ? (entries.size() - static_cast<size_t>(tail))
                                     : 0;
                  std::vector<std::string> lines;
                  lines.reserve(entries.size() - start);
                  for (size_t i = start; i < entries.size(); ++i) {
                      lines.push_back(Logger::format_entry(entries[i]));
                  }
                  return Result<nlohmann::json>::ok({
                      {"enabled", DebugTrace::instance().enabled()},
                      {"file_ready", Logger::instance().file_sink_enabled()},
                      {"file_path", Logger::instance().file_sink_path()},
                      {"mirror_path", Logger::instance().mirror_file_sink_path()},
                      {"file_bytes", Logger::instance().file_sink_bytes_written()},
                      {"lines", std::move(lines)}
                  });
              }});

    add_tool({"set_write_method", "Sets per-app memory write method: got (A), rtld (B), patch_detector (C), restore (D).",
              obj_schema({{"app", {{"type", "string"}}}, {"method", {{"type", "string"}}}}, {"method"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto m = write_method_from_string(args.value("method", ""));
                  if (!m) {
                      return Result<nlohmann::json>::err("INVALID_METHOD", "Unknown write method",
                                                         "Use one of: got, rtld, patch_detector, restore");
                  }
                  rt_.memory().set_write_method(*m);
                  rt_.offsets().active_table().write_method = *m;
                  return Result<nlohmann::json>::ok({{"method", write_method_to_string(*m)}});
              }});

    add_tool({"screenshot", "Captures current screen as base64-encoded PNG.",
              obj_schema(), false, [this](const nlohmann::json&) -> Result<nlohmann::json> {
                  std::string b64 = rt_.capture_screenshot_base64();
                  return Result<nlohmann::json>::ok({{"format", "png_base64"}, {"data", b64}, {"available", !b64.empty()}});
              }});

    add_tool({"cheat_table_save", "Saves current per-app Cheat Table JSON to disk.",
              obj_schema({{"path", {{"type", "string"}}}}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  std::string path = args.value("path", rt_.config().storage_root + "/" + rt_.config().bundle_id + "_table.json");
                  auto r = rt_.offsets().save_table_to_file(path);
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({{"saved", true}, {"path", path}});
              }});

    add_tool({"cheat_table_load", "Loads a Cheat Table JSON file from disk and applies its write method & stealth settings.",
              obj_schema({{"path", {{"type", "string"}}}}, {"path"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.offsets().load_table_from_file(args.value("path", ""));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  rt_.memory().set_write_method(rt_.offsets().active_table().write_method);
                  rt_.stealth().apply_config(rt_.offsets().active_table().stealth);
                  return Result<nlohmann::json>::ok({
                      {"loaded", true},
                      {"entries", rt_.offsets().active_table().entries.size()},
                      {"stealth_enabled", rt_.stealth().is_any_enabled()}
                  });
              }});

    add_tool({"snapshot_create", "Captures a memory snapshot for later comparison/diff.",
              obj_schema({{"id", {{"type", "string"}}}, {"writable_only", {{"type", "boolean"}}}}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.memory().create_snapshot(args.value("id", ""), args.value("writable_only", true));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({{"snapshot_id", r.value()}});
              }});

    add_tool({"snapshot_diff", "Diffs two snapshots and returns changed memory addresses.",
              obj_schema({{"before", {{"type", "string"}}}, {"after", {{"type", "string"}}}, {"word_size", {{"type", "integer"}}}}, {"before", "after"}),
              false, [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.memory().diff_snapshots(args.value("before", ""), args.value("after", ""), args.value("word_size", 4));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  nlohmann::json arr = nlohmann::json::array();
                  for (const auto& d : r.value()) {
                      arr.push_back({{"address", hex_address(d.address)}, {"before", bytes_to_hex(d.before)}, {"after", bytes_to_hex(d.after)}});
                  }
                  return Result<nlohmann::json>::ok({{"count", arr.size()}, {"changes", std::move(arr)}});
              }});

    // ==================== Offsets & Developer Helpers (3f) ====================
    add_tool({"offset_from_address", "Converts an absolute address to ASLR-safe module+offset.",
              obj_schema({{"address", {{"type", "string"}}}}, {"address"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.offsets().offset_from_address(parse_address_arg(args, "address"));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({{"module", r.value().module_name}, {"offset", r.value().offset}, {"offset_hex", hex_address(static_cast<Address>(r.value().offset))}});
              }});

    add_tool({"address_from_offset", "Resolves ASLR-safe module+offset to live virtual address.",
              obj_schema({{"module", {{"type", "string"}}}, {"offset", {{"type", "integer"}}}}, {"module", "offset"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  Offset off = static_cast<Offset>(parse_address_arg(args, "offset"));
                  auto r = rt_.offsets().address_from_offset(args.value("module", ""), off);
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({{"address", hex_address(r.value())}, {"address_int", static_cast<uint64_t>(r.value())}});
              }});

    add_tool({"aob_scan", "Scans memory for wildcard hex byte pattern (e.g. '1F 20 ?? D6').",
              obj_schema({{"pattern", {{"type", "string"}}}, {"executable_only", {{"type", "boolean"}}}}, {"pattern"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.scanner().aob_scan(args.value("pattern", ""), args.value("executable_only", false));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  nlohmann::json arr = nlohmann::json::array();
                  for (Address a : r.value()) arr.push_back(hex_address(a));
                  return Result<nlohmann::json>::ok({{"count", arr.size()}, {"matches", std::move(arr)}});
              }});

    add_tool({"resolve_chain", "Resolves a multi-level pointer chain from base address + offsets[].",
              obj_schema({{"base", {{"type", "string"}}}, {"offsets", {{"type", "array"}}}}, {"base", "offsets"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  Address base = parse_address_arg(args, "base");
                  std::vector<Offset> offs;
                  if (args.contains("offsets") && args["offsets"].is_array()) {
                      for (const auto& o : args["offsets"]) offs.push_back(o.get<Offset>());
                  }
                  auto r = rt_.offsets().resolve_chain(base, offs);
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({{"address", hex_address(r.value())}, {"address_int", static_cast<uint64_t>(r.value())}});
              }});

    add_tool({"pointer_scan", "Finds multi-level static module+offset pointer chains reaching target address.",
              obj_schema({{"target", {{"type", "string"}}}, {"max_depth", {{"type", "integer"}}}, {"max_offset", {{"type", "integer"}}}}, {"target"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.scanner().pointer_scan(parse_address_arg(args, "target"),
                                                      args.value("max_depth", 3), args.value("max_offset", Offset{0x1000}));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  nlohmann::json arr = nlohmann::json::array();
                  for (const auto& p : r.value()) {
                      arr.push_back({{"module", p.base_module}, {"base_offset", p.base_offset}, {"offsets", p.offsets}});
                  }
                  return Result<nlohmann::json>::ok({{"count", arr.size()}, {"chains", std::move(arr)}});
              }});

    add_tool({"dump_symbols", "Dumps loaded modules and exported symbol metadata as JSON.",
              obj_schema(), false, [this](const nlohmann::json&) -> Result<nlohmann::json> {
                  nlohmann::json mods = nlohmann::json::array();
                  for (const auto& m : rt_.memory().list_modules()) {
                      mods.push_back({{"name", m.name}, {"base", hex_address(m.base)}, {"size", m.size}});
                  }
                  return Result<nlohmann::json>::ok({{"modules", std::move(mods)}});
              }});

    add_tool({"dump_classes", "Dumps available runtime classes (IL2CPP / ObjC / active engine).",
              obj_schema({{"filter", {{"type", "string"}}}}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  return rt_.engines().active_adapter().list_types(args.value("filter", ""));
              }});

    add_tool({"guided_scan", "Guided first/next scan assistant for finding a target value.",
              obj_schema({{"value", {{"type", "string"}}}, {"type", {{"type", "string"}}}, {"step", {{"type", "string"}}}}, {"value"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  scanner::ScanQuery q;
                  q.type = value_type_from_string(args.value("type", "int32")).value_or(ValueType::Int32);
                  q.mode = scanner::ScanMode::Exact;
                  auto enc = scanner::MemoryScanner::encode_value(q.type, args.value("value", ""));
                  if (!enc) return Result<nlohmann::json>::err(enc.error());
                  q.value_bytes = std::move(enc.value());
                  bool is_next = (args.value("step", "first") == "next");
                  auto cnt = is_next ? rt_.scanner().next_scan(q) : rt_.scanner().first_scan(q);
                  if (!cnt) return Result<nlohmann::json>::err(cnt.error());
                  nlohmann::json hits = nlohmann::json::array();
                  for (const auto& h : rt_.scanner().get_results(0, 20)) {
                      auto mo = rt_.offsets().offset_from_address(h.address);
                      hits.push_back({
                          {"address", hex_address(h.address)},
                          {"module", mo ? mo->module_name : ""},
                          {"offset", mo ? mo->offset : 0}
                      });
                  }
                  return Result<nlohmann::json>::ok({
                      {"remaining", cnt.value()},
                      {"ready_for_menu", cnt.value() == 1},
                      {"candidates", std::move(hits)}
                  });
              }});

    add_tool({"struct_view", "Inspects N bytes from address and guesses struct fields & semantic hints.",
              obj_schema({{"address", {{"type", "string"}}}, {"size", {{"type", "integer"}}}}, {"address"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.disasm().analyze_struct(parse_address_arg(args, "address"), args.value("size", 128));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  nlohmann::json arr = nlohmann::json::array();
                  for (const auto& f : r.value()) {
                      arr.push_back({{"offset", f.offset}, {"address", hex_address(f.address)},
                                     {"type", value_type_to_string(f.guessed_type)}, {"value", f.formatted_value},
                                     {"hint", f.semantic_hint}, {"confidence", f.confidence}});
                  }
                  return Result<nlohmann::json>::ok({{"fields", std::move(arr)}});
              }});

    add_tool({"disasm", "Disassembles ARM64 instructions at address (Capstone / built-in decoder).",
              obj_schema({{"address", {{"type", "string"}}}, {"count", {{"type", "integer"}}}}, {"address"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.disasm().disassemble(parse_address_arg(args, "address"), args.value("count", 16));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  nlohmann::json arr = nlohmann::json::array();
                  for (const auto& i : r.value()) {
                      arr.push_back({{"address", hex_address(i.address)}, {"bytes", bytes_to_hex(i.bytes)}, {"text", i.text}});
                  }
                  return Result<nlohmann::json>::ok({{"instructions", std::move(arr)}});
              }});

    add_tool({"assemble", "Assembles ARM64 instructions into hex patch bytes (Keystone / built-in encoder).",
              obj_schema({{"code", {{"type", "string"}}}}, {"code"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.disasm().assemble(args.value("code", ""));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({{"hex", bytes_to_hex(r.value())}, {"size", r.value().size()}});
              }});

    add_tool({"make_signature", "Generates an update-resilient wildcard AOB signature from an address.",
              obj_schema({{"address", {{"type", "string"}}}, {"length", {{"type", "integer"}}}}, {"address"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.disasm().make_signature(parse_address_arg(args, "address"), args.value("length", 24));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({{"signature", r.value()}});
              }});

    add_tool({"find_code_cave", "Finds free NOP/zero code caves in executable regions.",
              obj_schema({{"size", {{"type", "integer"}}}}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto caves = rt_.disasm().find_code_caves(args.value("size", 32));
                  nlohmann::json arr = nlohmann::json::array();
                  for (const auto& c : caves) {
                      arr.push_back({{"address", hex_address(c.address)}, {"size", c.size}, {"kind", c.pattern_kind}, {"module", c.module_name}});
                  }
                  return Result<nlohmann::json>::ok({{"count", arr.size()}, {"caves", std::move(arr)}});
              }});

    // ==================== IL2CPP & Dumper (3b) ====================
    add_tool({"il2cpp_list_assemblies", "Lists Unity IL2CPP assemblies.", obj_schema(), false,
              [this](const nlohmann::json&) -> Result<nlohmann::json> {
                  auto r = rt_.il2cpp().list_assemblies();
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({{"assemblies", r.value()}});
              }});

    add_tool({"il2cpp_list_classes", "Lists IL2CPP classes matching optional filter.",
              obj_schema({{"filter", {{"type", "string"}}}}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.il2cpp().list_classes(args.value("filter", ""));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  nlohmann::json arr = nlohmann::json::array();
                  for (const auto& c : r.value()) {
                      arr.push_back({{"fullName", c.full_name}, {"assembly", c.assembly_name}, {"base", c.base_class}});
                  }
                  return Result<nlohmann::json>::ok({{"count", arr.size()}, {"classes", std::move(arr)}});
              }});

    add_tool({"il2cpp_get_field", "Reads an IL2CPP field by class and field name.",
              obj_schema({{"class", {{"type", "string"}}}, {"field", {{"type", "string"}}}, {"object", {{"type", "string"}}}}, {"class", "field"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  return rt_.il2cpp().get_field(args.value("class", ""), args.value("field", ""), parse_address_arg(args, "object"));
              }});

    add_tool({"il2cpp_set_field", "Writes an IL2CPP field by class and field name (blocks protected UnityEngine/System classes).",
              obj_schema({{"class", {{"type", "string"}}}, {"field", {{"type", "string"}}}, {"value", {{"type", "string"}}}, {"object", {{"type", "string"}}}}, {"class", "field", "value"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.il2cpp().set_field(args.value("class", ""), args.value("field", ""), args.value("value", ""), parse_address_arg(args, "object"));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({{"updated", true}});
              }});

    add_tool({"il2cpp_find_objects", "Finds live Unity GameObjects/instances of an IL2CPP class.",
              obj_schema({{"class", {{"type", "string"}}}}, {"class"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.il2cpp().find_objects(args.value("class", ""));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  nlohmann::json arr = nlohmann::json::array();
                  for (const auto& o : r.value()) {
                      arr.push_back({{"address", hex_address(o.address)}, {"class", o.class_full_name}, {"gameObject", o.game_object_name}});
                  }
                  return Result<nlohmann::json>::ok({{"objects", std::move(arr)}});
              }});

    add_tool({"il2cpp_call_method", "Calls a method on an IL2CPP class/object.",
              obj_schema({{"class", {{"type", "string"}}}, {"method", {{"type", "string"}}}, {"object", {{"type", "string"}}}, {"args", {{"type", "array"}}}}, {"class", "method"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  std::vector<std::string> call_args;
                  if (args.contains("args") && args["args"].is_array()) {
                      for (const auto& a : args["args"]) call_args.push_back(a.is_string() ? a.get<std::string>() : a.dump());
                  }
                  return rt_.il2cpp().call_method(args.value("class", ""), args.value("method", ""), parse_address_arg(args, "object"), call_args);
              }});

    add_tool({"il2cpp_dump", "Dumps IL2CPP metadata at runtime into Dump.cs, per-DLL files, script.json, and ida.py.",
              obj_schema({{"binary_name", {{"type", "string"}}}, {"output_folder", {{"type", "string"}}}, {"gen_script", {{"type", "boolean"}}}}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  il2cpp::Il2CppDumpOptions opts;
                  opts.binary_name = args.value("binary_name", rt_.config().il2cpp_binary_name);
                  opts.output_folder = args.value("output_folder", "");
                  opts.gen_script = args.value("gen_script", rt_.config().il2cpp_gen_script);
                  auto r = rt_.il2cpp().dump(opts);
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({
                      {"dump_cs_path", r.value().dump_cs_path},
                      {"assembly_dir", r.value().assembly_dir},
                      {"script_json_path", r.value().script_json_path},
                      {"ida_py_path", r.value().ida_py_path},
                      {"classes", r.value().class_count},
                      {"fields", r.value().field_count},
                      {"methods", r.value().method_count},
                      {"resource_uri", "memforge://il2cpp/dump"}
                  });
              }});

    add_tool({"il2cpp_search_dump", "Searches classes, fields, and methods in the IL2CPP dump.",
              obj_schema({{"query", {{"type", "string"}}}}, {"query"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  return rt_.il2cpp().search_dump(args.value("query", ""));
              }});

    add_tool({"il2cpp_dump_to_offset", "Maps a dumped class + field name to its struct offset and module.",
              obj_schema({{"class", {{"type", "string"}}}, {"field", {{"type", "string"}}}}, {"class", "field"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  return rt_.il2cpp().dump_to_offset(args.value("class", ""), args.value("field", ""));
              }});

    // ==================== Smart IL2CPP Analysis Tools (4a-plus) ====================
    add_tool({"read_all_fields", "Reads all fields (including inherited) of an IL2CPP object with analysisHints and declaringClass grouping.",
              obj_schema({{"class", {{"type", "string"}}}, {"object", {{"type", "string"}}}, {"include_getters", {{"type", "boolean"}}}}, {"class", "object"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  return rt_.il2cpp().read_all_fields(args.value("class", ""), parse_address_arg(args, "object"), args.value("include_getters", true), true);
              }});

    add_tool({"scan_classes_by_field_type", "Finds every IL2CPP class holding a field of the specified type.",
              obj_schema({{"type", {{"type", "string"}}}}, {"type"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.il2cpp().scan_classes_by_field_type(args.value("type", ""));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({{"classes", r.value()}});
              }});

    add_tool({"scan_classes_by_method_shape", "Finds IL2CPP classes containing methods matching return type, prefix, and arity.",
              obj_schema({{"return_type", {{"type", "string"}}}, {"prefix", {{"type", "string"}}}, {"param_count", {{"type", "integer"}}}}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  return rt_.il2cpp().scan_classes_by_method_shape(args.value("return_type", ""), args.value("prefix", ""), args.value("param_count", -1));
              }});

    add_tool({"scan_classes_by_base", "Finds all IL2CPP classes inheriting from baseType (e.g. MonoBehaviour, ScriptableObject).",
              obj_schema({{"baseType", {{"type", "string"}}}}, {"baseType"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.il2cpp().scan_classes_by_base(args.value("baseType", ""));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({{"classes", r.value()}});
              }});

    add_tool({"scan_classes_by_interface", "Finds all IL2CPP classes implementing an interface (e.g. ISaveable, ICurrencyHolder).",
              obj_schema({{"name", {{"type", "string"}}}}, {"name"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.il2cpp().scan_classes_by_interface(args.value("name", ""));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({{"classes", r.value()}});
              }});

    add_tool({"find_singletons", "Finds live non-null static singleton instances (Instance/_instance/s_instance).",
              obj_schema(), false, [this](const nlohmann::json&) -> Result<nlohmann::json> {
                  return rt_.il2cpp().find_singletons();
              }});

    add_tool({"sample_field", "Samples an IL2CPP field N times to determine whether it is live/changing.",
              obj_schema({{"class", {{"type", "string"}}}, {"field", {{"type", "string"}}}, {"object", {{"type", "string"}}}, {"n", {{"type", "integer"}}}, {"sleep_ms", {{"type", "integer"}}}}, {"class", "field"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  return rt_.il2cpp().sample_field(args.value("class", ""), args.value("field", ""), parse_address_arg(args, "object"), args.value("n", 5), args.value("sleep_ms", 20));
              }});

    add_tool({"scene_roots", "Lists root GameObjects of the active Unity scene.",
              obj_schema(), false, [this](const nlohmann::json&) -> Result<nlohmann::json> {
                  return rt_.il2cpp().scene_roots();
              }});

    add_tool({"find_ui_text", "Searches live UnityEngine.UI.Text and TMP_Text components to verify visible HUD updates.",
              obj_schema({{"substring", {{"type", "string"}}}}, {"substring"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  return rt_.il2cpp().find_ui_text(args.value("substring", ""));
              }});

    add_tool({"class_hierarchy", "Returns complete inheritance hierarchy with field/method counts and interfaces.",
              obj_schema({{"class", {{"type", "string"}}}}, {"class"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  return rt_.il2cpp().class_hierarchy(args.value("class", ""));
              }});

    add_tool({"playerprefs_get", "Reads a UnityEngine.PlayerPrefs key.",
              obj_schema({{"key", {{"type", "string"}}}}, {"key"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.il2cpp().playerprefs_get(args.value("key", ""));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({{"key", args.value("key", "")}, {"value", r.value()}});
              }});

    add_tool({"playerprefs_set", "Writes a UnityEngine.PlayerPrefs key.",
              obj_schema({{"key", {{"type", "string"}}}, {"value", {{"type", "string"}}}}, {"key", "value"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.il2cpp().playerprefs_set(args.value("key", ""), args.value("value", ""));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({{"saved", true}});
              }});

    // ==================== Lua 5.4 Scripting Tools (3c) ====================
    add_tool({"lua_api_docs", "Returns the complete MemForge Lua 5.4 API documentation. Call this before writing Lua scripts.",
              obj_schema(), false, [this](const nlohmann::json&) -> Result<nlohmann::json> {
                  return Result<nlohmann::json>::ok({{"docs", rt_.lua().api_docs()}});
              }});

    add_tool({"lua_script_save", "Saves a versioned Lua script for the current app.",
              obj_schema({{"name", {{"type", "string"}}}, {"code", {{"type", "string"}}}}, {"name", "code"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.lua().save_script(args.value("name", ""), args.value("code", ""));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({{"name", r.value().name}, {"version", r.value().version}, {"path", r.value().path}});
              }});

    add_tool({"lua_script_list", "Lists saved Lua scripts for the current app.", obj_schema(), false,
              [this](const nlohmann::json&) -> Result<nlohmann::json> {
                  nlohmann::json arr = nlohmann::json::array();
                  for (const auto& s : rt_.lua().list_scripts()) arr.push_back({{"name", s.name}, {"path", s.path}});
                  return Result<nlohmann::json>::ok({{"scripts", std::move(arr)}});
              }});

    add_tool({"lua_script_get", "Reads the source code of a saved Lua script.",
              obj_schema({{"name", {{"type", "string"}}}}, {"name"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.lua().get_script(args.value("name", ""));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({{"name", args.value("name", "")}, {"code", r.value()}});
              }});

    add_tool({"lua_script_delete", "Deletes a saved Lua script.",
              obj_schema({{"name", {{"type", "string"}}}}, {"name"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.lua().delete_script(args.value("name", ""));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({{"deleted", true}});
              }});

    add_tool({"lua_run", "Runs inline Lua code or a saved script in an isolated worker thread and returns run_id.",
              obj_schema({{"code", {{"type", "string"}}}, {"name", {{"type", "string"}}}, {"args", {{"type", "object"}}}, {"timeout_ms", {{"type", "integer"}}}}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  nlohmann::json script_args = args.contains("args") ? args["args"] : nlohmann::json::object();
                  uint32_t timeout = args.value("timeout_ms", 30000);
                  Result<std::string> r = args.contains("code")
                                              ? rt_.lua().run_code(args["code"].get<std::string>(), args.value("name", "<inline>"), script_args, timeout)
                                              : rt_.lua().run_saved(args.value("name", ""), script_args, timeout);
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({{"run_id", r.value()}});
              }});

    add_tool({"lua_status", "Checks state and line-numbered error details of a Lua run_id.",
              obj_schema({{"run_id", {{"type", "string"}}}}, {"run_id"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.lua().status(args.value("run_id", ""));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  const auto& st = r.value();
                  return Result<nlohmann::json>::ok({
                      {"run_id", st.run_id}, {"script", st.script_name}, {"state", st.state},
                      {"error", st.error_message}, {"error_line", st.error_line},
                      {"started_ms", st.started_ms}, {"finished_ms", st.finished_ms}
                  });
              }});

    add_tool({"lua_logs", "Returns incremental log entries for a Lua run_id.",
              obj_schema({{"run_id", {{"type", "string"}}}, {"since", {{"type", "integer"}}}}, {"run_id"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.lua().logs(args.value("run_id", ""), args.value("since", uint64_t{0}));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  nlohmann::json arr = nlohmann::json::array();
                  for (const auto& l : r.value()) {
                      arr.push_back({{"seq", l.seq}, {"level", l.level}, {"message", l.message}});
                  }
                  return Result<nlohmann::json>::ok({{"logs", std::move(arr)}});
              }});

    add_tool({"lua_stop", "Cancels a running Lua script thread.",
              obj_schema({{"run_id", {{"type", "string"}}}}, {"run_id"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.lua().stop(args.value("run_id", ""));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({{"stopped", true}});
              }});

    add_tool({"lua_eval", "Evaluates a single Lua expression synchronously and returns its JSON result.",
              obj_schema({{"expr", {{"type", "string"}}}}, {"expr"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  return rt_.lua().eval(args.value("expr", ""));
              }});

    // ==================== Engine Adapter Tools (3g) ====================
    add_tool({"engine_detect", "Detects the active game engine (Unity, Unreal, Cocos2d-x, Godot, Flutter, Native, Generic).",
              obj_schema(), false, [this](const nlohmann::json&) -> Result<nlohmann::json> {
                  auto d = rt_.engines().detect_engine();
                  return Result<nlohmann::json>::ok({
                      {"kind", engines::engine_kind_to_string(d.kind)},
                      {"name", d.name}, {"confidence", d.confidence},
                      {"artifact", d.matched_artifact}, {"capabilities", d.capabilities}
                  });
              }});

    add_tool({"engine_list_types", "Lists types exposed by the active engine adapter.",
              obj_schema({{"filter", {{"type", "string"}}}}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  return rt_.engines().active_adapter().list_types(args.value("filter", ""));
              }});

    add_tool({"engine_find_field", "Finds field metadata on a type via the active engine adapter.",
              obj_schema({{"type", {{"type", "string"}}}, {"field", {{"type", "string"}}}}, {"type", "field"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  return rt_.engines().active_adapter().find_field(args.value("type", ""), args.value("field", ""));
              }});

    add_tool({"engine_set_field", "Sets a field on an engine object via the active engine adapter.",
              obj_schema({{"type", {{"type", "string"}}}, {"field", {{"type", "string"}}}, {"value", {{"type", "string"}}}, {"object", {{"type", "string"}}}}, {"type", "field", "value"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.engines().active_adapter().set_field(args.value("type", ""), args.value("field", ""), args.value("value", ""), parse_address_arg(args, "object"));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({{"updated", true}});
              }});

    add_tool({"engine_find_objects", "Finds live objects of a type via the active engine adapter.",
              obj_schema({{"type", {{"type", "string"}}}}, {"type"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  return rt_.engines().active_adapter().find_objects(args.value("type", ""));
              }});

    add_tool({"engine_call_method", "Calls a method via the active engine adapter.",
              obj_schema({{"type", {{"type", "string"}}}, {"method", {{"type", "string"}}}, {"object", {{"type", "string"}}}, {"args", {{"type", "array"}}}}, {"type", "method"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  std::vector<std::string> a;
                  if (args.contains("args") && args["args"].is_array()) {
                      for (const auto& x : args["args"]) a.push_back(x.is_string() ? x.get<std::string>() : x.dump());
                  }
                  return rt_.engines().active_adapter().call_method(args.value("type", ""), args.value("method", ""), parse_address_arg(args, "object"), a);
              }});

    // ==================== Advanced Mod-Menu Builder & Validation Tools (4b) ====================
    add_tool({"menu_suggest_cheats", "Analyzes IL2CPP dump and live memory to propose high-confidence cheats (Gold, HP, Ammo, Timer, God Mode).",
              obj_schema(), false, [this](const nlohmann::json&) -> Result<nlohmann::json> {
                  nlohmann::json suggestions = nlohmann::json::array();
                  if (rt_.il2cpp().is_available()) {
                      auto cls_res = rt_.il2cpp().list_classes("");
                      if (cls_res) {
                          for (const auto& c : cls_res.value()) {
                              if (il2cpp::Il2CppManager::is_protected_runtime_class(c.full_name)) continue;
                              for (const auto& f : c.fields) {
                                  auto hints = il2cpp::Il2CppManager::infer_analysis_hints(f.name, f.type_name);
                                  if (!hints.empty()) {
                                      suggestions.push_back({
                                          {"class", c.full_name}, {"field", f.name}, {"type", f.type_name},
                                          {"offset", f.offset}, {"category", hints.front()}, {"hints", hints},
                                          {"confidence", 0.88}
                                      });
                                  }
                              }
                          }
                      }
                  }
                  return Result<nlohmann::json>::ok({{"count", suggestions.size()}, {"suggestions", std::move(suggestions)}});
              }});

    add_tool({"find_value_by_description", "Guided semantic scan combining value search with struct classification.",
              obj_schema({{"description", {{"type", "string"}}}, {"current", {{"type", "string"}}}, {"type", {{"type", "string"}}}}, {"description", "current"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  scanner::ScanQuery q;
                  q.type = value_type_from_string(args.value("type", "int32")).value_or(ValueType::Int32);
                  q.mode = scanner::ScanMode::Exact;
                  auto enc = scanner::MemoryScanner::encode_value(q.type, args.value("current", ""));
                  if (!enc) return Result<nlohmann::json>::err(enc.error());
                  q.value_bytes = std::move(enc.value());
                  auto cnt = rt_.scanner().first_scan(q);
                  if (!cnt) return Result<nlohmann::json>::err(cnt.error());
                  nlohmann::json candidates = nlohmann::json::array();
                  for (const auto& h : rt_.scanner().get_results(0, 15)) {
                      auto mo = rt_.offsets().offset_from_address(h.address);
                      auto vc = rt_.disasm().classify_value(h.address);
                      candidates.push_back({
                          {"address", hex_address(h.address)},
                          {"module", mo ? mo->module_name : ""},
                          {"offset", mo ? mo->offset : 0},
                          {"category", vc ? vc->semantic_category : "generic"},
                          {"confidence", vc ? vc->confidence : 0.5}
                      });
                  }
                  return Result<nlohmann::json>::ok({{"description", args.value("description", "")}, {"total_hits", cnt.value()}, {"candidates", std::move(candidates)}});
              }});

    add_tool({"find_by_display", "Matches visible screen text (via OCR/UI text) to candidate memory addresses.",
              obj_schema({{"screen_text", {{"type", "string"}}}}, {"screen_text"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  std::string text = args.value("screen_text", "");
                  nlohmann::json ui_matches = nlohmann::json::array();
                  if (rt_.il2cpp().is_available()) {
                      auto ui = rt_.il2cpp().find_ui_text(text);
                      if (ui) ui_matches = ui.value();
                  }
                  // Extract numeric digits from screen_text to scan memory
                  std::string digits;
                  for (char c : text) if (std::isdigit(static_cast<unsigned char>(c)) || c == '.') digits.push_back(c);
                  nlohmann::json mem_hits = nlohmann::json::array();
                  if (!digits.empty()) {
                      scanner::ScanQuery q;
                      q.type = (digits.find('.') != std::string::npos) ? ValueType::Float32 : ValueType::Int32;
                      q.mode = scanner::ScanMode::Exact;
                      auto enc = scanner::MemoryScanner::encode_value(q.type, digits);
                      if (enc) {
                          q.value_bytes = std::move(enc.value());
                          if (rt_.scanner().first_scan(q)) {
                              for (const auto& h : rt_.scanner().get_results(0, 15)) {
                                  mem_hits.push_back(hex_address(h.address));
                              }
                          }
                      }
                  }
                  return Result<nlohmann::json>::ok({{"screen_text", text}, {"extracted_number", digits}, {"ui_matches", ui_matches}, {"memory_candidates", mem_hits}});
              }});

    add_tool({"what_changed", "Diffs the two most recent snapshots to reveal addresses changed by a user action.",
              obj_schema({{"before", {{"type", "string"}}}, {"after", {{"type", "string"}}}, {"action", {{"type", "string"}}}}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  std::string b = args.value("before", "");
                  std::string a = args.value("after", "");
                  if (b.empty() || a.empty()) {
                      auto list = rt_.memory().list_snapshots();
                      if (list.size() < 2) {
                          return Result<nlohmann::json>::err("NEED_TWO_SNAPSHOTS", "Need at least 2 snapshots",
                                                             "Call snapshot_create before and after the in-game action");
                      }
                      b = list[list.size() - 2];
                      a = list[list.size() - 1];
                  }
                  auto d = rt_.memory().diff_snapshots(b, a, 4, 200);
                  if (!d) return Result<nlohmann::json>::err(d.error());
                  nlohmann::json arr = nlohmann::json::array();
                  for (const auto& e : d.value()) {
                      arr.push_back({{"address", hex_address(e.address)}, {"before", bytes_to_hex(e.before)}, {"after", bytes_to_hex(e.after)}});
                  }
                  return Result<nlohmann::json>::ok({{"action", args.value("action", "")}, {"changed_count", arr.size()}, {"changes", std::move(arr)}});
              }});

    add_tool({"classify_value", "Guesses semantic role (currency, percentage, flag, coordinate, pointer) of an address.",
              obj_schema({{"address", {{"type", "string"}}}}, {"address"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.disasm().classify_value(parse_address_arg(args, "address"));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({
                      {"address", hex_address(r.value().address)}, {"type", value_type_to_string(r.value().likely_type)},
                      {"category", r.value().semantic_category}, {"value", r.value().formatted_value},
                      {"confidence", r.value().confidence}, {"rationale", r.value().rationale}
                  });
              }});

    add_tool({"find_related", "Finds neighboring struct fields around an address.",
              obj_schema({{"address", {{"type", "string"}}}}, {"address"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto r = rt_.disasm().find_related(parse_address_arg(args, "address"));
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  nlohmann::json arr = nlohmann::json::array();
                  for (const auto& f : r.value()) {
                      arr.push_back({{"offset", f.offset}, {"address", hex_address(f.address)},
                                     {"type", value_type_to_string(f.guessed_type)}, {"value", f.formatted_value}, {"hint", f.semantic_hint}});
                  }
                  return Result<nlohmann::json>::ok({{"related_fields", std::move(arr)}});
              }});

    add_tool({"cheat_create", "Creates a complete cheat entry (offset, write method, toggle/slider/freeze) from spec.",
              obj_schema({{"id", {{"type", "string"}}}, {"label", {{"type", "string"}}}, {"kind", {{"type", "string"}}},
                          {"module", {{"type", "string"}}}, {"offset", {{"type", "integer"}}}, {"type", {{"type", "string"}}},
                          {"value_on", {{"type", "string"}}}, {"value_off", {{"type", "string"}}}, {"category", {{"type", "string"}}},
                          {"aob_signature", {{"type", "string"}}}, {"min", {{"type", "number"}}}, {"max", {{"type", "number"}}}}, {"id", "label"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  offsets::CheatTableEntry e;
                  e.id = args.value("id", "");
                  e.label = args.value("label", "");
                  e.category = args.value("category", "General");
                  e.kind = args.value("kind", "freeze");
                  e.module_name = args.value("module", "");
                  e.offset = args.value("offset", Offset{0});
                  e.value_type = value_type_from_string(args.value("type", "int32")).value_or(ValueType::Int32);
                  e.value_on = args.value("value_on", "");
                  e.value_off = args.value("value_off", "");
                  e.aob_signature = args.value("aob_signature", "");
                  e.slider_min = args.value("min", 0.0);
                  e.slider_max = args.value("max", 100.0);
                  if (args.contains("write_method")) {
                      if (auto wm = write_method_from_string(args["write_method"].get<std::string>())) {
                          rt_.memory().set_write_method(*wm);
                      }
                  }
                  rt_.offsets().upsert_entry(e);
                  return Result<nlohmann::json>::ok({{"created", true}, {"id", e.id}, {"label", e.label}});
              }});

    add_tool({"cheat_safe_check", "Runs pre-flight crash risk checks on a cheat or target address.",
              obj_schema({{"id", {{"type", "string"}}}, {"address", {{"type", "string"}}}, {"is_code_patch", {{"type", "boolean"}}}}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  Address addr = parse_address_arg(args, "address");
                  bool is_code = args.value("is_code_patch", false);
                  Size sz = 4;
                  if (addr == 0 && args.contains("id")) {
                      auto e = rt_.offsets().get_entry(args["id"].get<std::string>());
                      if (!e) return Result<nlohmann::json>::err("CHEAT_NOT_FOUND", "Cheat ID not found");
                      auto ar = rt_.offsets().address_from_offset(e->module_name, e->offset);
                      if (ar) addr = ar.value();
                      is_code = (e->kind == "toggle_patch");
                  }
                  auto rep = rt_.patcher().safe_check(addr, sz, is_code);
                  return Result<nlohmann::json>::ok({
                      {"safe", rep.safe}, {"risk_level", rep.risk_level},
                      {"warnings", rep.warnings}, {"recommendations", rep.recommendations}
                  });
              }});

    add_tool({"value_range_probe", "Safely tests slider min/max bounds on an address and restores original value.",
              obj_schema({{"address", {{"type", "string"}}}, {"type", {{"type", "string"}}}}, {"address"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto vt = value_type_from_string(args.value("type", "int32")).value_or(ValueType::Int32);
                  auto r = rt_.scanner().value_range_probe(parse_address_arg(args, "address"), vt);
                  if (!r) return Result<nlohmann::json>::err(r.error());
                  return Result<nlohmann::json>::ok({
                      {"address", hex_address(r.value().address)}, {"original", r.value().original_value},
                      {"safe_min", r.value().safe_min}, {"safe_max", r.value().safe_max},
                      {"restored_ok", r.value().restored_ok}, {"notes", r.value().notes}
                  });
              }});

    add_tool({"cheat_test", "Applies a cheat entry and verifies memory readback (and screenshot if available).",
              obj_schema({{"id", {{"type", "string"}}}}, {"id"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  std::string id = args.value("id", "");
                  auto e = rt_.offsets().get_entry(id);
                  if (!e) return Result<nlohmann::json>::err("CHEAT_NOT_FOUND", "Cheat '" + id + "' not found");
                  auto addr_res = rt_.offsets().address_from_offset(e->module_name, e->offset);
                  if (!addr_res) return Result<nlohmann::json>::err(addr_res.error());
                  Address addr = addr_res.value();
                  if (!e->pointer_offsets.empty()) {
                      auto ch = rt_.offsets().resolve_chain(addr, e->pointer_offsets);
                      if (!ch) return Result<nlohmann::json>::err(ch.error());
                      addr = ch.value();
                  }
                  auto enc = (e->kind == "toggle_patch")
                                 ? hex_to_bytes(e->value_on)
                                 : scanner::MemoryScanner::encode_value(e->value_type, e->value_on);
                  if (!enc) return Result<nlohmann::json>::err(enc.error());
                  auto wr = rt_.memory().write_bytes(addr, enc.value(), "cheat_test:" + id, true);
                  if (!wr) return Result<nlohmann::json>::err(wr.error());
                  auto verify = rt_.memory().read_bytes(addr, enc.value().size());
                  bool matched = verify && (verify.value() == enc.value());
                  return Result<nlohmann::json>::ok({
                      {"id", id}, {"address", hex_address(addr)}, {"applied", true},
                      {"verified_readback", matched},
                      {"screenshot_available", !rt_.capture_screenshot_base64().empty()}
                  });
              }});

    add_tool({"menu_build", "Builds/replaces the declarative Mod-Menu from a full JSON spec.",
              obj_schema({{"spec", {{"type", "object"}}}}, {"spec"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto tbl = rt_.offsets().from_json(args["spec"]);
                  if (!tbl) return Result<nlohmann::json>::err(tbl.error());
                  rt_.offsets().active_table() = std::move(tbl.value());
                  return Result<nlohmann::json>::ok({{"built", true}, {"entries", rt_.offsets().active_table().entries.size()}});
              }});

    add_tool({"menu_add_toggle", "Adds a toggle patch entry to the Mod-Menu.",
              obj_schema({{"label", {{"type", "string"}}}, {"module", {{"type", "string"}}}, {"offset", {{"type", "integer"}}},
                          {"bytes_on", {{"type", "string"}}}, {"bytes_off", {{"type", "string"}}}}, {"label", "module", "offset", "bytes_on"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  offsets::CheatTableEntry e;
                  e.id = "toggle_" + args.value("label", "item");
                  e.label = args.value("label", "");
                  e.kind = "toggle_patch";
                  e.module_name = args.value("module", "");
                  e.offset = args.value("offset", Offset{0});
                  e.value_on = args.value("bytes_on", "");
                  e.value_off = args.value("bytes_off", "");
                  rt_.offsets().upsert_entry(e);
                  return Result<nlohmann::json>::ok({{"added", true}, {"id", e.id}});
              }});

    add_tool({"menu_add_slider", "Adds a numeric value/freeze slider entry to the Mod-Menu.",
              obj_schema({{"label", {{"type", "string"}}}, {"address", {{"type", "string"}}}, {"type", {{"type", "string"}}},
                          {"min", {{"type", "number"}}}, {"max", {{"type", "number"}}}}, {"label", "min", "max"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  offsets::CheatTableEntry e;
                  e.id = "slider_" + args.value("label", "item");
                  e.label = args.value("label", "");
                  e.kind = "slider";
                  e.value_type = value_type_from_string(args.value("type", "int32")).value_or(ValueType::Int32);
                  e.slider_min = args.value("min", 0.0);
                  e.slider_max = args.value("max", 100.0);
                  Address addr = parse_address_arg(args, "address");
                  if (auto mo = rt_.offsets().offset_from_address(addr)) {
                      e.module_name = mo->module_name;
                      e.offset = mo->offset;
                  }
                  rt_.offsets().upsert_entry(e);
                  return Result<nlohmann::json>::ok({{"added", true}, {"id", e.id}});
              }});

    add_tool({"menu_add_button", "Adds a Lua action button to the Mod-Menu.",
              obj_schema({{"label", {{"type", "string"}}}, {"lua", {{"type", "string"}}}}, {"label", "lua"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  offsets::CheatTableEntry e;
                  e.id = "btn_" + args.value("label", "action");
                  e.label = args.value("label", "");
                  e.kind = "lua_button";
                  e.lua_code = args.value("lua", "");
                  rt_.offsets().upsert_entry(e);
                  return Result<nlohmann::json>::ok({{"added", true}, {"id", e.id}});
              }});

    add_tool({"menu_export", "Exports the current Mod-Menu & Cheat Table as JSON.", obj_schema(), false,
              [this](const nlohmann::json&) -> Result<nlohmann::json> {
                  return Result<nlohmann::json>::ok(rt_.offsets().to_json(rt_.offsets().active_table()));
              }});

    add_tool({"menu_import", "Imports a Mod-Menu JSON specification.",
              obj_schema({{"spec", {{"type", "object"}}}}, {"spec"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto tbl = rt_.offsets().from_json(args["spec"]);
                  if (!tbl) return Result<nlohmann::json>::err(tbl.error());
                  rt_.offsets().active_table() = std::move(tbl.value());
                  return Result<nlohmann::json>::ok({{"imported", true}, {"entries", rt_.offsets().active_table().entries.size()}});
              }});

    add_tool({"menu_validate", "Validates all Mod-Menu entries against live memory (dead offsets, broken chains, duplicates).",
              obj_schema(), false, [this](const nlohmann::json&) -> Result<nlohmann::json> {
                  return Result<nlohmann::json>::ok(rt_.offsets().validate_menu());
              }});

    add_tool({"menu_preview", "Returns current layout structure and optional PNG screenshot of the Mod-Menu.",
              obj_schema(), false, [this](const nlohmann::json&) -> Result<nlohmann::json> {
                  return Result<nlohmann::json>::ok({
                      {"menu", rt_.offsets().to_json(rt_.offsets().active_table())},
                      {"screenshot_png_base64", rt_.capture_screenshot_base64()}
                  });
              }});

    add_tool({"cheat_group", "Groups cheat entry IDs under a named category (e.g. Player, Weapons, World).",
              obj_schema({{"name", {{"type", "string"}}}, {"ids", {{"type", "array"}}}}, {"name", "ids"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  rt_.offsets().group_cheats(args.value("name", "General"), args["ids"].get<std::vector<std::string>>());
                  return Result<nlohmann::json>::ok({{"grouped", true}});
              }});

    add_tool({"menu_reorder", "Reorders Mod-Menu entries by ID array.",
              obj_schema({{"order", {{"type", "array"}}}}, {"order"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  rt_.offsets().reorder_entries(args["order"].get<std::vector<std::string>>());
                  return Result<nlohmann::json>::ok({{"reordered", true}});
              }});

    add_tool({"menu_set_theme", "Configures Mod-Menu visual theme, accent color, position, and opacity.",
              obj_schema({{"name", {{"type", "string"}}}, {"accent_hex", {{"type", "string"}}}, {"position", {{"type", "string"}}}, {"opacity", {{"type", "number"}}}}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  offsets::ModMenuTheme th = rt_.offsets().active_table().theme;
                  if (args.contains("name")) th.name = args["name"].get<std::string>();
                  if (args.contains("accent_hex")) th.accent_hex = args["accent_hex"].get<std::string>();
                  if (args.contains("position")) th.position = args["position"].get<std::string>();
                  if (args.contains("opacity")) th.opacity = args["opacity"].get<double>();
                  rt_.offsets().set_theme(th);
                  return Result<nlohmann::json>::ok({{"theme", th.name}, {"accent_hex", th.accent_hex}, {"position", th.position}});
              }});

    add_tool({"menu_set_hotkey", "Assigns a touch gesture hotkey to a cheat ID.",
              obj_schema({{"cheat_id", {{"type", "string"}}}, {"gesture", {{"type", "string"}}}}, {"cheat_id", "gesture"}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  bool ok = rt_.offsets().set_hotkey(args.value("cheat_id", ""), args.value("gesture", ""));
                  if (!ok) return Result<nlohmann::json>::err("CHEAT_NOT_FOUND", "Cheat ID not found");
                  return Result<nlohmann::json>::ok({{"assigned", true}});
              }});

    add_tool({"menu_diff", "Computes entry-level differences between two Mod-Menu JSON versions.",
              obj_schema({{"version_a", {{"type", "object"}}}, {"version_b", {{"type", "object"}}}}, {"version_a", "version_b"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto a = rt_.offsets().from_json(args["version_a"]);
                  auto b = rt_.offsets().from_json(args["version_b"]);
                  if (!a) return Result<nlohmann::json>::err(a.error());
                  if (!b) return Result<nlohmann::json>::err(b.error());
                  auto diffs = rt_.offsets().diff_tables(a.value(), b.value());
                  nlohmann::json arr = nlohmann::json::array();
                  for (const auto& d : diffs) arr.push_back({{"id", d.id}, {"change", d.change}, {"detail", d.detail}});
                  return Result<nlohmann::json>::ok({{"count", arr.size()}, {"diffs", std::move(arr)}});
              }});

    add_tool({"offset_health_check", "Verifies all offsets against current app version and auto-updates broken offsets via AOB signatures.",
              obj_schema({{"app_version", {{"type", "string"}}}}), true,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  auto rep = rt_.offsets().offset_health_check(args.value("app_version", rt_.config().app_version));
                  nlohmann::json arr = nlohmann::json::array();
                  for (const auto& i : rep) {
                      arr.push_back({
                          {"id", i.id}, {"label", i.label}, {"valid", i.valid},
                          {"auto_updated", i.auto_updated}, {"old_offset", i.old_offset},
                          {"new_offset", i.new_offset}, {"detail", i.detail}
                      });
                  }
                  return Result<nlohmann::json>::ok({{"report", std::move(arr)}});
              }});

    add_tool({"menu_package", "Bundles Mod-Menu, AOB signatures, and Offset Logbook into a single shareable JSON package.",
              obj_schema({{"id", {{"type", "string"}}}}, {"id"}), false,
              [this](const nlohmann::json& args) -> Result<nlohmann::json> {
                  return Result<nlohmann::json>::ok(rt_.offsets().package_menu(args.value("id", "memforge_pkg")));
              }});
}

} // namespace memforge::mcp
