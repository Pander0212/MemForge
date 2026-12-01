#include "core/common/debug_trace.hpp"
#include "core/mem/host_memory_backend.hpp"
#include "core/memforge_runtime.hpp"
#include "core/il2cpp/il2cpp_thread_scope.hpp"
#include "mcp/mcp_server.hpp"
#include "tests/dummy_app/host/dummy_game.hpp"

#include <atomic>
#include <chrono>
#include <cmath>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <csignal>
#include <unistd.h>
#endif

#if defined(_MSC_VER)
#define MEMFORGE_NOINLINE __declspec(noinline)
#else
#define MEMFORGE_NOINLINE __attribute__((noinline))
#endif

namespace {

int g_passed = 0;
int g_failed = 0;

#define EXPECT_TRUE(cond) do { \
    if (!(cond)) { \
        std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__ << " EXPECT_TRUE(" #cond ")\n"; \
        ++g_failed; \
    } else { ++g_passed; } \
} while(0)

#define EXPECT_EQ(a, b) do { \
    auto _a = (a); auto _b = (b); \
    if (!(_a == _b)) { \
        std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__ << " EXPECT_EQ(" #a ", " #b ") got " << _a << " vs " << _b << "\n"; \
        ++g_failed; \
    } else { ++g_passed; } \
} while(0)

using namespace memforge;

struct TestFixture {
    dummy::DummyGame game;
    std::shared_ptr<mem::HostMemoryBackend> backend;
    std::unique_ptr<MemForgeRuntime> rt;
    std::filesystem::path tmp_dir;

    // Static global slot inside a simulated module for pointer-chain testing
    struct StaticGlobals {
        dummy::GameWorld* world_ptr = nullptr;
        uint8_t padding[64]{};
    } static_globals;

    TestFixture() {
        tmp_dir = std::filesystem::temp_directory_path() / "memforge_test_data";
        std::error_code ec;
        std::filesystem::remove_all(tmp_dir, ec);
        std::filesystem::create_directories(tmp_dir, ec);

        static_globals.world_ptr = game.world();

        backend = std::make_shared<mem::HostMemoryBackend>();
        backend->register_region(MemoryRegion{
            reinterpret_cast<Address>(&static_globals), sizeof(static_globals),
            PROT_READ_FLAG | PROT_WRITE_FLAG, PROT_READ_FLAG | PROT_WRITE_FLAG, "DummyData"});
        backend->register_region(MemoryRegion{
            reinterpret_cast<Address>(game.world()), sizeof(dummy::GameWorld),
            PROT_READ_FLAG | PROT_WRITE_FLAG, PROT_READ_FLAG | PROT_WRITE_FLAG, "GameWorld"});
        backend->register_region(MemoryRegion{
            reinterpret_cast<Address>(game.world()->player_mgr), sizeof(dummy::PlayerManager),
            PROT_READ_FLAG | PROT_WRITE_FLAG, PROT_READ_FLAG | PROT_WRITE_FLAG, "PlayerManager"});
        backend->register_region(MemoryRegion{
            reinterpret_cast<Address>(game.stats()), sizeof(dummy::PlayerStats),
            PROT_READ_FLAG | PROT_WRITE_FLAG, PROT_READ_FLAG | PROT_WRITE_FLAG, "PlayerStats"});
        backend->register_region(MemoryRegion{
            reinterpret_cast<Address>(game.code_buffer()), game.code_buffer_size(),
            PROT_READ_FLAG | PROT_EXEC_FLAG, PROT_READ_FLAG | PROT_WRITE_FLAG | PROT_EXEC_FLAG, "DummyCode"});

        backend->register_module(ModuleInfo{
            "DummyCode", "/app/DummyCode",
            reinterpret_cast<Address>(game.code_buffer()), 0, game.code_buffer_size()});
        backend->register_module(ModuleInfo{
            "DummyData", "/app/DummyData",
            reinterpret_cast<Address>(&static_globals), 0, sizeof(static_globals)});
        backend->register_got_slot("_dummy_calc_reward", reinterpret_cast<void**>(game.got_slot()));
        backend->set_vm_protect_observer([this]() { game.detector().on_vm_protect_called(); });
        backend->set_vm_write_observer([this]() { game.detector().on_vm_write_called(); });

        MemForgeConfig cfg;
        cfg.bundle_id = "com.memforge.test";
        cfg.app_version = "1.0.0";
        cfg.storage_root = tmp_dir.string();
        cfg.mcp_port = 0; // ephemeral port for tests

        rt = std::make_unique<MemForgeRuntime>(backend, cfg);
        rt->memory().set_detector_neutralizer([this]() {
            game.detector().neutralize();
            return Result<void>::ok();
        });
    }

    ~TestFixture() {
        rt.reset();
        std::error_code ec;
        std::filesystem::remove_all(tmp_dir, ec);
    }
};

static int32_t hooked_calc_reward(int32_t base) { return base * 100; }
static int32_t hooked_weapon_damage(const void*) { return 9999; }

} // namespace

// External linkage on purpose: with an anonymous-namespace class and no derived types the
// optimizer proves the dynamic type and devirtualizes the call, bypassing the swapped vptr.
namespace memforge_test_support {
struct VmtTestBase {
    virtual int32_t value() const { return 42; }
};
} // namespace memforge_test_support

namespace {

using memforge_test_support::VmtTestBase;

// Object under test is read through a volatile global so its dynamic type is opaque to the compiler.
VmtTestBase* volatile g_vmt_target = nullptr;

MEMFORGE_NOINLINE int32_t invoke_vmt_value() {
    VmtTestBase* p = g_vmt_target;
    return p->value();
}

void test_memory_and_write_methods_a_to_d() {
    std::cout << "-- Running test_memory_and_write_methods_a_to_d...\n";
    TestFixture f;
    Address gold_addr = reinterpret_cast<Address>(&f.game.stats()->gold);
    Address code_addr = reinterpret_cast<Address>(f.game.code_buffer()) + 0x08;

    // 1. Pointer validation & typed read/write on RW data (Method A -> 0 vm_protect calls!)
    EXPECT_TRUE(f.rt->memory().is_valid_pointer(gold_addr, 4));
    EXPECT_TRUE(!f.rt->memory().is_valid_pointer(0x100, 4));
    EXPECT_EQ(f.rt->memory().read<int32_t>(gold_addr).value(), 500);

    f.rt->memory().set_write_method(WriteMethod::MethodA_NoProtect);
    EXPECT_TRUE(f.rt->memory().write<int32_t>(gold_addr, 9999).is_ok());
    EXPECT_EQ(f.game.stats()->gold, 9999);
    EXPECT_EQ(f.game.detector().vm_protect_calls(), 0ULL);

    // Undo restores 500
    EXPECT_TRUE(f.rt->memory().undo_last().is_ok());
    EXPECT_EQ(f.game.stats()->gold, 500);

    // 2. Method A GOT Rebinding on code symbol (vm_protect_calls stays 0!)
    EXPECT_EQ(f.game.invoke_got(5), 10);
    void* orig_fn = nullptr;
    EXPECT_TRUE(f.rt->memory().rebind_symbol("_dummy_calc_reward", reinterpret_cast<void*>(&hooked_calc_reward), &orig_fn).is_ok());
    EXPECT_EQ(f.game.invoke_got(5), 500);
    EXPECT_EQ(f.game.detector().vm_protect_calls(), 0ULL);
    EXPECT_TRUE(f.rt->memory().rebind_symbol("_dummy_calc_reward", orig_fn, nullptr).is_ok());
    EXPECT_EQ(f.game.invoke_got(5), 10);

    // Method A refuses vm_protect on RX code page
    std::vector<uint8_t> nop = {0x1F, 0x20, 0x03, 0xD5};
    EXPECT_TRUE(f.rt->memory().write_bytes(code_addr, nop).is_err());
    EXPECT_EQ(f.game.detector().vm_protect_calls(), 0ULL);

    // 3. Method B (direct symbol): writes to RX code page while vm_protect_calls remains 0!
    f.rt->memory().set_write_method(WriteMethod::MethodB_DirectSymbol);
    EXPECT_TRUE(f.rt->memory().write_bytes(code_addr, nop).is_ok());
    EXPECT_EQ(f.game.detector().vm_protect_calls(), 0ULL);
    EXPECT_TRUE(f.rt->memory().read_bytes(code_addr, 4).value() == nop);
    EXPECT_TRUE(f.rt->memory().undo_last().is_ok());

    // 4. Method C (neutralize detector first): writes cleanly with vm_protect_calls == 0!
    f.game.detector().reset_counters();
    f.game.detector().restore();
    f.rt->memory().set_write_method(WriteMethod::MethodC_NeutralizeDetector);
    EXPECT_TRUE(f.rt->memory().write_bytes(code_addr, nop).is_ok());
    EXPECT_TRUE(f.game.detector().is_neutralized());
    EXPECT_EQ(f.game.detector().vm_protect_calls(), 0ULL);

    // 5. Method D (restore-after-write): writes and immediately restores RX protection (no RWX left behind)
    f.game.detector().restore();
    f.rt->memory().set_write_method(WriteMethod::MethodD_RestoreAfterWrite);
    EXPECT_TRUE(f.rt->memory().write_bytes(code_addr, nop).is_ok());
    auto reg_after = f.rt->memory().query_region(code_addr);
    EXPECT_TRUE(reg_after.has_value() && !reg_after->is_writable() && reg_after->is_executable());
    EXPECT_TRUE(f.game.detector().poll_region_check(reg_after->is_writable() && reg_after->is_executable()));

    // 6. Tamper check detection
    auto findings = f.rt->memory().detect_tamper_checks();
    EXPECT_TRUE(!findings.empty() && findings[0].appears_hooked);

    // 7. Watchpoints & Snapshots/Diff
    auto wp_id = f.rt->memory().add_watchpoint(gold_addr, 4, 15);
    auto snap1 = f.rt->memory().create_snapshot("before_earn").value();
    f.game.earn_gold(250);
    f.rt->memory().poll_watchpoints_once();
    auto snap2 = f.rt->memory().create_snapshot("after_earn").value();

    auto wp_events = f.rt->memory().watchpoint_events(wp_id);
    EXPECT_TRUE(!wp_events.empty());
    f.rt->memory().remove_watchpoint(wp_id);

    auto diffs = f.rt->memory().diff_snapshots(snap1, snap2, 4).value();
    bool saw_gold_diff = false;
    for (const auto& d : diffs) if (d.address == gold_addr) saw_gold_diff = true;
    EXPECT_TRUE(saw_gold_diff);
}

void test_scanner_freeze_pointers_and_disk_spill() {
    std::cout << "-- Running test_scanner_freeze_pointers_and_disk_spill...\n";
    TestFixture f;

    // Exact scan -> Next scan (Changed / IncreasedBy)
    scanner::ScanQuery q;
    q.type = ValueType::Int32;
    q.mode = scanner::ScanMode::Exact;
    q.value_bytes = scanner::MemoryScanner::encode_value(ValueType::Int32, "500").value();
    EXPECT_TRUE(f.rt->scanner().first_scan(q).value() >= 1);

    f.game.earn_gold(75);
    scanner::ScanQuery q2;
    q2.type = ValueType::Int32;
    q2.mode = scanner::ScanMode::IncreasedBy;
    q2.value_bytes = scanner::MemoryScanner::encode_value(ValueType::Int32, "75").value();
    auto remaining = f.rt->scanner().next_scan(q2).value();
    EXPECT_EQ(remaining, 1ULL);
    EXPECT_EQ(f.rt->scanner().get_results(0, 5)[0].address, reinterpret_cast<Address>(&f.game.stats()->gold));

    // Group scan (gold=575 + ammo=30 within 64 bytes)
    std::vector<scanner::GroupScanTerm> terms = {
        {ValueType::Int32, scanner::MemoryScanner::encode_value(ValueType::Int32, "575").value(), 0.0},
        {ValueType::Int32, scanner::MemoryScanner::encode_value(ValueType::Int32, "30").value(), 0.0}
    };
    auto g_hits = f.rt->scanner().group_scan(terms, 64).value();
    EXPECT_TRUE(!g_hits.empty());

    // Wildcard AOB scan on DummyCode ("FD 7B ?? A9")
    auto aob = f.rt->scanner().aob_scan("FD 7B ?? A9", true).value();
    EXPECT_EQ(aob.size(), 1ULL);
    EXPECT_EQ(aob[0], reinterpret_cast<Address>(f.game.code_buffer()));

    // Multi-level pointer scan: DummyData+0 -> GameWorld -> PlayerManager -> PlayerStats -> gold
    Address gold_addr = reinterpret_cast<Address>(&f.game.stats()->gold);
    auto chains = f.rt->scanner().pointer_scan(gold_addr, 4, 0x100).value();
    EXPECT_TRUE(!chains.empty());
    bool resolved_chain = false;
    for (const auto& c : chains) {
        offsets::PointerChainSpec spec{c.base_module, c.base_offset, c.offsets};
        auto res = f.rt->offsets().resolve_chain(spec);
        if (res && res.value() == gold_addr) resolved_chain = true;
    }
    EXPECT_TRUE(resolved_chain);

    // Freeze Manager
    auto fid = f.rt->scanner().add_freeze(gold_addr, ValueType::Int32,
                                          scanner::MemoryScanner::encode_value(ValueType::Int32, "7777").value(), 15, "Gold");
    f.rt->scanner().tick_freezes_once();
    EXPECT_EQ(f.game.stats()->gold, 7777);
    f.rt->scanner().remove_freeze(fid);

    // Value Range Probe restores original value
    auto probe = f.rt->scanner().value_range_probe(gold_addr, ValueType::Int32).value();
    EXPECT_TRUE(probe.restored_ok);
    EXPECT_EQ(f.game.stats()->gold, 7777);

    // Disk-spill store test
    scanner::ScanResultStore spill_store(100, f.tmp_dir / "spill_test");
    std::vector<scanner::ScanHit> batch;
    for (size_t i = 0; i < 250; ++i) batch.push_back(scanner::ScanHit{0x10000 + i * 4, {1, 2, 3, 4}});
    spill_store.append_batch(batch);
    EXPECT_TRUE(spill_store.is_spilled_to_disk());
    EXPECT_EQ(spill_store.count(), 250ULL);
    auto page = spill_store.page(200, 10);
    EXPECT_EQ(page.size(), 10ULL);
    EXPECT_EQ(page[0].address, 0x10000 + 200 * 4);
}

void test_hooks_disasm_patcher_and_offsets() {
    std::cout << "-- Running test_hooks_disasm_patcher_and_offsets...\n";
    TestFixture f;

    // C++ VMT Hook swap + restore through non-devirtualized dynamic dispatch
    auto target = std::make_unique<VmtTestBase>();
    g_vmt_target = target.get();
    EXPECT_EQ(invoke_vmt_value(), 42);
    void* orig_vt_fn = nullptr;
    auto vmt_id = f.rt->hooks().hook_vtable(target.get(), 0, reinterpret_cast<void*>(&hooked_weapon_damage), &orig_vt_fn).value();
    EXPECT_EQ(invoke_vmt_value(), 9999);
    EXPECT_TRUE(f.rt->hooks().remove_hook(vmt_id).is_ok());
    EXPECT_EQ(invoke_vmt_value(), 42);
    g_vmt_target = nullptr;

    // Breakpoint hook 6-slot cap
    std::vector<uint64_t> brks;
    for (int i = 0; i < 6; ++i) {
        auto r = f.rt->hooks().hook_breakpoint(0x20000 + i * 4, reinterpret_cast<void*>(&hooked_calc_reward));
        EXPECT_TRUE(r.is_ok());
        brks.push_back(r.value());
    }
    EXPECT_EQ(f.rt->hooks().active_breakpoint_count(), 6ULL);
    EXPECT_TRUE(f.rt->hooks().hook_breakpoint(0x30000, reinterpret_cast<void*>(&hooked_calc_reward)).is_err());
    EXPECT_TRUE(f.rt->hooks().remove_hook(brks[0]).is_ok());
    EXPECT_TRUE(f.rt->hooks().hook_breakpoint(0x30000, reinterpret_cast<void*>(&hooked_calc_reward)).is_ok());

    // SpeedHack multiplier scaling
    EXPECT_TRUE(f.rt->hooks().set_speed_multiplier(2.5).is_ok());
    EXPECT_EQ(f.rt->hooks().scale_elapsed_ns(1000), 1000);
    EXPECT_EQ(f.rt->hooks().scale_elapsed_ns(2000), 3500);

    // Disasm, Assemble, Signature, Code Cave, Struct Analyzer
    Address code_base = reinterpret_cast<Address>(f.game.code_buffer());
    auto insns = f.rt->disasm().disassemble(code_base, 6).value();
    EXPECT_EQ(insns.size(), 6ULL);
    EXPECT_EQ(insns[0].mnemonic, "stp");
    EXPECT_EQ(insns[5].mnemonic, "ret");

    auto assembled = f.rt->disasm().assemble("mov w0, #1; ret").value();
    EXPECT_EQ(assembled.size(), 8ULL);

    auto sig = f.rt->disasm().make_signature(code_base, 16).value();
    EXPECT_TRUE(!sig.empty());

    auto caves = f.rt->disasm().find_code_caves(64);
    EXPECT_TRUE(!caves.empty());
    EXPECT_EQ(caves[0].pattern_kind, "arm64_nop");
    EXPECT_TRUE(caves[0].size >= 128);

    auto struct_fields = f.rt->disasm().analyze_struct(reinterpret_cast<Address>(f.game.stats()), sizeof(dummy::PlayerStats)).value();
    EXPECT_TRUE(struct_fields.size() >= 5);

    // Patcher + AOB Auto-Offset-Update Health Check
    f.rt->memory().set_write_method(WriteMethod::MethodB_DirectSymbol);
    auto patch = f.rt->patcher().create_patch("p1", "Return 1", "DummyCode", 0x08, assembled, sig).value();
    EXPECT_TRUE(f.rt->patcher().set_enabled("p1", true).is_ok());
    EXPECT_TRUE(f.rt->patcher().set_enabled("p1", false).is_ok());

    offsets::CheatTableEntry e;
    e.id = "c_code";
    e.label = "Shifted Code Entry";
    e.kind = "toggle_patch";
    e.module_name = "DummyCode";
    e.offset = 0x100; // Deliberately stale offset!
    e.aob_signature = sig; // Points to offset 0x00!
    f.rt->offsets().upsert_entry(e);

    auto health = f.rt->offsets().offset_health_check("1.0.1");
    EXPECT_EQ(health.size(), 1ULL);
    EXPECT_TRUE(health[0].valid && health[0].auto_updated);
    EXPECT_EQ(health[0].new_offset, 0ULL);

    // CheatTable save/load & Menu Diff & Package
    std::string table_path = (f.tmp_dir / "table.json").string();
    EXPECT_TRUE(f.rt->offsets().save_table_to_file(table_path).is_ok());
    EXPECT_TRUE(f.rt->offsets().load_table_from_file(table_path).is_ok());
    auto pkg = f.rt->offsets().package_menu("pkg_test");
    EXPECT_EQ(pkg["package_id"], "pkg_test");
}

void test_il2cpp_smart_tools_lua_and_engines() {
    std::cout << "-- Running test_il2cpp_smart_tools_lua_and_engines...\n";
    TestFixture f;

    // Before Unity registration -> safely disabled
    EXPECT_TRUE(!f.rt->il2cpp().detect_unity());
    EXPECT_TRUE(f.rt->il2cpp().list_classes().is_err());

    // Populate realistic Unity IL2CPP classes backed by DummyGame's PlayerStats memory
    Address stats_addr = reinterpret_cast<Address>(f.game.stats());
    Address singleton_slot = reinterpret_cast<Address>(&f.game.world()->player_mgr->stats);

    il2cpp::Il2CppClassDesc mb;
    mb.assembly_name = "UnityEngine.CoreModule.dll";
    mb.namespace_name = "UnityEngine";
    mb.name = "MonoBehaviour";
    f.rt->il2cpp().register_class(mb);

    il2cpp::Il2CppClassDesc pc;
    pc.assembly_name = "Assembly-CSharp.dll";
    pc.namespace_name = "Game";
    pc.name = "PlayerController";
    pc.base_class = "UnityEngine.MonoBehaviour";
    pc.interfaces = {"ISaveable", "ICurrencyHolder"};
    pc.fields = {
        {"gold", "Int32", offsetof(dummy::PlayerStats, gold), false, "Game.PlayerController", {}, "", 0},
        {"hp", "Single", offsetof(dummy::PlayerStats, hp), false, "Game.PlayerController", {}, "", 0},
        {"ammo", "Int32", offsetof(dummy::PlayerStats, ammo), false, "Game.PlayerController", {}, "", 0},
        {"_instance", "Game.PlayerController", 0, true, "Game.PlayerController", {}, "", singleton_slot}
    };
    pc.methods = {
        {"GetGold", "Int32", {}, {}, 0x12340, 0, false},
        {"get_MaxHP", "Single", {}, {}, 0x12380, 0, false}
    };
    f.rt->il2cpp().register_class(pc);

    f.rt->il2cpp().register_object({stats_addr, "Game.PlayerController", "PlayerRoot", true, ""});
    f.rt->il2cpp().register_object({0x50000, "TMPro.TMP_Text", "GoldLabel", false, "Gold: 500"});

    // IL2CPP Dump
    il2cpp::Il2CppDumpOptions dopts;
    dopts.gen_script = true;
    auto dump = f.rt->il2cpp().dump(dopts).value();
    EXPECT_TRUE(dump.success && dump.class_count == 2);
    EXPECT_TRUE(std::filesystem::exists(dump.dump_cs_path));
    EXPECT_TRUE(std::filesystem::exists(dump.script_json_path));
    EXPECT_TRUE(std::filesystem::exists(dump.ida_py_path));

    // 4a-plus Smart Analysis Tools
    auto all_fields = f.rt->il2cpp().read_all_fields("Game.PlayerController", stats_addr, true, true).value();
    EXPECT_TRUE(all_fields["fields"].size() >= 3);
    EXPECT_EQ(f.rt->il2cpp().scan_classes_by_base("MonoBehaviour").value().size(), 1ULL);
    EXPECT_EQ(f.rt->il2cpp().scan_classes_by_interface("ICurrencyHolder").value().size(), 1ULL);
    EXPECT_EQ(f.rt->il2cpp().scan_classes_by_field_type("Single").value().size(), 1ULL);
    EXPECT_EQ(f.rt->il2cpp().scan_classes_by_method_shape("Int32", "Get", 0).value().size(), 1ULL);
    EXPECT_EQ(f.rt->il2cpp().find_singletons().value().size(), 1ULL);
    EXPECT_EQ(f.rt->il2cpp().scene_roots().value().size(), 1ULL);
    EXPECT_EQ(f.rt->il2cpp().find_ui_text("Gold").value().size(), 1ULL);
    EXPECT_EQ(f.rt->il2cpp().class_hierarchy("Game.PlayerController").value()["hierarchy"].size(), 2ULL);

    // Protected runtime class guard
    EXPECT_TRUE(f.rt->il2cpp().set_field("UnityEngine.MonoBehaviour", "x", "1", stats_addr).is_err());
    // Valid gameplay mutation
    EXPECT_TRUE(f.rt->il2cpp().set_field("Game.PlayerController", "gold", "8888", stats_addr).is_ok());
    EXPECT_EQ(f.game.stats()->gold, 8888);

    // PlayerPrefs
    EXPECT_TRUE(f.rt->il2cpp().playerprefs_set("HighScore", "99999").is_ok());
    EXPECT_EQ(f.rt->il2cpp().playerprefs_get("HighScore").value(), "99999");

    // Engine Auto-Detection
    auto det = f.rt->engines().detect_engine();
    EXPECT_TRUE(det.kind == engines::EngineKind::UnityIL2CPP);

    // Lua 5.4 Engine: eval, mem.read/write, il2cpp, save/versioning, async run, error line, cancel
    EXPECT_TRUE(f.rt->lua().api_docs().find("mem.read") != std::string::npos);
    auto ev = f.rt->lua().eval("mem.read(" + std::to_string(reinterpret_cast<uint64_t>(&f.game.stats()->gold)) + ", 'int32')").value();
    EXPECT_EQ(ev["result"].get<int64_t>(), 8888);

    auto s1 = f.rt->lua().save_script("farm.lua", "log('v1')").value();
    auto s2 = f.rt->lua().save_script("farm.lua", "log('v2'); mem.write(" + std::to_string(reinterpret_cast<uint64_t>(&f.game.stats()->gold)) + ", 'int32', 12345)").value();
    EXPECT_TRUE(s2.version > s1.version);

    auto run_id = f.rt->lua().run_saved("farm.lua").value();
    for (int i = 0; i < 50; ++i) {
        if (f.rt->lua().status(run_id).value().state != "running") break;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    EXPECT_EQ(f.rt->lua().status(run_id).value().state, "completed");
    EXPECT_EQ(f.game.stats()->gold, 12345);

    // Syntax error returns line number
    auto bad_id = f.rt->lua().run_code("local x = 1\nlocal y = )\n").value();
    for (int i = 0; i < 50; ++i) {
        if (f.rt->lua().status(bad_id).value().state != "running") break;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    EXPECT_EQ(f.rt->lua().status(bad_id).value().state, "error");
    EXPECT_EQ(f.rt->lua().status(bad_id).value().error_line, 2);

    // Cancellation stops infinite loop
    auto loop_id = f.rt->lua().run_code("while true do time.sleep(5) end", "inf.lua", {}, 5000).value();
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    EXPECT_TRUE(f.rt->lua().stop(loop_id).is_ok());
    EXPECT_EQ(f.rt->lua().status(loop_id).value().state, "stopped");
}

void test_mcp_server_http_auth_and_workflow() {
    std::cout << "-- Running test_mcp_server_http_auth_and_workflow...\n";
    TestFixture f;
    mcp::McpServer server(*f.rt);

    EXPECT_TRUE(server.tool_names().size() >= 60);
    EXPECT_EQ(server.resource_uris().size(), 6ULL);

    // Unauthorized rejected
    auto unauth = server.handle_jsonrpc({{"jsonrpc", "2.0"}, {"id", 1}, {"method", "tools/list"}}, false);
    EXPECT_TRUE(unauth.contains("error"));

    // Initialize + Tools/List + Resources/Read
    auto init = server.handle_jsonrpc({{"jsonrpc", "2.0"}, {"id", 1}, {"method", "initialize"}});
    EXPECT_EQ(init["result"]["serverInfo"]["name"], "MemForge");

    auto res_read = server.handle_jsonrpc({
        {"jsonrpc", "2.0"}, {"id", 2}, {"method", "resources/read"},
        {"params", {{"uri", "memforge://lua/api_docs"}}}
    });
    EXPECT_TRUE(res_read["result"]["contents"][0]["text"].get<std::string>().find("MemForge Lua 5.4") != std::string::npos);

    // Write confirmation denial check
    f.rt->config().mcp_require_write_confirmation = true;
    server.set_write_confirmation_handler([](const std::string&, const nlohmann::json&) { return false; });
    auto denied = server.handle_jsonrpc({
        {"jsonrpc", "2.0"}, {"id", 3}, {"method", "tools/call"},
        {"params", {{"name", "mem_write"}, {"arguments", {{"address", hex_address(reinterpret_cast<Address>(&f.game.stats()->gold))}, {"type", "int32"}, {"value", "1"}}}}}
    });
    EXPECT_TRUE(denied["result"]["isError"].get<bool>());
    f.rt->config().mcp_require_write_confirmation = false;

    // Real TCP HTTP server test (401 without token, 200 with Bearer token)
    EXPECT_TRUE(server.start().is_ok());
    uint16_t port = server.bound_port();
    EXPECT_TRUE(port > 0);

    auto http_post = [&](const std::string& auth_hdr, const std::string& body) -> std::string {
        auto sock = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(port);
        inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        if (::connect(sock, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) return "";
        std::string req = "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n";
        if (!auth_hdr.empty()) req += "Authorization: " + auth_hdr + "\r\n";
        req += "Content-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
        ::send(sock, req.data(), static_cast<int>(req.size()), 0);
        std::string resp;
        char buf[2048];
        int n = 0;
        while ((n = static_cast<int>(::recv(sock, buf, sizeof(buf), 0))) > 0) resp.append(buf, static_cast<size_t>(n));
#ifdef _WIN32
        closesocket(sock);
#else
        ::close(sock);
#endif
        return resp;
    };

    std::string ping_body = R"({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"get_process_info","arguments":{}}})";
    auto r401 = http_post("", ping_body);
    EXPECT_TRUE(r401.find("401 Unauthorized") != std::string::npos);

    auto r200 = http_post("Bearer " + server.auth_token(), ping_body);
    EXPECT_TRUE(r200.find("200 OK") != std::string::npos);
    EXPECT_TRUE(r200.find("com.memforge.test") != std::string::npos);

    server.stop();
}

void test_stealth_anti_tamper_layer() {
    std::cout << "-- Running test_stealth_anti_tamper_layer...\n";
    TestFixture f;
    mcp::McpServer server(*f.rt);

    // Simulated dyld image list containing the game + injected MemForge dylib + neutral dylib
    std::vector<stealth::DyldImageEntry> images = {
        {"/var/containers/Bundle/Application/UUID/DummyGame.app/DummyGame", 0x100000000ULL, 0},
        {"/var/containers/Bundle/Application/UUID/DummyGame.app/Frameworks/UnityFramework.framework/UnityFramework", 0x104000000ULL, 0},
        {"/var/containers/Bundle/Application/UUID/DummyGame.app/Frameworks/libAppCoreSupport.dylib", 0x108000000ULL, 0},
        {"/var/containers/Bundle/Application/UUID/DummyGame.app/Frameworks/CustomStealthMod.dylib", 0x109000000ULL, 0},
        {"/usr/lib/libSystem.B.dylib", 0x180000000ULL, 0}
    };

    const std::string main_bin_path = "/var/containers/Bundle/Application/UUID/DummyGame.app/DummyGame";
    std::vector<uint8_t> original_binary = {0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01, 0xAA, 0xBB, 0xCC, 0xDD};
    uint64_t expected_hash = stealth::StealthManager::compute_fnv1a64(original_binary.data(), original_binary.size());

    // Modified binary simulating insert_dylib appending LC_LOAD_DYLIB (changes file hash!)
    std::vector<uint8_t> patched_binary = original_binary;
    patched_binary.push_back(0x18);
    patched_binary.push_back(0x00);

    std::vector<std::string> present_tweak_paths = {
        "/Applications/iGameGod.app",
        "/var/jb/usr/lib/TweakInject",
        "/tmp/custom_tweak_marker"
    };

    std::vector<uint8_t> expected_prologue = {0xFD, 0x7B, 0xBF, 0xA9};
    std::vector<uint8_t> inline_patched_prologue = {0x1F, 0x20, 0x03, 0xD5};

    // 1. BASELINE (Stealth OFF): Dummy App detects dyld dylib, dladdr symbol, binary hash mismatch, tweak paths & inline prologue!
    auto baseline = f.game.detector().run_startup_checks(
        images, main_bin_path, patched_binary, expected_hash,
        present_tweak_paths, inline_patched_prologue, expected_prologue, &f.rt->stealth());
    EXPECT_TRUE(!baseline.app_started_ok);
    EXPECT_TRUE(baseline.tamper_triggered);
    EXPECT_EQ(baseline.status_banner, "app tampered");
    EXPECT_TRUE(baseline.triggered_checks.size() >= 5);

    // 2. Configure Stealth via MCP tools (stealth_enable, stealth_hide_image, stealth_fake_file_check)
    auto r_en = server.handle_jsonrpc({
        {"jsonrpc", "2.0"}, {"id", 101}, {"method", "tools/call"},
        {"params", {{"name", "stealth_enable"}, {"arguments", {{"methods", {"hide_dyld", "filter_dladdr", "shadow_file", "hide_paths", "prefer_got"}}}}}}
    });
    EXPECT_TRUE(!r_en["result"]["isError"].get<bool>());

    auto r_img = server.handle_jsonrpc({
        {"jsonrpc", "2.0"}, {"id", 102}, {"method", "tools/call"},
        {"params", {{"name", "stealth_hide_image"}, {"arguments", {{"name", "CustomStealthMod"}}}}}
    });
    EXPECT_TRUE(!r_img["result"]["isError"].get<bool>());

    auto r_path = server.handle_jsonrpc({
        {"jsonrpc", "2.0"}, {"id", 103}, {"method", "tools/call"},
        {"params", {{"name", "stealth_fake_file_check"}, {"arguments", {{"paths", {"/tmp/custom_tweak_marker"}}}}}}
    });
    EXPECT_TRUE(!r_path["result"]["isError"].get<bool>());

    // Register Weg B original-binary shadow bytes
    f.rt->stealth().register_shadow_file_bytes(main_bin_path, original_binary);

    // With GOT hook (prefer_got), function code prologue bytes remain untouched (expected_prologue)
    EXPECT_TRUE(f.rt->stealth().prefer_got_hooks());

    // 3. STEALTH ON (Weg B + Image/Symbol/Path Hiding + GOT hooks): Dummy App starts cleanly!
    auto stealth_weg_b = f.game.detector().run_startup_checks(
        images, main_bin_path, patched_binary, expected_hash,
        present_tweak_paths, expected_prologue, expected_prologue, &f.rt->stealth());
    EXPECT_TRUE(stealth_weg_b.app_started_ok);
    EXPECT_TRUE(!stealth_weg_b.tamper_triggered);
    EXPECT_EQ(stealth_weg_b.status_banner, "OK");
    EXPECT_EQ(stealth_weg_b.triggered_checks.size(), 0ULL);

    // 4. WEG A (Framework Injection): Main binary is untouched -> hash matches naturally without shadow redirect
    auto stealth_weg_a = f.game.detector().run_startup_checks(
        images, main_bin_path, original_binary, expected_hash,
        present_tweak_paths, expected_prologue, expected_prologue, &f.rt->stealth());
    EXPECT_TRUE(stealth_weg_a.app_started_ok);
    EXPECT_EQ(stealth_weg_a.status_banner, "OK");

    // 5. WEG C (Neutralize hash check function): Works even without shadow file backup
    f.rt->stealth().disable_all();
    f.rt->stealth().register_hash_check_neutralizer([&]() {
        f.game.detector().neutralize_hash_check();
        return Result<void>::ok();
    });
    auto r_weg_c = f.rt->stealth().enable_methods({"hide_dyld", "filter_dladdr", "neutralize_hash", "hide_paths", "prefer_got"});
    EXPECT_TRUE(r_weg_c.is_ok());
    auto stealth_weg_c = f.game.detector().run_startup_checks(
        images, main_bin_path, patched_binary, expected_hash,
        present_tweak_paths, expected_prologue, expected_prologue, &f.rt->stealth());
    EXPECT_TRUE(stealth_weg_c.app_started_ok);
    EXPECT_EQ(stealth_weg_c.status_banner, "OK");
    f.game.detector().restore_hash_check();

    // 6. Verify stealth_status & extended detect_tamper_checks MCP telemetry
    auto r_status = server.handle_jsonrpc({
        {"jsonrpc", "2.0"}, {"id", 104}, {"method", "tools/call"},
        {"params", {{"name", "stealth_status"}, {"arguments", nlohmann::json::object()}}}
    });
    EXPECT_TRUE(r_status["result"]["structuredContent"]["enabled"].get<bool>());
    EXPECT_TRUE(r_status["result"]["structuredContent"]["hash_check_neutralized"].get<bool>());

    auto r_detect = server.handle_jsonrpc({
        {"jsonrpc", "2.0"}, {"id", 105}, {"method", "tools/call"},
        {"params", {{"name", "detect_tamper_checks"}, {"arguments", nlohmann::json::object()}}}
    });
    const auto& obs = r_detect["result"]["structuredContent"]["observed_app_checks"];
    EXPECT_TRUE(obs["dyld_scans"].get<uint64_t>() >= 4);
    EXPECT_TRUE(obs["dladdr_dlsym_queries"].get<uint64_t>() >= 4);
    EXPECT_TRUE(obs["binary_file_reads"].get<uint64_t>() >= 3);
    EXPECT_TRUE(obs["tweak_path_checks"].get<uint64_t>() >= 9);
    EXPECT_TRUE(obs["hook_prologue_checks"].get<uint64_t>() >= 4);

    // 7. CheatTable persistence of per-app stealth settings
    f.rt->offsets().active_table().stealth = f.rt->stealth().get_config();
    std::string table_path = (f.tmp_dir / "stealth_table.json").string();
    EXPECT_TRUE(f.rt->offsets().save_table_to_file(table_path).is_ok());
    f.rt->stealth().disable_all();
    EXPECT_TRUE(!f.rt->stealth().is_any_enabled());

    auto r_load = server.handle_jsonrpc({
        {"jsonrpc", "2.0"}, {"id", 106}, {"method", "tools/call"},
        {"params", {{"name", "cheat_table_load"}, {"arguments", {{"path", table_path}}}}}
    });
    EXPECT_TRUE(!r_load["result"]["isError"].get<bool>());
    EXPECT_TRUE(f.rt->stealth().is_method_active(stealth::StealthMethod::HideDyldImages));
    EXPECT_TRUE(f.rt->stealth().is_method_active(stealth::StealthMethod::HideTweakPaths));
}

// BUG 1 regression: an il2cpp call from a non-attached worker thread aborts
// (SIGABRT). The Il2CppThreadScope RAII guard must register the thread first so
// the call succeeds, then detach cleanly at scope exit.
void test_il2cpp_thread_attach_guard() {
    std::cout << "-- Running test_il2cpp_thread_attach_guard...\n";

    auto prev = dummy::FakeIl2CppRuntime::install();

#ifndef _WIN32
    // 1. REPRODUCE: unguarded il2cpp call on a fresh std::thread -> SIGABRT.
    //    Run in a forked child so the abort doesn't take down the test process.
    pid_t pid = fork();
    if (pid == 0) {
        std::thread([] {
            // No Il2CppThreadScope here: this is the original crashing path.
            dummy::FakeIl2CppRuntime::fetch_fields_or_abort();
        }).join();
        _exit(0); // unreachable if it aborts as expected
    }
    int status = 0;
    waitpid(pid, &status, 0);
    EXPECT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
#endif

    // 2. THE FIX: same work on a background thread, wrapped in Il2CppThreadScope.
    std::atomic<int> fields{-1};
    std::atomic<bool> attached_inside{false};
    std::thread([&] {
        il2cpp::Il2CppThreadScope scope;                       // attach on construct
        attached_inside = scope.attached() &&
                          dummy::FakeIl2CppRuntime::current_thread_attached();
        scope.ensure_class_init(reinterpret_cast<void*>(0x1234)); // il2cpp_class_init
        fields = dummy::FakeIl2CppRuntime::fetch_fields_or_abort();
    }).join();                                                 // detach on destruct
    EXPECT_TRUE(attached_inside.load());
    EXPECT_EQ(fields.load(), 4);

    // 3. NO LEAK: the guard detached at scope exit, so a brand-new thread starts
    //    unattached (the scope did not leave global attach state behind).
    std::atomic<bool> fresh_unattached{false};
    std::thread([&] {
        fresh_unattached = !dummy::FakeIl2CppRuntime::current_thread_attached();
    }).join();
    EXPECT_TRUE(fresh_unattached.load());

    dummy::FakeIl2CppRuntime::uninstall(prev);
}

// BUG 2 regression: on a clean (non-jailbroken) device with ONLY MemForge
// injected, the game's JB startup check must pass once early anti-detection is
// active — using default config alone, no manual per-app stealth setup.
void test_jailbreak_detection_false_positive_defaults() {
    std::cout << "-- Running test_jailbreak_detection_false_positive_defaults...\n";
    TestFixture f;
    auto& st = f.rt->stealth();

    std::vector<stealth::DyldImageEntry> images = {
        {"/var/containers/Bundle/Application/UUID/TycoonGame.app/TycoonGame", 0x100000000ULL, 0},
        {"/var/containers/Bundle/Application/UUID/TycoonGame.app/Frameworks/UnityFramework.framework/UnityFramework", 0x104000000ULL, 0},
        {"/var/containers/Bundle/Application/UUID/TycoonGame.app/Frameworks/MemForge.dylib", 0x108000000ULL, 0},
        {"/var/containers/Bundle/Application/UUID/TycoonGame.app/Frameworks/libAppCoreSupport.dylib", 0x109000000ULL, 0},
        {"/usr/lib/libSystem.B.dylib", 0x180000000ULL, 0}
    };
    const std::string main_bin = "/var/containers/Bundle/Application/UUID/TycoonGame.app/TycoonGame";
    std::vector<uint8_t> clean_binary = {0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01};
    uint64_t expected_hash = stealth::StealthManager::compute_fnv1a64(clean_binary.data(), clean_binary.size());

    // Canonical jailbreak file-existence probes a Tycoon game runs at startup.
    std::vector<std::string> jb_paths = {
        "/Applications/Cydia.app", "/bin/bash", "/usr/sbin/sshd",
        "/etc/apt", "/private/var/lib/apt", "/usr/libexec/cydia"
    };
    std::vector<uint8_t> prologue = {0xFD, 0x7B, 0xBF, 0xA9};

    // 1. BUGGY STATE: hooks installed but no method active (passthrough) -> the
    //    injected dylib is visible and the JB check false-alarms.
    auto baseline = f.game.detector().run_startup_checks(
        images, main_bin, clean_binary, expected_hash, jb_paths, prologue, prologue, &st);
    EXPECT_TRUE(!baseline.app_started_ok);
    EXPECT_EQ(baseline.status_banner, "app tampered");

    // 2. THE FIX: the early constructor's activation, defaults only.
    auto active = st.enable_early_anti_detection();
    EXPECT_TRUE(!active.empty());

    auto fixed = f.game.detector().run_startup_checks(
        images, main_bin, clean_binary, expected_hash, jb_paths, prologue, prologue, &st);
    EXPECT_TRUE(fixed.app_started_ok);
    EXPECT_TRUE(!fixed.tamper_triggered);
    EXPECT_EQ(fixed.status_banner, "OK");
    EXPECT_EQ(fixed.triggered_checks.size(), 0ULL);

    // 3. canOpenURL(cydia://) / canOpenURL(sileo://) -> not installed; https passes.
    EXPECT_TRUE(st.should_mask_url_scheme("cydia://package/com.example"));
    EXPECT_TRUE(st.should_mask_url_scheme("sileo"));
    EXPECT_TRUE(!st.should_mask_url_scheme("https://example.com"));

    // 4. getenv("DYLD_INSERT_LIBRARIES") -> empty; benign vars pass through.
    EXPECT_TRUE(st.should_mask_env("DYLD_INSERT_LIBRARIES"));
    EXPECT_TRUE(!st.should_mask_env("HOME"));
}

// Regression for the on-device IL2CPP "Dump Runtime" crash: live il2cpp class/
// field/method names can contain invalid UTF-8, which made nlohmann::json::dump()
// throw type_error.316 and abort the host app. register_class must scrub them and
// serialization must never throw.
void test_il2cpp_invalid_utf8_dump_safe() {
    std::cout << "-- Running test_il2cpp_invalid_utf8_dump_safe...\n";

    // Direct sanitizer behaviour: invalid bytes -> '?', valid UTF-8 preserved.
    EXPECT_EQ(il2cpp::Il2CppManager::sanitize_utf8(std::string("A\xFF" "B")), std::string("A?B"));
    std::string cafe = "caf\xC3\xA9"; // "café" in valid UTF-8
    EXPECT_EQ(il2cpp::Il2CppManager::sanitize_utf8(cafe), cafe);

    TestFixture f;
    il2cpp::Il2CppClassDesc c;
    c.assembly_name  = "Assembly-CSharp.dll";
    c.namespace_name = "Game";
    c.name           = std::string("Bad\xFF\xFEName");
    c.fields  = { { std::string("gold\x80"), "Int32", 0, false, "", {}, "", 0 } };
    c.methods = { { std::string("Get\xEDGold"), "Int32", {}, {}, 0x100, 0, false } };
    f.rt->il2cpp().register_class(c);

    // Dump + search serialize those names; neither may throw/abort now.
    il2cpp::Il2CppDumpOptions opts;
    opts.gen_script = true;
    auto d = f.rt->il2cpp().dump(opts);
    EXPECT_TRUE(d.is_ok());
    auto s = f.rt->il2cpp().search_dump("Bad");
    EXPECT_TRUE(s.is_ok());
}

void test_auto_scan_and_freeze_modes() {
    std::cout << "-- Running test_auto_scan_and_freeze_modes...\n";
    TestFixture f;

    // Strict value encoding & clean float decoding
    EXPECT_TRUE(!scanner::MemoryScanner::encode_value(ValueType::Int32, "12.5").is_ok());
    auto comma_float = scanner::MemoryScanner::encode_value(ValueType::Float32, "12,5");
    EXPECT_TRUE(comma_float.is_ok());
    EXPECT_EQ(scanner::MemoryScanner::decode_value(ValueType::Float32, comma_float.value()), std::string("12.5"));

    struct MultiTypeArena {
        int32_t int_coins = 100;
        float   float_hp  = 100.0f;
        int64_t big_xp    = 100;
        double  dbl_mana  = 100.0;
    } arena;

    f.backend->register_region(MemoryRegion{
        reinterpret_cast<Address>(&arena), sizeof(arena),
        PROT_READ_FLAG | PROT_WRITE_FLAG, PROT_READ_FLAG | PROT_WRITE_FLAG, "MultiTypeArena"});

    // 1. Auto scan finds all 4 representations of "100" simultaneously
    auto first = f.rt->scanner().first_scan_auto("100");
    EXPECT_TRUE(first.is_ok());
    EXPECT_TRUE(first.value() >= 4ULL);
    EXPECT_TRUE(f.rt->scanner().is_auto_scan());

    // 2. Game updates float_hp to 75.5f -> next_scan("75.5") refines per-hit types and isolates float_hp!
    arena.float_hp = 75.5f;
    scanner::ScanQuery q;
    q.mode = scanner::ScanMode::Exact;
    q.type = ValueType::Float32;
    auto refined = f.rt->scanner().next_scan(q, "75.5");
    EXPECT_TRUE(refined.is_ok());
    EXPECT_EQ(refined.value(), 1ULL);
    auto hits = f.rt->scanner().get_results(0, 10);
    EXPECT_EQ(hits.size(), 1ULL);
    EXPECT_EQ(hits[0].address, reinterpret_cast<Address>(&arena.float_hp));
    EXPECT_TRUE(hits[0].type == ValueType::Float32);
    EXPECT_EQ(scanner::MemoryScanner::decode_value(hits[0].type, hits[0].value_bytes), std::string("75.5"));

    // 3. Freeze deduplication + Exact (=), AllowIncrease (>=), AllowDecrease (<=) modes
    auto b100 = scanner::MemoryScanner::encode_value(ValueType::Int32, "100").value();
    auto b200 = scanner::MemoryScanner::encode_value(ValueType::Int32, "200").value();
    Address coins_addr = reinterpret_cast<Address>(&arena.int_coins);

    uint64_t fid1 = f.rt->scanner().add_freeze(coins_addr, ValueType::Int32, b100, 5000, "Coins", scanner::FreezeMode::Exact);
    uint64_t fid2 = f.rt->scanner().add_freeze(coins_addr, ValueType::Int32, b200, 5000, "CoinsUpdated", scanner::FreezeMode::AllowIncrease);
    EXPECT_EQ(fid1, fid2);
    EXPECT_EQ(f.rt->scanner().list_freezes().size(), 1ULL);
    EXPECT_TRUE(f.rt->scanner().get_freeze_at(coins_addr).has_value());

    // AllowIncrease (>= 200): 350 stays 350, 50 gets clamped up to 200
    arena.int_coins = 350;
    f.rt->scanner().tick_freezes_once();
    EXPECT_EQ(arena.int_coins, 350);

    arena.int_coins = 50;
    f.rt->scanner().tick_freezes_once();
    EXPECT_EQ(arena.int_coins, 200);

    // AllowDecrease (<= 200): 80 stays 80, 999 gets clamped down to 200
    f.rt->scanner().add_freeze(coins_addr, ValueType::Int32, b200, 5000, "Cap", scanner::FreezeMode::AllowDecrease);
    arena.int_coins = 80;
    f.rt->scanner().tick_freezes_once();
    EXPECT_EQ(arena.int_coins, 80);

    arena.int_coins = 999;
    f.rt->scanner().tick_freezes_once();
    EXPECT_EQ(arena.int_coins, 200);

    EXPECT_TRUE(f.rt->scanner().remove_freeze_at(coins_addr));
    EXPECT_TRUE(!f.rt->scanner().get_freeze_at(coins_addr).has_value());
}

void test_stealth_path_boundary_and_shadow_name_false_positives() {
    std::cout << "-- Running test_stealth_path_boundary_and_shadow_name_false_positives...\n";
    TestFixture f;
    auto& st = f.rt->stealth();
    st.enable_early_anti_detection();

    // Must block actual jailbreak paths
    EXPECT_TRUE(st.intercept_path_exists("/bin/sh"));
    EXPECT_TRUE(st.intercept_path_exists("/private/var/lib/apt/lists"));

    // Must NOT block legitimate game asset paths containing "/bin/sh" as a prefix of "shaders"
    EXPECT_TRUE(!st.intercept_path_exists("/var/containers/Bundle/Application/UUID/MyGame.app/Data/bin/shaders/main.metal"));
    EXPECT_TRUE(!st.intercept_path_exists("/var/mobile/Containers/Data/Application/UUID/Documents/memforge_debug.log"));

    // Must hide MemForge & shadow.dylib, but NEVER hide a host game named ShadowFight!
    EXPECT_TRUE(st.should_hide_image("/var/containers/Bundle/Application/UUID/ShadowFight.app/Frameworks/MemForge.dylib"));
    EXPECT_TRUE(st.should_hide_image("/Library/MobileSubstrate/DynamicLibraries/shadow.dylib"));
    EXPECT_TRUE(!st.should_hide_image("/var/containers/Bundle/Application/UUID/ShadowFight.app/ShadowFight"));
}

void test_persistent_debug_log_and_mcp_regressions() {
    std::cout << "-- Running test_persistent_debug_log_and_mcp_regressions...\n";
    TestFixture f;

    auto primary_log = (f.tmp_dir / "docs_root" / "memforge_debug.log").string();
    auto mirror_log  = (f.tmp_dir / "docs_root" / "MemForge" / "memforge_debug.log").string();

    EXPECT_TRUE(DebugTrace::instance().init_file(primary_log, /*truncate=*/true, /*force=*/true));
    EXPECT_TRUE(DebugTrace::instance().init_mirror_file(mirror_log, /*truncate=*/true));
    EXPECT_TRUE(DebugTrace::instance().file_ready());

    Logger::instance().info("unit.marker", "Persistent log test line 42");
    // Flood noisy stealth.event category: must NOT evict unit.marker from ring buffer
    for (int i = 0; i < 1200; ++i) {
        Logger::instance().info("stealth.event", "stat blocked /bin/bash");
    }

    bool found_marker_in_ring = false;
    for (const auto& e : Logger::instance().get_entries(0, 4096)) {
        if (e.category == "unit.marker" && e.message.find("Persistent log test line 42") != std::string::npos) {
            found_marker_in_ring = true;
            break;
        }
    }
    EXPECT_TRUE(found_marker_in_ring);

    // Both primary and mirror files on disk must contain the log entry
    {
        std::ifstream ifs1(primary_log);
        std::string disk1((std::istreambuf_iterator<char>(ifs1)), std::istreambuf_iterator<char>());
        EXPECT_TRUE(disk1.find("Persistent log test line 42") != std::string::npos);

        std::ifstream ifs2(mirror_log);
        std::string disk2((std::istreambuf_iterator<char>(ifs2)), std::istreambuf_iterator<char>());
        EXPECT_TRUE(disk2.find("Persistent log test line 42") != std::string::npos);
    }

    // Verify MCP debug_log tool, find_by_display fix, and Lua non-string table keys
    mcp::McpServer srv(*f.rt);
    auto call_mcp = [&](const std::string& name, const nlohmann::json& args) {
        auto rpc = srv.handle_jsonrpc({
            {"jsonrpc", "2.0"}, {"id", 900}, {"method", "tools/call"},
            {"params", {{"name", name}, {"arguments", args}}}
        });
        EXPECT_TRUE(!rpc["result"]["isError"].get<bool>());
        return nlohmann::json::parse(rpc["result"]["content"][0]["text"].get<std::string>());
    };

    auto dbg_json = call_mcp("debug_log", {{"tail", 25}});
    EXPECT_TRUE(dbg_json.value("file_ready", false));
    EXPECT_TRUE(dbg_json["lines"].is_array());

    f.game.stats()->gold = 77777;
    auto disp_json = call_mcp("find_by_display", {{"screen_text", "Coins: 77777"}});
    EXPECT_TRUE(!disp_json["memory_candidates"].empty());

    auto lua_rpc = srv.handle_jsonrpc({
        {"jsonrpc", "2.0"}, {"id", 901}, {"method", "tools/call"},
        {"params", {{"name", "lua_eval"}, {"arguments", {{"code", "return {[1.5] = 'half', [true] = 99}"}}}}}
    });
    EXPECT_TRUE(!lua_rpc["result"]["isError"].get<bool>());

    Logger::instance().disable_mirror_file_sink();
    Logger::instance().disable_file_sink();
}

} // namespace

int main() {
    test_memory_and_write_methods_a_to_d();
    test_scanner_freeze_pointers_and_disk_spill();
    test_hooks_disasm_patcher_and_offsets();
    test_il2cpp_smart_tools_lua_and_engines();
    test_mcp_server_http_auth_and_workflow();
    test_stealth_anti_tamper_layer();
    test_il2cpp_thread_attach_guard();
    test_jailbreak_detection_false_positive_defaults();
    test_il2cpp_invalid_utf8_dump_safe();
    test_auto_scan_and_freeze_modes();
    test_stealth_path_boundary_and_shadow_name_false_positives();
    test_persistent_debug_log_and_mcp_regressions();

    std::cout << "\n========================================\n"
              << "MemForge Tests Finished: " << g_passed << " passed, " << g_failed << " failed.\n"
              << "========================================\n";
    return g_failed == 0 ? 0 : 1;
}
