#include "core/common/debug_trace.hpp"
#include "core/mem/host_memory_backend.hpp"
#include "core/memforge_runtime.hpp"
#include "mcp/mcp_server.hpp"
#include "tests/dummy_app/host/dummy_game.hpp"

#include <chrono>
#include <iostream>
#include <thread>

int main(int argc, char** argv) {
    using namespace memforge;

    uint16_t port = 8765;
    if (argc > 1) {
        port = static_cast<uint16_t>(std::stoi(argv[1]));
    }

    dummy::DummyGame game;
    auto backend = std::make_shared<mem::HostMemoryBackend>();

    // Register DummyGame's memory regions & module
    backend->register_region(MemoryRegion{
        reinterpret_cast<Address>(game.stats()), sizeof(dummy::PlayerStats),
        PROT_READ_FLAG | PROT_WRITE_FLAG, PROT_READ_FLAG | PROT_WRITE_FLAG, "PlayerStats"});
    backend->register_region(MemoryRegion{
        reinterpret_cast<Address>(game.world()), sizeof(dummy::GameWorld),
        PROT_READ_FLAG | PROT_WRITE_FLAG, PROT_READ_FLAG | PROT_WRITE_FLAG, "GameWorld"});
    backend->register_region(MemoryRegion{
        reinterpret_cast<Address>(game.code_buffer()), game.code_buffer_size(),
        PROT_READ_FLAG | PROT_EXEC_FLAG, PROT_READ_FLAG | PROT_WRITE_FLAG | PROT_EXEC_FLAG, "DummyCode"});
    backend->register_module(ModuleInfo{
        "DummyGame", "/app/DummyGame",
        reinterpret_cast<Address>(game.code_buffer()), 0, game.code_buffer_size()});

    backend->set_vm_protect_observer([&]() { game.detector().on_vm_protect_called(); });

    MemForgeConfig cfg;
    cfg.bundle_id = "com.memforge.dummy.host";
    cfg.app_version = "1.0.0";
    cfg.mcp_port = port;

    DebugTrace::instance().init_file(cfg.storage_root + "/memforge_debug.log");
    MF_TRACE("boot", "memforge_dummy_host starting up");

    MemForgeRuntime rt(backend, cfg);
    rt.memory().set_detector_neutralizer([&]() {
        game.detector().neutralize();
        return Result<void>::ok();
    });

    mcp::McpServer server(rt);
    auto started = server.start();
    if (!started) {
        std::cerr << "Failed to start MCP server: " << started.error().message << "\n";
        return 1;
    }

    std::cout << "MemForge Host Dummy running!\n"
              << "  MCP URL:      http://127.0.0.1:" << server.bound_port() << "/mcp\n"
              << "  Bearer Token: " << server.auth_token() << "\n"
              << "  Debug Log:    " << DebugTrace::instance().file_path() << "\n"
              << "  Gold addr:    " << hex_address(reinterpret_cast<Address>(&game.stats()->gold))
              << " (initial=" << game.stats()->gold << ")\n"
              << "  HP addr:      " << hex_address(reinterpret_cast<Address>(&game.stats()->hp))
              << " (initial=" << game.stats()->hp << ")\n"
              << "Press Ctrl+C to stop.\n";

    while (true) {
        game.tick(0.1);
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    return 0;
}
