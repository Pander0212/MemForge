#pragma once

#include <cstdint>
#include <string>

namespace memforge {

/// Runtime configuration combining IL2CPP Resolver/Dumper, Scanner, Lua and MCP settings.
struct MemForgeConfig {
    // App identity & storage root (on iOS: <App>/Documents/MemForge)
    std::string bundle_id = "com.memforge.host";
    std::string app_version = "1.0.0";
    std::string storage_root = "./memforge_data";

    // IL2CPP Resolver & Dumper (maps directly to Config.h / src/Core/config.h)
    std::string il2cpp_binary_name = "UnityFramework";
    std::string il2cpp_dump_folder = "MemForgeDump";
    int         il2cpp_wait_time_sec = 10;
    bool        il2cpp_debug = true;
    bool        il2cpp_gen_script = true;

    // Scanner tuning
    size_t      scanner_chunk_bytes = 4 * 1024 * 1024; // 4 MiB chunks
    size_t      scanner_disk_spill_threshold = 10'000'000; // >10M results spill to disk
    size_t      scanner_threads = 0; // 0 = hardware_concurrency

    // MCP Server
    std::string mcp_bind_host = "127.0.0.1";
    uint16_t    mcp_port = 8765;
    bool        mcp_allow_lan = false;
    bool        mcp_require_write_confirmation = false;
    uint32_t    mcp_rate_limit_per_min = 600;
};

} // namespace memforge
