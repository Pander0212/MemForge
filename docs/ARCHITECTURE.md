# MemForge Architecture & Design

## High-Level Layered Architecture

```mermaid
flowchart TB
    subgraph DYLIB["MemForge.dylib (Mach-O arm64, jailed iOS)"]
        UI["SwiftUI / UIKit Overlay (ui/)"]
        MCP["In-Process MCP Server (mcp/)<br/>Streamable HTTP + SSE + Bearer Auth"]
        BRIDGE["Objective-C++ Bridge (bridge/)"]
        LUA["Lua 5.4 + sol2 Engine (scripting/)"]
        ENG["Multi-Engine Adapters (engines/)"]
        OFF["Offsets, CheatTable, Mod-Menu (offsets/)"]
        CORE["C++17 Core Static Library (UI-free)<br/>core/mem · core/hook · core/il2cpp · core/disasm · scanner · patcher"]
    end

    UI --> BRIDGE
    MCP --> CORE
    MCP --> LUA
    MCP --> ENG
    MCP --> OFF
    BRIDGE --> CORE
    BRIDGE --> MCP
    LUA --> CORE
    ENG --> CORE
    OFF --> CORE
```

## Core Platform Abstraction (`IMemoryBackend`)
- **`DarwinMachBackend`** (`core/mem/darwin_mach_backend.mm`): Uses `mach_vm_region_recurse`, `mach_vm_read_overwrite`, `mach_vm_write`, `mach_vm_protect`, `_dyld_image_*`, `dlsym(RTLD_NEXT, ...)`, and `fishhook` (`rebind_symbols`).
- **`HostMemoryBackend`** (`core/mem/host_memory_backend.cpp`): In-process memory region & module simulator enabling deterministic unit tests on Windows, Linux, and macOS against `DummyGame` + `FakeTamperDetector`.

## Memory Write Strategies (Section 3e) & Stealth Layer (Section 3h)
All memory mutations flow through `MemoryManager::write_bytes(...)`:
1. **Method A (`got`, default):** Writes directly to already-writable RW data pages without calling `vm_protect`; code redirection uses GOT/lazy-pointer rebinding (`rebind_symbol`).
2. **Method B (`rtld`):** Invokes direct `dlsym(RTLD_NEXT, ...)` / `libsystem_kernel.dylib` symbols for `mach_vm_protect` and `mach_vm_write`.
3. **Method C (`patch_detector`):** Invokes registered detector neutralizer prior to patching.
4. **Method D (`restore`):** Changes protection for the minimal write window and immediately restores original page flags.

### Early Stealth Initialization (`core/stealth/`)
- `core/stealth/ios_stealth_hooks.mm` registers `__attribute__((constructor(101)))` so GOT hooks (`_dyld_*`, `dladdr`, `dlsym`, `open`, `read`, `stat`, `lstat`, `access`, `fopen`, `mmap`) and `NSFileManager` swizzling are active before `MemForgeBridge` (`constructor(200)`) and before the app's startup checks.
- `core/stealth/stealth_manager.{hpp,cpp}` manages per-app stealth settings (persisted in `CheatTable`), image/path filtering, Weg B shadow file backups, Weg C neutralizers, and tamper-check telemetry surfaced through `detect_tamper_checks` and `stealth_status`.

## Third-Party API Integration Notes
- **`Batchhh/IOS-Il2cppResolver` (MIT):** Wrapped in `core/il2cpp/ios_il2cpp_bridge.mm`. Invokes `IL2CPP::Initialize` at most once on a background thread using `Frameworks/UnityFramework.framework/UnityFramework`. Gracefully disables IL2CPP features on non-Unity apps.
- **`tien0246/IOS-Il2CppDumper` (MIT):** Runtime configuration (`BINARY_NAME`, `DUMP_FOLDER`, `WAIT_TIME_SEC`, `DEBUG`, `GENSCRIPT`) mapped to `MemForgeConfig` and `Il2CppDumpOptions`. Outputs `Dump.cs`, per-assembly `.cs`, `script.json`, and `ida.py`.
- **`Ragekill3377/Titanox` (MIT):** Wrapped in `core/hook/titanox_adapter.mm` and `core/hook/hook_manager.cpp`. Logs from `Documents/TITANOX_LOGS.TXT` are ingested into MemForge's central `Logger`. Experimental hardware breakpoint hooks are capped at 6 simultaneous slots with clear error diagnostics.
- **`Aethereux/MemX-Jailed`:** No formal OSS license file found in repository — **not copied**. Pointer validation (`is_valid_pointer`) and VMT shadow-table hooking are clean-room implemented in `core/mem/` and `core/hook/`.
