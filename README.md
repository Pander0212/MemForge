# MemForge

**MemForge** is an injectable, jailed-iOS memory analysis, mod-menu, Lua 5.4 scripting, multi-engine introspection, and embedded **Model Context Protocol (MCP)** server library (`MemForge.dylib`, Mach-O arm64).

> **Intended Use:** Own apps, singleplayer games, and multiplayer games with explicit permission from the developer or server operator. No third-party online anti-cheat bypassing, no ESP/Aimbot.

---

## Deliverable & Quick Build

The primary deliverable is a single injectable **`MemForge.dylib`** (arm64 Mach-O) containing the C++17 core, scanner, patcher, offsets, Lua 5.4 + sol2 runtime, IL2CPP resolver/dumper, multi-engine adapters, SwiftUI/UIKit floating overlay, and the in-process MCP server.

### 1. Build `MemForge.dylib` (iOS arm64)
- **macOS (Xcode + CMake):**
  ```bash
  ./scripts/build_ios.sh Release
  # Output -> dist/MemForge.dylib
  ```
- **Theos (macOS / Linux / WSL):**
  ```bash
  export THEOS=~/theos
  make FINALPACKAGE=1
  # Output -> dist/MemForge.dylib
  ```

### 2. Inject & Sideload
```bash
./scripts/inject_and_sign.sh DecryptedApp.ipa dist/MemForge.dylib PatchedApp.ipa
```
See [docs/SIDELOAD_GUIDE.md](docs/SIDELOAD_GUIDE.md) for Sideloadly, AltStore, and ESign instructions.

### 3. Build & Run Host Unit Tests + Dummy Target (Windows / Linux / macOS)
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DMEMFORGE_BUILD_TESTS=ON
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```
Run the interactive host dummy game with embedded MCP server:
```bash
./build/memforge_dummy_host 8765
```

---

## Architecture & Module Layout

| Directory | Purpose |
|---|---|
| `core/common/` | Types (`Result<T>` with error + suggestion), thread-safe ring-buffer `Logger` (with Titanox log ingestion), `ThreadPool`, `MemForgeConfig` |
| `core/mem/` | `IMemoryBackend` (`DarwinMachBackend` for iOS Mach-VM/dyld/fishhook, `HostMemoryBackend` for tests), clean-room `IsValidPointer`, `MemoryManager` with **Write Methods A–D**, `TamperMonitor`, `UndoHistory`, polling `Watchpoints`, `Snapshots & Diff` |
| `core/hook/` | `HookManager` (Titanox/fishhook symbol hooks, inline hooks, C++ VMT hooks, ObjC swizzling, experimental BRK hooks capped at 6 slots), `SpeedHack` (`mach_absolute_time`, `CACurrentMediaTime`, `gettimeofday`) |
| `core/il2cpp/` | Wrapper around `IOS-Il2cppResolver` (single background init, safe non-Unity disable) & `IOS-Il2CppDumper` (`Dump.cs`, per-DLL assemblies, `script.json`, `ida.py`) + all **4a-plus Smart IL2CPP Analysis Tools** |
| `core/disasm/` | ARM64 Disassembler (Capstone + built-in decoder), ARM64 Assembler (Keystone + built-in encoder), AOB Signature Generator, Code-Cave Finder, Struct Analyzer & Value Classifier |
| `scanner/` | Multithreaded chunked `MemoryScanner` (exact, unknown, changed/unchanged, >/<, increased/decreased, range, fuzzy float, UTF-8/16, wildcard AOB, group scan), disk-spilling `ScanResultStore` (>10M hits), `FreezeManager`, multi-level `PointerScanner`, `value_range_probe` |
| `patcher/` | ASLR-safe `module+offset` `PatchManager` (on/off toggles, original byte backup, ARM64 NOP helper, `cheat_safe_check`) |
| `offsets/` | `OffsetManager` (`addr <-> module+offset`, pointer chains, per-app JSON Cheat Tables, versioned Offset Logbook, AOB `offset_health_check`, declarative Mod-Menu Builder/Diff/Validate/Package) |
| `scripting/` | Embedded **Lua 5.4 + sol2** engine with full MemForge API, per-run worker threads, cooperative cancel/timeout, line-numbered errors, and versioned per-app storage |
| `engines/` | Auto-detecting `EngineManager` + adapters for Unity IL2CPP, Native ObjC/C++, Unreal, Cocos2d-x, Godot, Flutter, and Generic Memory fallback |
| `mcp/` | Embedded Streamable HTTP + SSE MCP server (`127.0.0.1:8765`, CSPRNG Bearer token, rate limiting, optional UI write confirmation, 65+ tools, 6 live resources) |
| `bridge/` | Objective-C++ glue (`MemForgeBridge.{h,mm}`), `__attribute__((constructor))` dylib entrypoint, screenshot capture, UI alert confirmation |
| `ui/` | SwiftUI/UIKit floating draggable trigger button & 6-tab overlay panel (`Scan`, `Hex`, `Menu`, `IL2CPP`, `Lua`, `MCP`) |
| `tests/dummy_app/` | Host C++ & iOS SwiftUI Dummy App (Gold/HP/Ammo/Timer + `FakeTamperDetector` counting `vm_protect` calls) |
| `tests/unit/` | End-to-end test suite covering all subsystems |
| `scripts/` | `build_ios.sh` and `inject_and_sign.sh` |
| `docs/` | [MCP_SETUP.md](docs/MCP_SETUP.md) & [SIDELOAD_GUIDE.md](docs/SIDELOAD_GUIDE.md) |

---

## Write Strategies (Section 3e) & Stealth Layer (Section 3h)

Configurable per app (persisted in each app's Cheat Table JSON) via Overlay UI, Lua (`mem.write_method(...)`), or MCP (`set_write_method`, `stealth_enable`, `stealth_hide_image`, `stealth_fake_file_check`, `stealth_status`):

### Memory Write Strategies (3e)
- **A (`got`, preferred):** Direct writes to RW data pages; GOT/lazy-pointer rebinding (`fishhook`) for code without calling `vm_protect`.
- **B (`rtld`):** Resolves original `mach_vm_protect` / `mach_vm_write` via `dlsym(RTLD_NEXT, ...)` / `libsystem_kernel.dylib`.
- **C (`patch_detector`):** Neutralizes a registered integrity/polling detector before writing.
- **D (`restore`, fallback):** Minimal-window protection change → write → immediate restoration of original flags.

### Stealth / Anti-Tamper Layer (3h — own offline games)
- **Early Constructor Timing:** `core/stealth/ios_stealth_hooks.mm` runs at `__attribute__((constructor(101)))` — **before** MemForge's main init (`constructor(200)`) and before the host app's startup checks.
- **(1) Library & Symbol Hiding:** Filters `_dyld_image_count` / `_dyld_get_image_name` / `_dyld_get_image_header` and masks `dladdr`/`dlsym` lookups; supports neutral dylib filenames (`./scripts/build_ios.sh Release libAppCoreSupport` or `make DYLIB_NAME=libAppCoreSupport`).
- **(2) File Integrity Checks:**
  - **Weg A (preferred):** `./scripts/inject_and_sign.sh App.ipa dist/MemForge.dylib Out.ipa --mode framework` attaches `LC_LOAD_DYLIB` to an already-loaded embedded framework (`UnityFramework`, etc.) so the main executable remains 100% unmodified and keeps its original hash.
  - **Weg B:** `--mode executable --backup-orig` saves an unmodified copy so early `open`/`read`/`stat`/`mmap` hooks return original bytes.
  - **Weg C:** Neutralize a registered integrity/hash comparison function (`neutralize_hash`).
- **(3) File-Existence Checks:** `stat`/`lstat`/`access`/`fopen`/`open`/`NSFileManager` return `ENOENT` for known and custom tweak paths (`stealth_fake_file_check`).
- **(4) Hook Prologue Protection & Telemetry:** Prefers GOT rebinding (`prefer_got`) so function prologue bytes stay intact; `detect_tamper_checks` logs every observed `dyld` scan, binary read, tweak-path `stat`, and prologue check.

---

## Credits & Third-Party Licenses

| Project | Authors / Credits | License | Usage in MemForge |
|---|---|---|---|
| [Batchhh/IOS-Il2cppResolver](https://github.com/Batchhh/IOS-Il2cppResolver) | `@sneakyevil` (base), `@Batchh` (iOS adaptation) | MIT | Runtime IL2CPP resolver submodule (`third_party/ios-il2cpp-resolver`) |
| [tien0246/IOS-Il2CppDumper](https://github.com/tien0246/IOS-Il2CppDumper) | `Tien0246`, `Batchhh`, `Perfare` | MIT | Runtime IL2CPP metadata dumper submodule (`third_party/ios-il2cpp-dumper`) |
| [Ragekill3377/Titanox](https://github.com/Ragekill3377/Titanox) | `Ragekill3377`, `Aethereux`, `timi2506`, `WhySooooFurious`, `UnrealSrcZ`, `Speedyfriend67`, `facebook/fishhook` | MIT | Hooking & symbol rebinding submodule (`third_party/titanox`) |
| [Aethereux/MemX-Jailed](https://github.com/Aethereux/MemX-Jailed) | `Aethereux` | No formal OSS license file | **Not copied** — referenced conceptually only; pointer validation & VMT hooks clean-room implemented in `core/mem` & `core/hook` |
| [Lua 5.4](https://www.lua.org/) | PUC-Rio | MIT | Embedded scripting runtime |
| [sol2](https://github.com/ThePhD/sol2) | ThePhD | MIT | C++17 Lua bindings |
| [nlohmann/json](https://github.com/nlohmann/json) | Niels Lohmann | MIT | JSON serialization & MCP protocol |
| [Capstone](https://www.capstone-engine.org/) / [Keystone](https://www.keystone-engine.org/) | Nguyen Anh Quynh et al. | BSD / GPLv2 (optional) | Optional full ARM64 disassembler/assembler (built-in fallback included) |
