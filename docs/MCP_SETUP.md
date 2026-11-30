# MemForge MCP Server Setup & AI Agent Workflows

MemForge runs an embedded **Model Context Protocol (Streamable HTTP + SSE)** server directly inside `MemForge.dylib` (no separate daemon or companion app required).

---

## 1. Connecting Claude Code / Claude Desktop

### Option A: USB Bridge via `iproxy` (Recommended — keeps server bound to `127.0.0.1`)
1. Connect your iPhone/iPad via USB.
2. Forward local port `8765` to the device:
   ```bash
   iproxy 8765 8765
   ```
   *(Install via `brew install libimobiledevice` on macOS or `winget` / `usbmuxd` on Windows/Linux.)*
3. Open the target app with `MemForge.dylib` injected, tap the floating MemForge button → **MCP** tab, and copy the startup **Bearer Token**.

### Option B: Local Wi-Fi (LAN)
1. In the MemForge overlay **MCP** tab, toggle **Allow LAN Connections** ON.
2. Use `http://<DEVICE_LAN_IP>:8765/mcp` with the displayed Bearer Token.

### Claude Code CLI Configuration
```bash
claude mcp add --transport http memforge http://127.0.0.1:8765/mcp \
  --header "Authorization: Bearer <PASTE_TOKEN_HERE>"
```

### Claude Desktop (`claude_desktop_config.json`)
```json
{
  "mcpServers": {
    "memforge": {
      "url": "http://127.0.0.1:8765/mcp",
      "headers": {
        "Authorization": "Bearer <PASTE_TOKEN_HERE>"
      }
    }
  }
}
```

---

## 2. Security Controls
- **Random Bearer Token:** Generated via CSPRNG on every app launch and shown only inside the on-device overlay.
- **Localhost Default:** Binds to `127.0.0.1:8765` unless LAN is explicitly enabled by the user.
- **Rate Limiting:** Sliding-window request limiter (default 600 req/min).
- **Optional Write Confirmation:** Toggle **Confirm MCP Writes** in the overlay to prompt an iOS confirmation alert before any mutating MCP call executes.

---

## 3. IL2CPP Verification Workflow (Section 4a-plus)
1. **Confirm full class name first:** Always call `il2cpp_list_classes` / `class_hierarchy` before mutating any field.
2. **Never patch runtime classes:** MemForge guards against mutating `UnityEngine.*`, `System.*`, `TMPro.*`, or `Unity.*`. Target game assemblies (e.g. `Assembly-CSharp.dll`).
3. **Distinguish live vs stale candidates:** Use `sample_field(class, field, object, n=5, sleep_ms=50)` and `read_all_fields` (`analysisHints` + `byDeclaringClass`).
4. **Verify visible HUD effect:** Immediately after applying a patch/value edit, call `find_ui_text("<label>")` or `screenshot` to confirm the visible on-screen number moved.

---

## 4. AI Self-Correction Loop for Mod-Menu Building (Section 4b)
1. **Discover:** Read `il2cpp_dump` / `dump_symbols` (and `lua_api_docs` before authoring Lua).
2. **Suggest / Locate:** Call `menu_suggest_cheats` or `find_value_by_description` / `what_changed`.
3. **Construct:** Call `cheat_create` (or `menu_add_toggle` / `menu_add_slider` / `menu_add_button`).
4. **Pre-Flight Safety:** Run `cheat_safe_check` + `value_range_probe` (establishes safe slider bounds and restores original value).
5. **Verify Live:** Run `cheat_test` and inspect `find_ui_text` / `screenshot`.
6. **Self-Correct on Failure:** Every MemForge tool error returns `{error, message, suggestion}`. Pick an alternate offset or switch write strategy (`set_write_method`: `got` / `rtld` / `patch_detector` / `restore`) and loop back to Step 3.
7. **Validate & Package:** Run `menu_validate` (checks dead offsets, broken pointer chains, duplicates), then bundle into a single shareable file with `menu_package`.
