# MemForge Sideloading & Injection Guide (Jailed iOS)

> **Scope:** Use MemForge only on your own apps, singleplayer games, or multiplayer games where you have explicit permission from the developer/server operator.

---

## Step 1: Build `MemForge.dylib`
- **macOS (Xcode + CMake):**
  ```bash
  ./scripts/build_ios.sh Release
  # Output: dist/MemForge.dylib
  ```
- **Linux / WSL / macOS (Theos):**
  ```bash
  export THEOS=~/theos
  make FINALPACKAGE=1
  # Output: dist/MemForge.dylib
  ```

---

## Step 2: Inject into a Decrypted `.ipa`
Use the included script (supports `insert_dylib` or `optool`, plus `codesign` / `ldid`):

- **Weg A — Framework Injection (Recommended, preserves Main Executable file hash):**
  ```bash
  chmod +x scripts/inject_and_sign.sh
  ./scripts/inject_and_sign.sh TargetApp.ipa dist/MemForge.dylib TargetApp_MemForge.ipa \
    --mode framework --neutral-name libAppCoreSupport.dylib
  ```
- **Weg B — Executable Injection with Original-Binary Backup (for Shadow Read Hooks):**
  ```bash
  ./scripts/inject_and_sign.sh TargetApp.ipa dist/MemForge.dylib TargetApp_MemForge.ipa \
    --mode executable --backup-orig --neutral-name libAppCoreSupport.dylib
  ```

---

## Step 3: Sideload onto Your Jailed iOS Device

### Option A: Sideloadly (Windows / macOS)
1. Open **Sideloadly** and connect your iOS device via USB.
2. Drag `TargetApp_MemForge.ipa` (or drag `TargetApp.ipa` and add `dist/MemForge.dylib` directly under **Advanced Options → Inject dylibs/frameworks**).
3. Enter your Apple ID and click **Start**.
4. On iOS: **Settings → General → VPN & Device Management → Trust** your developer profile.

### Option B: AltStore
1. AirDrop or copy `TargetApp_MemForge.ipa` to your device.
2. Open in **AltStore → My Apps → `+`** and select the IPA.

### Option C: ESign (On-Device)
1. Import `TargetApp.ipa` and `dist/MemForge.dylib` into ESign.
2. Open the IPA → **Signature → More Settings → Add Library** → pick `MemForge.dylib` → **Sign** → **Install**.

---

## Step 4: Verify Launch & MCP Connection
1. Launch the sideloaded app — after ~1.5s, the floating draggable **MemForge** button appears.
2. Tap it → open the **MCP** tab to view the endpoint (`http://127.0.0.1:8765/mcp`) and one-time **Bearer Token**.
3. Follow [MCP_SETUP.md](MCP_SETUP.md) to connect Claude Code or Claude Desktop.
