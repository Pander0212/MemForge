# MemForge — Agenten-Prompt

Rolle: Du bist ein erfahrener iOS-Reverse-Engineer und Systementwickler (Objective-C++, Swift, C++17, ARM64, Mach-O, Mach-VM-APIs, Lua).

Ziel: Baue "MemForge", ein Speicher-Analyse-, Mod-Menu- und Automatisierungstool für iOS-Apps im jailed-Modus (als dylib in eine entschlüsselte IPA injiziert, per Sideloading mit Sideloadly/AltStore/ESign). Es soll den Funktionsumfang von iGameGod (jailed) abdecken und übertreffen, eine eingebaute Lua-Engine haben und einen MCP-Server, über den sich ein KI-Agent verbindet, Skripte schreibt, ausführt und das Tool komplett steuert.

Einsatzbereich: eigene Apps, Singleplayer-Spiele und Online-/Multiplayer-Spiele mit Erlaubnis des Entwicklers bzw. Serverbetreibers (z. B. Spiele von Freunden/Kollegen, die Bescheid wissen). Keine Anti-Cheat-Umgehung in fremden Spielen, kein ESP/Aimbot.

## 0. Endergebnis (Deliverable)
Das fertige Produkt ist eine injizierbare **MemForge.dylib** (Mach-O, arm64) plus:
- Inject-/Signier-Skript (insert_dylib/optool + ldid/codesign) und eine Anleitung zum Sideloaden (Sideloadly/AltStore/ESign)
- Der MCP-Server läuft IN dieser dylib (im injizierten Prozess) → nichts Separates nötig
- Alle Features (Scanner, Lua, IL2CPP, Hooks, Mod-Menu, MCP) sind in die dylib kompiliert
- Build muss am Ende genau diese eine .dylib erzeugen; README beschreibt den Build-Befehl, der sie ausgibt
Teste den kompletten Build-Pfad: Quellcode → MemForge.dylib → in Test-IPA injizieren → auf Gerät/Sim laufen lassen → MCP von Claude Code aus verbinden.

## 1. Architektur
- Core: C++17-Bibliothek (Speicherzugriff, Scanner, Patcher, Offsets), ohne UI-Abhängigkeiten, mit Unit-Tests
- Bridge: Objective-C++-Layer
- UI: SwiftUI/UIKit-Overlay (schwebender, verschiebbarer Button → Panel)
- MCP-Server: läuft im injizierten Prozess, Transport Streamable HTTP + SSE, konfigurierbarer Port (Standard 127.0.0.1, optional LAN)
- Build: Theos oder Xcode + CMake, Ausgabe: MemForge.dylib + Skript zum Injizieren (insert_dylib/optool) und Neu-Signieren
- Modulstruktur: /core, /core/mem, /core/hook, /core/il2cpp, /scanner, /patcher, /offsets, /scripting, /ui, /mcp, /engines, /third_party, /tests, /docs

## 2. Features (iGameGod-Parität)
- Speichersuche: exakt, unbekannter Anfangswert, größer/kleiner/geändert/unverändert/erhöht um X, Bereichssuche
- Datentypen: int8–int64 (signed/unsigned), float, double, String (UTF-8/16), Byte-Pattern mit Wildcards ("1F 20 ?? D6")
- Gruppensuche (mehrere Werte in Nähe), Fuzzy-Suche mit Float-Toleranz
- Werte bearbeiten, einfrieren (Freeze mit einstellbarem Intervall), Batch-Edit
- Speed-Hack (mach_absolute_time, CACurrentMediaTime, gettimeofday, CADisplayLink hooken)
- Hex-Viewer/-Editor mit Live-Ansicht
- Offset-Patching relativ zur Modul-Basis (ASLR-sicher), Patches an/aus
- Speicherbare Cheat-Tabellen pro App (JSON), Import/Export
- Skript-Engine für Automatisierung

## 3. Zusatzfeatures ("besser als iGameGod")
- Pointer-Scanner mit mehrstufigen Pointer-Ketten, die Neustarts überstehen
- Struktur-Analyse: erkennt Felder rund um eine Adresse und schlägt Typen vor
- Undo/History für alle Schreibvorgänge
- Memory-Watchpoints (Polling) mit Änderungs-Log
- Snapshots: Speicherbereiche speichern und vergleichen (Diff)
- Performance: Multithreaded Scan, Chunked Reads, Ergebnisse > 10 Mio. speicherschonend auf Disk

## 3b. IL2CPP-Integration (Unity)
Basis: https://github.com/Batchhh/IOS-Il2cppResolver (MIT, archiviert)  ·  Wiki: .../wiki/
- README + Wiki komplett lesen und API zusammenfassen, bevor du Code schreibst
- Als Fork/Submodul unter /third_party einbinden, Lizenz/Credits (Batchh, sneakyevil) in README
- IL2CPP_Resolver.hpp includen, BINARY_NAME in Config.h konfigurierbar (Default "UnityFramework"), WAIT_TIME_SEC sinnvoll
- IL2CPP::Initialize genau einmal, mit Pfad zu Frameworks/UnityFramework.framework/UnityFramework, in Hintergrund-Thread mit Warten
- Automatisch erkennen, ob App Unity/IL2CPP ist; sonst Features deaktivieren statt Crash
- Hinter Wrapper (/core/il2cpp) legen
- Darauf: Klassen-/Methoden-/Feld-Browser, Feldwerte per Name lesen/schreiben, Methoden-Hooks/Aufrufe, GameObject/Component-Suche, Vector2/3/Quaternion in Scanner und Lua
- MCP: il2cpp_list_assemblies, il2cpp_list_classes(filter), il2cpp_get_field/set_field, il2cpp_find_objects(class), il2cpp_call_method

### IL2CPP-Dumper (Metadaten extrahieren)
Basis: https://github.com/tien0246/IOS-Il2CppDumper (MIT)
- README lesen; dumpt IL2CPP-Metadaten zur Laufzeit → Dump.cs (C#-Deklarationen), Assembly-Ordner pro DLL, script.json + ida.py für IDA
- Config in src/Core/config.h: BINARY_NAME, DUMP_FOLDER, WAIT_TIME_SEC, DEBUG, GENSCRIPT → in MemForge konfigurierbar machen
- Nicht jedes Spiel ist dumpbar (laut Autor) → sauber abfangen, Fehlermeldung statt Crash
- Workflow in MemForge: dumpen → Klassen/Felder/Methoden + Offsets kennen → im Live-Resolver/Lua per Name ansprechen → stabile module+offset-Einträge fürs Mod-Menu
- Dump im Overlay durchsuchbar machen (Klasse/Feld/Methode filtern), direkt aus einem Treffer einen Cheat-/Menü-Eintrag erzeugen
- MCP: il2cpp_dump(options) → gibt Dump.cs/JSON zurück, il2cpp_search_dump(query), il2cpp_dump_to_offset(class, field)
- Als Resource bereitstellen, damit die KI den kompletten Dump lesen und selbst Offsets ableiten kann

## 3c. Lua-Engine mit KI-Zugriff
- Lua 5.4 eingebettet, Bindings via sol2
- Lua-API: mem.read/write(addr, type, val), mem.scan(...), mem.freeze(...), mem.patch(...), module.base(name),
  il2cpp.class/field/method/call(...), input.tap(x,y)/swipe/hold, screen.pixel(x,y)/capture(),
  time.sleep(ms), on.frame(fn), on.change(addr, fn), log(...), ui.toast(...),
  menu.toggle(label, on_fn, off_fn), menu.slider(label, get, set, min, max), menu.button(label, fn),
  hook.symbol(name, fn), hook.address(addr, fn), hook.vtable(obj, index, fn), hook.remove(id), mem.nop(addr, count),
  mem.write_method("got|rtld|patch_detector|restore")
- Jedes Skript in eigenem Thread/Coroutine mit Abbruch, Timeout, Fehler-Stacktrace
- Skripte pro App gespeichert (/Documents/MemForge/scripts/<bundleid>/), versioniert
- Overlay: Skript-Liste, Start/Stop, Live-Log, Editor
- MCP: lua_api_docs (zuerst aufrufen), lua_script_save/list/get/delete, lua_run(code|name, args?) → run_id,
  lua_status(run_id), lua_logs(run_id, since?), lua_stop(run_id), lua_eval(expr)
- Ablauf für KI: API-Doku lesen → schreiben → ausführen → Logs/Fehler lesen → korrigieren → speichern
- Syntax-/Laufzeitfehler mit Zeilennummer an KI zurück

## 3d. Hooking- & Memory-Layer
Basis: https://github.com/Ragekill3377/Titanox (MIT)
- README lesen + API zusammenfassen
- Als Submodul /third_party/titanox oder libtitanox.dylib per -ltitanox linken; Lizenz/Credits
- Hinter Wrapper (/core/hook, /core/mem) legen
- Nutzen für: Funktions-Hooks per Symbol (fishhook) + per Adresse (Inline), C++-vtable-Hooks, ObjC-Swizzling,
  mem read/write, Pointer-Validierung, Protection-Change, NOP-Patches, Base/VM-Slide, Speed-Hack über Hooks
- Breakpoint-Hooks experimentell, max 6 gleichzeitig → optional, mit Zähler + klarer Fehlermeldung
- Titanox-Logging in eigenes Log-System umleiten (für MCP lesbar)
- Projekt noch in Entwicklung → jede genutzte Funktion gegen Dummy-App testen, Fehler im Fork fixen

## 3e. Mach-API-Detection umgehen (nur eigene Offline-Spiele)
Spiele erkennen Aufrufe von vm_protect / mach_vm_protect / mach_vm_write / task_for_pid.
Mehrere Methoden, pro App in der Cheat-Tabelle wählbar:
- A) Schreiben ohne Protection-Change (bevorzugt): Code-Patches über GOT/lazy-pointer-Rebinding statt vm_protect auf Code-Seiten; Datenwerte in RW-Seiten direkt schreiben
- B) Deren Hook umgehen: Original über dlsym(RTLD_NEXT, ...) oder aus frisch gemapptem dyld-Image auflösen und direkt aufrufen; alt. eigene MIG-Stubs / mach_msg
- C) Detektor neutralisieren: Detection-Funktion (pollt oft vm_region_recurse) suchen und per Hook/NOP auf erwarteten Wert patchen; zuerst Detektor, dann Writes
- D) Restore-after-write (Fallback): RWX, schreiben, sofort Original-Flags zurück vor nächstem Poll; Write-Fenster minimal
- Umsetzung: alle Writes durch /core/mem leiten, Methode pro App; detect_tamper_checks loggt überwachte APIs
- MCP: detect_tamper_checks, set_write_method(app, methode), mem_write nutzt gesetzte Methode
- Dummy-App bekommt Fake-Detektor der vm_protect zählt → Erfolg = Write klappt, Zähler bleibt 0

## 3f. MemX als Memory-Basis + Mod-Menu-Features
Referenz: https://github.com/Aethereux/MemX-Jailed (C++, Read/Write + VMT-Hooking)
- LIZENZ PRÜFEN: keine klare OSS-Lizenz im README → wenn keine Lizenzdatei, nur als Referenz lesen und selbst nachbauen, nicht kopieren
- IsValidPointer-Logik in /core/mem übernehmen (Crash-Schutz)

### Offset-Berechnung & -Verwaltung
- offset_calc: Adresse ⇄ "module + offset" (ASLR-sicher via Base/VM-Slide)
- Alle Werte als module+offset speichern, nie absolut
- Pointer-Chains als Basis+Offset-Liste speichern/auflösen (Cheat-Engine-Stil)
- Auto-Offset-Update: bei Spiel-Update per AOB-Scan Funktion/Variable neu finden, Offset automatisch aktualisieren
- Offset-Logbuch pro App-Version (Bundle-Version als Schlüssel)
- MCP: offset_from_address, address_from_offset, aob_scan(pattern), resolve_chain(base, offsets[])

### Mod-Menu-Baukasten
- Deklaratives Menü: Toggles/Slider/Buttons in JSON oder Lua beschreiben, Overlay rendert automatisch
- Bausteine: Toggle-Patch (an=Bytes, aus=Original), Value-Freeze mit Slider, Hook-Toggle, Lua-Button
- Menü-Konfig pro App speicher-/ladbar und teilbar (eine Datei), Theme/Position einstellbar
- MCP: menu_build(spec), menu_add_toggle(label, module, offset, bytes_on, bytes_off),
  menu_add_slider(label, address, type, min, max), menu_add_button(label, lua), menu_export/import

### Entwickler-Helfer
- Dumps: Modul-Liste, Segmente, exportierte Symbole, ObjC-Klassen, IL2CPP-Klassen → JSON für KI
- "Finde Wert"-Assistent: Nutzer sagt "Gold ist 500" → geführter First/Next-Scan bis eine Adresse übrig → fertiger Offset + Menü-Eintrag
- Struct-Dumper: ab Adresse N Bytes als vermutete Felder
- Live-Disassembly (Capstone) + einfacher Assembler für Patches (Keystone)
- Signature-Generator: aus Adresse stabiles AOB-Pattern (für Auto-Update)
- Code-Cave-Finder: freie Bytes im Code für eigene Patches
- One-tap "Record": geänderte Werte loggen → Cheat-Vorschläge
- MCP: dump_symbols, dump_classes, guided_scan, struct_view(addr, size), disasm(addr, count),
  assemble(code), make_signature(addr), find_code_cave(size)

## 3g. Engine-Support über Unity hinaus
Beim Start Engine automatisch erkennen (anhand geladener Frameworks/Symbole) und passenden Adapter in /engines laden.
Gemeinsames Interface: list_types, find_field(name), get/set_field, find_objects(type), call_method — jeder Adapter implementiert was möglich ist.

- Nativer C/C++/Objective-C-Code (viele Spiele, kein Managed-Layer):
  - ObjC-Runtime voll ausnutzen: Klassen/Methoden/Properties auflisten (objc_getClassList, class_copyMethodList), KVC zum Lesen/Schreiben von Properties per Name, Methoden swizzlen/aufrufen
  - C++-RTTI/vtables parsen für Klassenerkennung
  - Symbol-basierte Hooks als Hauptweg
- Unreal Engine:
  - GNames/GUObjectArray finden (per AOB-Signatur), UObject-Namen auflösen
  - UFunction über ProcessEvent hooken/aufrufen, UProperty-Werte per Name lesen/schreiben
  - FName/FString-Helfer
- Cocos2d-x / Cocos Creator:
  - cocos2d::Director::getInstance, Scene-/Node-Baum durchlaufen, Node-Eigenschaften (Position, Scale, Visible) ändern
  - Bei Lua-basierten Cocos-Spielen: deren Lua-State finden und eigene Funktionen injizieren
- Godot: ObjectDB/Variant-System, Node-Baum, exportierte Properties per Name
- Flutter (schwieriger, kein Reflection): primär über Mach-O-Symbole, Dart-VM-Isolate finden, Snapshot-Analyse; realistisch eher nativ patchen
- MCP: engine_detect, engine_list_types, engine_find_field/set_field, engine_find_objects, engine_call_method
- Pro Engine gegen ein eigenes kleines Test-Target oder eine frei verfügbare Beispiel-App testen; wenn eine Engine nicht erkannt wird, auf generischen Memory-Scanner zurückfallen

## 4. MCP-Server
Model Context Protocol (aktuelle Spec), Streamable HTTP + SSE. Alle oben genannten Tools mit klarem JSON-Schema und hilfreichen Fehlermeldungen. Dazu:
- get_process_info, list_modules, list_regions, screenshot (PNG base64), cheat_table_save/load, snapshot_create/diff
Resources: aktuelle Scan-Ergebnisse, Cheat-Tabelle, Offset-Logbuch, Logs, Lua-API-Doku.
Sicherheit: zufälliges Auth-Token beim Start (im Overlay angezeigt), Bearer-Auth Pflicht, Standard localhost, Rate-Limit, optionaler Bestätigungsdialog im Overlay für Schreibzugriffe.
Liefere Beispielkonfig für Claude Desktop/Claude Code + Bridge-Anleitung (iproxy/USB oder WLAN).

## 4a-plus. Smarte IL2CPP-Analyse-Tools (inspiriert von bestehenden Jailed-Tools)
Diese Tools heben MemForge über reines Werte-Scannen hinaus. Alle IL2CPP-only, sauber abfangen wenn keine Unity-App.
- read_all_fields(class, object) → liest alle Felder (inkl. geerbt) mit Namen/Typ/Wert auf einmal; analysisHints markieren Kandidaten für currency/health/combat/speed; optional Properties über Getter, Gruppierung nach declaringClass, Enum-Wertelisten
- scan_classes_by_field_type(type) → jede Klasse, deren Felder einen bestimmten Typ halten (Manager/Model-Erkennung)
- scan_classes_by_method_shape(shape) → z. B. jede Klasse mit `Get*() -> Int32` (findet Getter für Stats)
- scan_classes_by_base(baseType) → jede Klasse, deren Ahnenkette einen Basistyp matcht (alle MonoBehaviour = Gameplay-Skripte, alle ScriptableObject = Config-Assets)
- scan_classes_by_interface(name) → jede Klasse, die ein Interface implementiert (ISaveable, ICurrencyHolder, IPurchasable…)
- find_singletons() → alle Klassen nach statischen Instance/_instance/s_instance absuchen, Nicht-Null-Treffer
- sample_field(class, field, n, sleep_ms) → Feld N-mal lesen → {samples, changedCount, distinctValues, isLive}, um Kandidaten zu unterscheiden
- scene_roots() → ein Eintrag pro Root-GameObject der aktiven Szene (Name + Klasse), um Szene/UI ohne Brute-Force zu mappen
- find_ui_text(substring) → lebende UnityEngine.UI.Text / TMP_Text durchsuchen; KEY-Tool um zu verifizieren, dass ein Patch den sichtbaren Wert bewegt hat
- class_hierarchy(class) → komplette Vererbung mit Feld-/Methodenzahl pro Ebene + Interfaces, um die Rolle einer Klasse zu verstehen
- playerprefs_get/set(key) → UnityEngine.PlayerPrefs lesen/schreiben für persistente Save-States
- Verifikations-Workflow dokumentieren: vor jeder Mutation Klasse per Vollname bestätigen; nach dem Patch mit find_ui_text prüfen, ob sich der Bildschirmwert geändert hat; nie UnityEngine-/Runtime-Klassen patchen

## 4b. Erweiterte MCP-Tools fürs Mod-Menu-Bauen
Ziel: Die KI soll ein komplettes Mod-Menu bauen können, ohne dass der Nutzer Offsets von Hand sucht.

### Entdecken & Verstehen
- menu_suggest_cheats → analysiert Dump/Speicher und schlägt sinnvolle Cheats vor (Gold, HP, Ammo, Timer, God-Mode-Kandidaten) mit Konfidenz
- find_value_by_description("current gold", current=500) → geführter Scan, gibt beste Adresse(n) + Offset zurück
- find_by_display(screen_text) → OCR/Screenshot nach einer am Bildschirm sichtbaren Zahl, verknüpft sie mit einer Speicheradresse
- what_changed(action) → Nutzer macht etwas im Spiel (z. B. "Münze aufgesammelt"), Tool diff't Snapshots und nennt die geänderten Adressen
- classify_value(address) → rät Bedeutung/Typ/Wertebereich (Währung, Prozent, Flag, Koordinate)
- find_related(address) → findet im selben Struct liegende Felder (benachbarte Stats)

### Bauen & Validieren
- cheat_create(spec) → erzeugt kompletten Cheat (Offset, Methode A–D, Toggle/Slider/Freeze) aus einer Beschreibung
- cheat_test(id) → wendet an, prüft per Screenshot/Speicher, ob der erwartete Effekt eintritt, meldet Ergebnis
- cheat_safe_check(id) → warnt vor Crash-Risiko (ungültiger Pointer, Code-Seite, kritische Struktur)
- value_range_probe(address, type) → testet sichere Min/Max-Werte, damit Slider-Grenzen stimmen (verhindert Crashes durch Extremwerte)
- menu_validate(spec) → prüft das ganze Menü gegen die laufende App (tote Offsets, Dubletten)
- menu_preview → rendert das Menü, gibt Screenshot zurück, damit die KI das Layout sieht

### Verwalten & Teilen
- menu_build(spec), menu_add_toggle/slider/button, menu_export/import (schon definiert) +
- cheat_group(name, ids[]) → Cheats in Kategorien gruppieren (Player, Weapons, World)
- menu_reorder(order[]), menu_set_theme(theme), menu_set_hotkey(cheat_id, gesture)
- menu_diff(version_a, version_b) → Änderungen zwischen Menü-Versionen
- offset_health_check → nach App-Update alle Offsets prüfen, kaputte per AOB neu auflösen, Report zurück
- menu_package(id) → Menü + benötigte Signaturen in eine teilbare Datei bündeln

### Selbstkorrektur-Schleife (für den Agenten dokumentieren)
Empfohlener Ablauf, den die KI nutzen soll:
1. il2cpp_dump / dump_symbols lesen  2. menu_suggest_cheats oder find_value_by_description
3. cheat_create  4. cheat_safe_check + value_range_probe  5. cheat_test (Screenshot prüfen)
6. bei Fehlschlag: anderen Offset/Methode wählen, zurück zu 3  7. menu_validate  8. menu_package
Jeder Tool-Fehler geht mit Grund + Vorschlag zurück, damit die KI selbst nachbessern kann.

## 5. Vorgehen
1. Erst Architektur + Ordnerstruktur vorschlagen, dann Modul für Modul
2. Dummy-Test-App bauen (Gold/HP/Timer + Fake-Tamper-Detektor), Core zuerst mit Tests dagegen
3. Dann UI, dann MCP, dann Engine-Adapter, dann restliche Zusatzfeatures
4. Jede Funktion dokumentieren; README mit Build-, Inject-, Sideload- und MCP-Verbindungs-Anleitung; alle Lizenzen/Credits der genutzten Repos
5. Keine Platzhalter: Code muss kompilieren und laufen
