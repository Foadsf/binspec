Point `binspec` at any binary and get its architecture, interfaces, TUI/GUI user interface and UX flows, and algorithms as SysML v2, PlantUML, Mermaid, Graphviz DOT, SARIF v2.1.0, interactive HTML, SysML v2 JSON-API, UI-XML, Slint, Qt QML, JSON or C-like pseudocode, link multi-binary systems with `--link`, compare two binaries semantically with `--diff`, or connect AI agents over stdio MCP (`--mcp`). Each file below is the complete program: download the one for your computer and run it.

### Not yet released

- **Delphi, C++Builder and Lazarus forms**: reads binary DFM, FMX and LFM (`TPF0`) resources into the same UI model as dialogs, so every output format has the forms with their nested components, captions, bounds, states, lists, tab order, fonts, colours, menus with shortcuts, and event handlers. Frames and inherited forms are completed from the forms they derive from, and captions, shortcuts and handlers from linked actions. A form that cannot be read makes the UI observability `partial`, with the reason.
- **Delphi class tables**: classes with ancestor, unit, size and fields; published, virtual and message methods; and from Delphi 2010 on the parameters and results that the extended type information records. They name functions (`TForm1.Button1Click`), find functions that nothing calls directly, and link form events to code addresses.
- **Delphi `register` convention**: 32-bit Delphi code is decompiled with parameters in EAX, EDX and ECX, the others on the stack that the called function cleans up, and results in EAX, EDX:EAX or ST0. Code after `try ... finally` is no longer lost, and the records of exception handlers and the loops that clear local variables no longer hide what is on the stack. Functions are also found through direct calls and relocations. Programs of other compilers keep their conventions.
- **Memory limit per worker**: a function on which the decompiler never stops allocating is reported as failed after 2 GB instead of filling the memory of the computer until the time limit. The time limit no longer includes the start of a replacement worker.
- **Fixed**: a section of a PE file that says only that it can be written, such as `.bss` of Delphi, was taken for constant data. Every variable in it counted as zero, and the code that depends on another value was left out.
- **Fixed**: the output for large programs could differ from run to run, mostly in types and casts. A function that was being read while something new about its callees became known was not read again, and the types found in one function changed how its callers were read by the same worker.
- **Fixed**: a string that ends in `Basic `, `Bearer ` or `token ` no longer crashes the search for secrets, which left the user without any output.
- **Fixed**: functions with very deeply nested expressions were reported as failed with an unreadable answer.
- **Time**: far more functions are found, so a complete run on a large Delphi program takes minutes instead of seconds (about 20 minutes for 12 MB on four cores). `--function` reads only what one function needs.
- **Limits**: code in `except` blocks is not followed; calls of virtual methods without other parameters do not show the object; functions without type information, among them those of the run-time library, have no names; a few very large functions reach the time limit, and a few others make the decompiler crash (both are reported as failed); 64-bit Delphi programs get classes, names and forms but no declared signatures; C++Builder code keeps the C++ convention except for methods whose type information says otherwise; class tables of Free Pascal are not read, only its forms.

### Highlights in v0.8.0

- **Native pure-Rust JVM (`.class`/`.jar`) and .NET PE/CLR (`BSJB` / CIL) bytecode lifters**: parses Java class constant pools, inheritance, fields, method descriptors, and JVM bytecode (`.class` and `.jar`), and parses ECMA-335 `.NET` PE CLI headers, `#~`/`#Strings`/`#US`/`#Blob` streams, `TypeDef`/`Field`/`MethodDef` tables, and Tiny/Fat CIL method bodies directly into `ir::Model` (SysML v2, PlantUML, Mermaid, DOT, HTML, C pseudocode, JSON) with zero external runtimes.
- **Actionable binary hardening & AST security audit (`ir::SecurityAudit`)**: inspects ELF/PE/Mach-O mitigations (PIE, NX/DEP, RELRO, stack canary, CFG, Fortify, RWX sections) and detects AST-level format-string sinks (`BSSEC001`), unbounded buffer copies (`BSSEC002`), command-injection sinks (`BSSEC003`), hardcoded credentials (`BSSEC004`), RWX sections (`BSSEC005`), and missing mitigations (`BSSEC006`), emitted in SARIF v2.1.0, HTML (`Security & Protocols` tab), JSON, and MCP `inspect_security`.
- **Crypto constants, certificates & embedded Protobuf schema recovery (`ir::ProtocolArtifacts`)**: identifies AES S-boxes, SHA-256 round constants, ChaCha20/Salsa20, CRC32-IEEE, MD5/SHA-1, embedded PEM certificates/keys, and uncompressed or gzip-compressed Protobuf `FileDescriptorProto` wire descriptors (emitted in JSON, SysML v2 `part def ProtocolArtifacts`, and HTML `.proto` blocks).
- **Two-pass call-graph signature refinement & per-function incremental cache**: propagates concrete return types upward and unanimous argument types downward across stripped call graphs, and caches individual decompiled functions by content-addressed machine-code + context hash under `--cache`/`--cache-dir` for fast iterative re-runs and diffs.
- **Adversarial fuzz-hardening suite & `scripts/appsurface-fuse.py`**: stress-tests all binary parsers, UI decoders, and bytecode lifters on malformed/truncated/random inputs, and adds a bridge script fusing `appsurface.py` probes into `binspec --bundle --ui-capture`.

### Highlights in v0.7.0

- **Authoritative fabric & 3-valued UI observability (`ir::AppSurfaces`)**: reads PE `Subsystem` (`WINDOWS_GUI` vs `WINDOWS_CUI`) and `.desktop`/bundle markers to classify application fabric (`gui`/`tui`/`cli`/`library`/`firmware`), and reports explicit 3-valued UI observability (`observed`, `partial`, `opaque_runtime`, `none_confirmed`) with causes (`webview2_host`, `chromium_embedder`, `compiled_xaml_xbf`, `packed_high_entropy`) so statically opaque GUIs are never conflated with non-UI binaries.
- **Beside-the-binary bundle extraction (`--bundle`)**: parses sibling `AppxManifest.xml` (WinUI 3, `Windows.FullTrustApplication`, UWP, `<AppExecutionAlias>`), pure-Rust **Electron `resources/app.asar`** archives (HTML, menus, `ipcMain`/`ipcRenderer` channels, `BrowserWindow`), sibling toolkit DLLs (strictly distinguishing Electron from generic Chromium), `.desktop` launchers, sibling `.ui`/`.qml`/`.glade`/`.xaml`/`.xbf` files, and CLI companion binaries (`*-cli`, `*-headless`).
- **Pure-Rust binary UI container decoders**: extracts UI trees directly from **Qt RCC** (`qres` & embedded zlib-compressed `.ui`/`.qml`), **Apple binary `NIBArchive`** (`.nib`), **Android APK & binary AXML** (`AndroidManifest.xml`, `res/layout/*.xml`), and **WinUI XBF / .NET BAML** payloads.
- **Expanded TUI & programmatic surface discovery**: parses box-drawn TUI dropdown menus (`│ Save  Ctrl+S │`), nano/pico caret/meta bars (`^X Exit  M-U Undo`), word-key bars (`ctrl+c/ctrl+d clear/exit · tab agents`), and SGR-4 underlined menu bars; discovers CLI UX flags/notable automation flags, embedded scripting engines (Python, Lua, Tcl, V8/QuickJS/Node, Ruby, Guile, JVM, .NET CLR), plugin loaders/paths, IPC/RPC protocols (CDP, WebView2, GTK Actions, D-Bus, COM, XML/JSON-RPC, named pipes, Unix sockets), and network endpoints; rendered in JSON, SysML v2 (`part def ApplicationSurfaces`), HTML (`Surfaces` tab), PlantUML, and MCP (`inspect_surfaces`).
- **CI safety & hybrid live capture fusion**: `--diff --fail-on-breaking` classifies breaking ABI/API/type/UI/CLI/IPC drift and exits `1` on regressions; `--redact-secrets` idempotently scrubs JWTs, API keys, Bearer/Basic tokens, and credential URLs; `--ui-capture <json>` and `--har <file.har>` fuse live UIA/AT-SPI/Win32/TUI snapshots and HAR 1.2 API schemas/HTML landmarks with static analysis.

### Highlights in v0.6.0

- **Platform- and framework-agnostic TUI/GUI UI & UX extraction (`ir::UiModel`)**: recovers windows, dialogs, TUI screens, nested widget trees, geometry/bounds, menus, keyboard shortcuts, event-to-handler bindings, styles, and UX navigation transitions across three complementary layers:
  - **Binary UI resources**: parses Windows PE `.rsrc` `RT_DIALOG` (`DLGTEMPLATE`/`DLGTEMPLATEEX`), `RT_MENU` (`MENUHEADER`/`MENUEX`), `RT_ACCELERATOR`, and `RT_HTML` templates.
  - **Embedded declarative UI markup**: extracts GTK/Glade (`<interface>`), Qt Designer (`.ui`), Qt QML, WPF/Avalonia XAML, Apple Interface Builder XIB/Storyboard, and HTML5/WebView/Electron/Tauri payloads from any binary or standalone UI file.
  - **Imperative GUI & TUI IR recovery**: analyses decompiled call graphs, control-flow switches, and strings for Win32 (`CreateWindowEx*`, `MessageBox*`, `DialogBoxParam*`, `AppendMenu*`, `WndProc` `WM_COMMAND`/`WM_KEYDOWN`), Dear ImGui, Nuklear, raygui, GTK, Qt C++, FLTK, wxWidgets, SDL/GLFW, Cocoa/AppKit, egui/iced/Slint, ncurses/PDCurses (`newwin`, `mvprintw`, `init_pair`), ratatui/crossterm/Bubble Tea, and ANSI/VT100 terminal escape sequences, box-drawing frames, and keyboard dispatch loops.
- **Dedicated UI markup & declarative programming language emitters**:
  - `-f ui-xml`: well-formed XML 1.0 UI/UX specification (`<ui-spec>`).
  - `-f slint`: idiomatic Slint (`.slint`) declarative UI components with typed callbacks, layouts, and TUI styling.
  - `-f qml`: Qt QML (`.qml`) `ApplicationWindow` / `Dialog` with `MenuBar`, `Shortcut`, widgets, and signals.
- **Full-stack UI/UX integration**: emits strict-validatable SysML v2 `part def UserInterface` and `state def UXFlow`, interactive visual GUI/TUI wireframes in `-f html`, `ui_architecture` and `ux_flow` diagrams in `-f plantuml`, UI/UX diffing in `--diff`, and the `inspect_ui` tool in `--mcp`.

| System | File |
|---|---|
| Windows 10 or later | `binspec-windows-x86_64.exe`, `binspec-windows-aarch64.exe` (ARM), `binspec-windows-i686.exe` (32 bits) |
| macOS 11 or later | `binspec-macos-universal` (Apple silicon and Intel) |
| Linux, any distribution | `binspec-linux-x86_64`, `-aarch64`, `-i686`, `-armv7`, `-riscv64`, `-ppc64le` |
| FreeBSD 14.4 or later, 15 | `binspec-freebsd-x86_64` |

```console
$ chmod +x binspec-linux-x86_64
$ ./binspec-linux-x86_64 PROGRAM -o program.sysml
```

Every Windows, Linux and FreeBSD file passed the same test on its own system and processor (Linux other than x86 in emulation): five programs analysed, and the output identical to the reference byte for byte. The macOS file is cross-built and signed on Linux, where its structure, libraries and signature are checked; the [mac-check](https://github.com/Foadsf/binspec/actions/workflows/mac-check.yml) workflow runs the same test on real Macs. The executables are not signed by a paid certificate, so Windows SmartScreen or macOS Gatekeeper may ask; for macOS, `xattr -d com.apple.quarantine binspec-macos-universal` settles it. `SHA256SUMS` has the checksums.

The [README](https://github.com/Foadsf/binspec#how-far-to-trust-it) says what the tool cannot recover.
