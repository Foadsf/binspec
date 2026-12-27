Point `binspec` at any binary and get its architecture, interfaces, TUI/GUI user interface and UX flows, and algorithms as SysML v2, PlantUML, Mermaid, Graphviz DOT, SARIF v2.1.0, interactive HTML, SysML v2 JSON-API, UI-XML, Slint, Qt QML, JSON or C-like pseudocode, link multi-binary systems with `--link`, compare two binaries semantically with `--diff`, or connect AI agents over stdio MCP (`--mcp`). Each file below is the complete program: download the one for your computer and run it.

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
