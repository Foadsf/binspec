Point `binspec` at any binary and get its architecture, interfaces, TUI/GUI user interface and UX flows, and algorithms as SysML v2, PlantUML, Mermaid, Graphviz DOT, SARIF v2.1.0, interactive HTML, SysML v2 JSON-API, UI-XML, Slint, Qt QML, JSON or C-like pseudocode, link multi-binary systems with `--link`, compare two binaries semantically with `--diff`, or connect AI agents over stdio MCP (`--mcp`). Each file below is the complete program: download the one for your computer and run it.

### Not yet released

- **32-bit Windows programs** are recovered much better. Calls through COM interfaces and function pointers show their arguments: binspec works out from the machine code how many bytes each call removes from the stack. Where several answers fit, the call stays as it was and the function is marked `partial`. Two checks that the compiler adds (stack cookie and control flow guard) are no longer shown as calls. They used to hide the result of a function, and sometimes the calculation behind it, and took the arguments of the next call.
- **Functions that only pass their parameters on, and floating-point parameters,** are recovered better. On 32-bit ARM with hard floating point, `double` parameters and results are read at all, and on ARM64 a `double` result no longer comes out as 16 bytes. Constants in floating-point registers are written as numbers (`1.0` instead of `0x3ff0000000000000`). A parameter that a function does not use keeps its place and kind, so its callers no longer show invented arguments. On RISC-V, a call through a pointer no longer passes the pointer itself. What an imported function takes and returns is learned from its other callers in the file if they all agree, and C++ virtual calls show their object. Where nothing in the file tells what a function passes on, a line above it says so (`parameters_may_be_missing` in JSON).
- **The request numbers of `ioctl` calls** are explained in the C output: `ioctl(fd, 0xc0105603 /* _IOWR('V', 3, 16 bytes) */, arg)`. This works for Linux, Android, macOS and the BSDs, which put the direction and size in different bits. Numbers without a direction, such as `TCGETS`, stay as they are. The JSON lists the requests with the functions that send them under `ioctls`, and the device files opened by a constant name (`/dev/...`) under `devices`.
- **Programs that carry another program in an archive**, such as Go launchers with `go:embed` or self-extracting programs, are no longer reported as having no user interface. If half of the file is one compressed or encrypted block, `surfaces.ui_observability` is `opaque_runtime`, and `diagnostics` says how large the block is, where it lies and, if known, its format. The files of a `tar.gz`, `tar.xz`, `tar` or `zip` are listed in `members`; `--member NAME` analyses one of them and `--unpack DIR` writes them to a directory (links are left out). Pictures, fonts, signatures and compressed debug sections do not count.
- **C++ virtual tables** are read completely, also for classes with several or virtual bases, with and without RTTI. Before, such classes were missing or only had their first part. The C output lists class, offset in the object, slot and function, and the JSON has the same under `vtables[].parts`, with the base class a part stands for where the file proves it. 64-bit object files for Windows (`.obj`) are no longer described as 32-bit, and in 32-bit ARM and x86 libraries a pointer like `&table[2]` to an exported variable no longer loses its `[2]`.
- **Names of local functions in stripped libraries** of Android and Fedora are read from `.gnu_debugdata`, where these systems keep them. Before, such functions were called `fn_...`, and `--diff` counted them as removed and added.
- **32-bit ARM libraries that mix ARM and Thumb code** are read in the right instruction set much more often, also when they are stripped. Before, an ARM function behind a Thumb function, or a Thumb function at the start of a library, came out as bad code, and a function read wrongly could spoil others, differently from run to run. Files whose only hints are pointers into code no longer come out without any function.
- **Functions that run at the start and end of an ELF program** are also found in the older tables `.ctors` and `.dtors`. Empty and imported entries of such tables are no functions, and no function begins inside the header of a file any more. Before, some Android libraries showed a wrong function at address 0.
- **Qt labels**: when the text of a Qt button, menu, tooltip, window title or dialog cannot be read or is changed in code, binspec now leaves it unlabelled instead of showing the translation context, a translator note, or text from another control. Message boxes of Qt 5 programs show both their title and their message.
- **Packed relocations** of Android libraries (APS2) and of newer Linux libraries (RELR, among them the C library itself) are read. Texts, variables and functions that only such a table names are found now, and the first bytes of the file no longer appear as a number such as `0x10102464c457f` or as a text such as `ELF\x02\x01`.
- **Imports of Windows files** are complete when their names lie in several sections, as in many Python packages with bundled DLLs (repaired with `delvewheel`). Before, nearly all imports of such a file were missing, and calls to them had no names. A name that cannot be read is now counted in `diagnostics`.
- **Calls through linker stubs in 32-bit ARM programs** (`bx pc`, common in Android libraries) show the function they lead to. Before, functions with stack protection ran on into the code behind them. Where code still runs past the end of its function into the next one, a warning says so.
- **Short texts, low-address texts, and plain numbers**: short texts (such as `"%s"`, `"%s\n"`, `"1.3"`, or `"x"`) and texts below address `0x1000` in small libraries are now shown as texts instead of numbers when the code computes their address. Plain numbers that happen to equal the address of a text or a function (such as bitmasks or field offsets like `0x2000`, `0x4000`, or `0x1734`) stay numbers instead of being misread as strings or functions.
- **32-bit ARM programs that mix ARM and Thumb code** give the same result on every run. With several workers, a function that was first read in the wrong instruction set sometimes stayed that way.
- **Stack protection** is recognised by its instructions where no name tells of it: in static or stripped programs for x86, x86-64 and arm64, and in Windows programs built with clang, gcc or zig, which v0.10.0 reports as unprotected. A `__stack_chk_fail` that nothing calls, and the start-up code of 32-bit programs of Visual C++, no longer count as protection. The HTML report says `unknown` where it cannot be told, and the [README](https://github.com/Foadsf/binspec#stack-protection) explains the three answers.
- **`--diff --fail-on-breaking`** no longer fails because of a signature that binspec only guessed. Such changes have a list of their own in every output. The JSON says for each function where its signature comes from (`signature_from`). Programs with thin debug information (`gcc -g1`) no longer show all their functions without parameters.
- **Global variables in C output:** `&g` is the address of a variable and `g` its contents. Before, an address was often a bare number, and an access inside a variable came out as `ctx+0x4` without its width; now it is `*(int32_t *)((char *)&ctx + 4)`. A plain `g` always means the whole variable with its declared type. All globals are declared at the top with type and address, like `extern int32_t counter; // 0x4010`. Two `static` variables of the same name get different names.

### Highlights in v0.10.0

binspec now reads 16-bit Windows and MS-DOS programs, whole static libraries, programs packed with PyInstaller and user interfaces built with Qt. Programs for ARM, RISC-V, PowerPC and small processors are read far more completely and correctly than in v0.9.1, so expect different specifications for them.

- **Programs for 16-bit Windows** (NE: programs, libraries, drivers, screen savers, Control Panel modules), MS-DOS programs (MZ) and virtual device drivers (LE) are read, with relocations, exports and decompiled functions. Imports by number get their names, and about 560 functions of Windows 3.1 their parameters. Before, all of these were taken for data.
- **Their user interface**: menus, dialogs, shortcuts and message boxes go into the same model as those of 32-bit programs, so that every output format has them. Menu entries now also have their underlined letter and state, and controls more of their styles, for 32-bit programs too.
- **Resources**: all texts, icons, pointers, bitmaps and versions of 16-bit and 32-bit programs are listed, and `--resources DIR` writes them to files.
- **Windows help files** (`.hlp`): titles, index words and text of all topics.
- **Setup disks**: files compressed with `COMPRESS.EXE` (SZDD, SZ, KWAJ with all its methods, as in `CALC.EX_`) are unpacked on their own, and `--unpack FILE` writes the original. `expand.exe` of today's Windows copies KWAJ files without a word instead of unpacking them.
- **Fixed**: a crash of the decompiler when it left out a branch that can never run, after it had solved the stack pointer. It hit the start of most 16-bit C programs, and can happen on any processor.
- **Fixed**: functions with long chains of conditions were reported as failed with an unreadable answer.
- **Fixed**: code that goes on beyond the end of its segment, or a jump table with a few wrong entries, no longer costs the whole function.
- Measured on the 479 files of a Windows 3.1 setup: 24,339 functions, 99 % of them complete, 11 failed.

#### New in reading programs

- **Static libraries** (`.a`, `.lib`) are read as a whole: their members are connected as a linker would do it, so that calls between them have names. `--member NAME` still reads a single one.
- **Python programs packed with PyInstaller**: the packed files are listed, `--unpack DIR` writes them, and `--member NAME` reads one of them. Before, only the launcher was described.
- **Qt programs**: windows, menus, shortcuts, controls and message boxes that a program builds in code are part of the user interface.
- **`--detail structure`**: format, sections, imports, exports, texts, resources and hardening, without decompiling anything.
- **Two more rules of the security audit**: memory that is used without a look at whether there was enough (`BSSEC007`), and own functions of a Linux library that another one can replace (`BSSEC008`).
- **One more rule of `--bottlenecks`**: programs that multiply and add with a single rounding, as compilers do on ARM, RISC-V and PowerPC, so that results differ from those on x86-64 (`BSNUM009`).

#### Fixed

- **32-bit ARM, RISC-V and ppc64le**: functions there are complete far more often. In binspec's own executables, partly recovered functions fell from 2,270 to 445, from 2,264 to 67, and from 2,157 to 5.
- **Small processors**: AVR code was read from wrong places, because its addresses count words. Variables of MSP430, 8051 and AVR now have their address instead of 0, and arithmetic with 8 or 16 bits shows where it wraps around.
- **`a >= b` for floating-point numbers** was shown as `a > b || a == b` if one of them came from memory, and then reported as a comparison for equality.
- **Hardening**: stack protection of Windows programs is recognised, libraries and plug-ins for macOS are not blamed for a flag that only programs have, universal macOS files are judged at all, and what cannot be told is reported as unknown.
- **Short functions that end in a jump to a library function** were taken for that function even if they changed an argument first, so that `malloc(4 * n)` was shown as `malloc(n)`.
- **Position-independent programs for Linux and FreeBSD** are called executables, not shared libraries.
- **Fewer false findings**: a format string that is chosen among texts of the program itself is not reported.
- **A crash on texts with letters outside ASCII**: an escape character right before such a letter, or a long menu of an Electron program with them, ended the whole analysis without a result.
- A folder in place of a file gives a message that says so.

Known limits: AppImage files are recognised but not unpacked. Arguments that follow a format string which is not constant are missing. The descriptions of the 8051 and MSP430 that come with Ghidra are wrong in two rare cases: `addc` and `subb` with 255 plus carry, and `@Rn+` with the same register as destination. In a 32-bit ARM program without symbols, `--function` can misread a Thumb function. binspec still sees a graphical interface in some of its own executables, which have none.

### Fixes and speed in v0.9.1

This version has no new commands. binspec was run on its own executables, on tens of thousands of damaged files and with sanitizers, and what that showed is fixed. It is a recommended update, above all for 32-bit Windows programs and for files you do not trust.

- **32-bit Windows programs**: functions that only pointers name are now found. In binspec's own 32-bit executable, compared with its debug symbols, that is 87.6 % of the functions instead of 3.7 %.
- **Fewer partly recovered functions**: more jump tables are read, and tail calls through a pointer and jumps that are never reached no longer count as missing ones. Of the 13,338 functions in binspec's Linux executable, 57 are partial instead of 124, and 37 fail instead of 42.
- **Speed**: very large functions are read less often and faster. A complete analysis of that executable took 13 minutes on four cores instead of 41. Programs without such functions gain less.
- **Damaged files**: wrong sizes, deep nesting and broken jump tables no longer crash the analysis or fill the memory. 87,744 damaged files gave no crash and no hang.
- **Memory**: a decompiler process may take 4 GB. A function that needs more is reported, and the others are still read. `BINSPEC_MEMORY` changes the limit, in KB. There is none on macOS.
- **Security audit**: the stack of Mach-O programs is judged by the right flag, and format strings are also checked in the `_FORTIFY_SOURCE` functions.
- **Fewer false findings** of window messages, BAML, certificates and plugin paths.
- The MCP server reads a file again when it has changed, and the Linux executables are position-independent.

Known limits: in binspec's own Linux executables for 32-bit ARM, RISC-V and ppc64le, about one function in six is only partly recovered, as in v0.9.0. 12 % of the functions in the 32-bit Windows executable are still not found. binspec still sees a graphical interface in its own macOS, FreeBSD and some of its Linux executables, which have none.

### Highlights in v0.9.0

binspec now also helps to find out why a program crashes, is slow, or calculates imprecisely, even without its source or symbols.

- **`--where`: what is at this address?** It takes addresses or a whole stack trace from WinDbg, Visual Studio, gdb, lldb, glibc, AddressSanitizer, systemd, macOS or Android, and names the function, its callers, the source line if there is debug information, and the recovered statement.
- **`--bottlenecks`: slow and imprecise code.** 15 rules look for patterns such as measuring the same text in every round of a loop, transferring single bytes, adding up in 32 bits, steps of 0.1, or integer divisions that drop a fraction. Each finding says why and what is better. Findings are hints; the rules were adjusted on ten common Linux programs to rather miss something than report what is fine.
- **`--profile`: where did the time go?** It puts the samples of `perf script`, folded stacks, or lists of addresses with counts onto functions and statements, also for programs without symbols, and ranks the findings by measured time.
- All three write text or `-f json`, the last two also `-f sarif`. The specifications themselves do not change.

A profiler cannot measure precision, so findings about it only say where digits can get lost. The [README](https://github.com/Foadsf/binspec#where-does-the-time-go) has the details and limits.

### Fixes and speed in v0.8.1

This version was made by running binspec on its own executables. It is a recommended update for everybody who uses v0.8.0.

- **A crash of the whole analysis is fixed**: it happened on any program with a text that ends in `Bearer ` or a similar prefix.
- **The output no longer depends on the number of workers or on the cache**: `-j 1` and `-j 4` could give different specifications for the same file, and so could `--cache-dir`. Ten programs now give the same output with 1, 4 and 7 workers.
- **Fewer false findings**: search patterns inside a program are no longer reported as its own user interface, protocols, ciphers or credentials. Ciphers are recognised by their complete tables; short constants are marked as a hint only. An empty `--ui-capture` no longer counts as an observed user interface.
- **Jump tables**: code behind them now counts in the instructions and the complexity of a function, and a case that jumps to another function no longer pulls that function in.
- **Parameters**: functions that save all argument registers are no longer declared with 6 to 15 parameters. On the Linux executable of binspec, compared with its debug information (4,643 C++ functions), the exact parameter count rose from 74.9 % to 83.1 %, and wrong counts fell from 10.6 % to 1.9 %; the rest differ by one hidden parameter.
- **Speed**: about 30 to 50 % less processor time on the same files. The 13,000 functions of the Linux executable take 34 to 39 minutes on four cores instead of 56 or more. A few functions of more than 60 KB still take most of that time.
- **`--stats`** reports where the time went: phases, repeated readings and the slowest functions.
- The licence list is complete again.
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

Every Windows, Linux and FreeBSD file passed the same test on its own system and processor (Linux other than x86 in emulation): five programs analysed, and the output identical to the reference byte for byte. The macOS file is cross-built and signed on Linux, where its structure, libraries and signature are checked; the [mac-check](https://github.com/Foadsf/binspec/actions/workflows/mac-check.yml) workflow can run the same test on real Macs, but it has not been run for this version. The executables are not signed by a paid certificate, so Windows SmartScreen or macOS Gatekeeper may ask; for macOS, `xattr -d com.apple.quarantine binspec-macos-universal` settles it. `SHA256SUMS` has the checksums.

The [README](https://github.com/Foadsf/binspec#how-far-to-trust-it) says what the tool cannot recover.
