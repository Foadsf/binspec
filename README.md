# binspec

Point it at any binary and get a specification of what is inside: its architecture, its interfaces, its TUI/GUI user interface and UX flows, and the algorithm of every function, in SysML v2, PlantUML, Mermaid, Graphviz DOT, SARIF v2.1.0, interactive HTML, SysML v2 JSON-API, UI-XML, Slint, QML, JSON or C-like pseudocode.

```console
$ binspec firmware.elf -o firmware.sysml
$ binspec app.exe --output-dir spec          # every format at once
$ binspec libfoo.so --function decode -f mermaid
```

One executable file, no installation, no JVM, no network access, no AI. The analysed program is never run. The same input always gives the same output, byte for byte, on every platform.

## Download

Get the file for your computer from the [latest release](https://github.com/Foadsf/binspec/releases/latest). Any of them can analyse binaries of all systems and processors listed below.

| File | Runs on |
|---|---|
| `binspec-windows-x86_64.exe`, `-aarch64.exe`, `-i686.exe` | Windows 10 or later; no runtime needed |
| `binspec-macos-universal` | macOS 11 or later, Apple silicon and Intel |
| `binspec-linux-x86_64`, `-aarch64`, `-i686`, `-armv7`, `-riscv64`, `-ppc64le` | any Linux distribution (fully static) |
| `binspec-freebsd-x86_64` | FreeBSD 14.4 or later, 15 |

On Linux, macOS and FreeBSD make it executable first: `chmod +x binspec-*`. The macOS file is not notarised; if you downloaded it with a browser, also run `xattr -d com.apple.quarantine binspec-macos-universal`. `SHA256SUMS` has the checksums.

## What you get

This function searches a linked list. The program was compiled with optimisation and stripped of its symbols:

```c
int find(int key)
{
    int position = 0;
    for (node *n = head; n != NULL; n = n->next) {
        if (n->key == key)
            return position;
        if (n->key < 0)
            continue;
        position++;
    }
    return -1;
}
```

binspec recovers it from the machine code as this SysML v2 action, and as the PlantUML diagram below it. (The compiler replaced the `continue` by arithmetic on the sign bit.)

```sysml
action def fn_1001d80 {
    doc /* Address 0x1001d80, 60 bytes, 21 instructions, cyclomatic complexity 4, recovery complete. */
    in param_1 : uint32_t;
    out result : int32_t;
    attribute piVar1 : 'int64_t *';
    attribute iVar2 : int32_t;
    first start then d1;
    decide d1;
    first d1 if data_1004278 != 0 then b2;
    first d1 if not (data_1004278 != 0) then m7;
    action b2 {
        assign iVar2 := 0;
        then assign piVar1 := data_1004278;
    }
    first b2 then m3;
    merge m3;
    first m3 then d3;
    decide d3;
    first d3 if load(piVar1 + 8, 4) == param_1 then b4;
    first d3 if not (load(piVar1 + 8, 4) == param_1) then b5;
    action b4 {
        assign result := iVar2;
    }
    first b4 then done;
    action b5 {
        assign iVar2 := iVar2 - shiftRight(toSigned(bitNot(load(piVar1 + 8, 4)), 32), 31);
        then assign piVar1 := toSigned(load(piVar1, 8), 64);
    }
    first b5 then d6;
    decide d6;
    first d6 if piVar1 != 0 then m3;
    first d6 if not (piVar1 != 0) then m7;
    merge m7;
    first m7 then b7;
    action b7 {
        assign result := -1;
    }
    first b7 then done;
}

```

<img src="docs/find.png" width="393" alt="Activity diagram of the same function">

The complete output also has:
- **Structure**: format, processor, sections, libraries, imports and exports as parts, ports and connections.
- **Behaviour**: each function is an `action def` with typed parameters. Code that only nests uses `if`, `while` and `loop`; code that jumps becomes a graph of `decide` and `merge` nodes. Pointer arithmetic is in bytes, memory accesses state their width, and unsigned wrap-around is written out.
- **Data**: global variables with their initial values, read-only tables and text, structures and enumerations from DWARF or PDB.
- **Call graph**, complexity per function, and a `recovery` mark: `complete`, `partial` or `failed`, always with the reason.
- **UI / UX**: extracts GUI and TUI views, widget trees, bounds, menus, keyboard shortcuts, event handlers, styles, landmarks, and navigation transitions across Win32 PE `.rsrc` (`RT_DIALOG`, `RT_MENU`, `RT_ACCELERATOR`, `RT_HTML`) and the resources of 16-bit Windows programs, binary UI containers (Qt RCC `qres`/zlib, Apple `NIBArchive`, Android APK/binary AXML, WinUI XBF/.NET BAML), embedded declarative UI payloads (GTK/Glade XML, Qt `.ui`, QML, WPF/Avalonia XAML, Interface Builder XIB, HTML5), beside-the-binary bundles (`--bundle`: `AppxManifest.xml`, Electron `resources/app.asar`, `.desktop`, sibling `.ui`/`.qml`), imperative GUI frameworks (Win32, Dear ImGui, GTK, Qt, Nuklear, raygui, FLTK, wxWidgets, SDL/GLFW, egui/iced/Slint/Cocoa), and TUI frameworks (ncurses/PDCurses, ratatui, crossterm, Bubble Tea, ANSI/VT100 escapes, box-drawing panels/dropdowns, nano/pico caret/meta bars, word-key hint bars, SGR-4 menu bars, and keyboard dispatch). Emits canonical UI-XML (`-f ui-xml`), Slint (`-f slint`), Qt QML (`-f qml`), SysML v2 `UserInterface`/`UXFlow`, PlantUML, and an interactive HTML wireframe preview.
- **Resources and help**: the texts, icons, pointers, bitmaps and version of Windows programs, and the topics, index words and text of Windows help files (`.hlp`). `--resources DIR` writes the pictures as `.ico`, `.cur` and `.bmp`.
- **Surfaces & Observability**: reports authoritative application fabric (`gui`/`tui`/`cli`/`library`/`firmware`), 3-valued UI observability (`observed`/`partial`/`opaque_runtime`/`none_confirmed` with explicit causes such as WebView2/Chromium hosts, compiled XBF/BAML, or high-entropy packing), CLI UX flags/aliases/siblings, embedded scripting engines (Python, Lua, Tcl, V8/QuickJS/Node, Ruby, Guile, JVM, .NET CLR), plugin loaders/paths, IPC/RPC protocols, and network endpoints (statically or fused from `--ui-capture` and `--har`, or via `scripts/appsurface-fuse.py`). Supports `--redact-secrets` and `--diff --fail-on-breaking`.
- **Security & Protocols**: audits ELF/PE/Mach-O exploit mitigations (PIE, NX, RELRO, stack canary, CFG, Fortify, RWX sections; for the stack canary see [stack protection](#stack-protection)) and AST-level security sinks (format-string, unbounded buffer copies, command injection, unchecked allocations, hardcoded secrets) and Linux libraries whose own functions another library can replace, as SARIF v2.1.0 (`BSSEC001`..`BSSEC008`) and HTML reports; detects ciphers by their complete tables (AES, SHA-256, CRC32) and, marked as a hint only, by short constants (ChaCha20, MD5/SHA-1), embedded PEM certificates, and embedded Protobuf `FileDescriptorProto` wire schemas.

[docs/example](docs/example) has the complete output for [tests/programs/sample.c](tests/programs/sample.c).

### Stack protection

`security.hardening.stack_canary` says whether functions in the file check their stack (`-fstack-protector`, `/GS`):

| JSON | HTML report | Meaning |
|---|---|---|
| `true` | enabled | At least one function has such a check. |
| `false` | disabled | No function has one. |
| missing | unknown | It cannot be told. |

A program that uses the C library of the system imports `__stack_chk_fail` by name if it has checks. Where no name tells, the instructions are searched for them, on x86, x86-64 and arm64. The answer is unknown for static programs for other processors, for compressed programs, for programs of Visual C++ where nothing uses the cookie that each of them contains, and where a comparison was found but not what has to follow it.

The answer is about the whole file. A static program can be `true` because of its C library alone: the static runtime of Visual C++ (`/MT`) and glibc as Linux distributions build it are protected themselves, whatever the options for the program were.

## What it reads

- **Files**: ELF, PE, programs, libraries and drivers for 16-bit Windows (NE), MS-DOS programs (MZ), virtual device drivers (LE), Windows help (`.hlp`), files compressed for Windows setup disks (SZDD, KWAJ, as in `CALC.EX_`), Mach-O (also universal files, `--slice`), WebAssembly (`.wasm` lifted natively, including 128-bit SIMD and multi-value blocks), JVM `.class` and `.jar` bytecode (lifted natively), .NET PE/CLR ECMA-335 CIL assemblies (lifted natively), Intel HEX, Motorola S-Record, object files, static libraries (as a whole, or one file with `--member`), programs packed by PyInstaller or with an archive inside (`tar.gz`, `tar.xz`, `tar`, `zip`; `--unpack` writes what is in them to a directory, `--member` analyses one of the files), raw machine code (`--arch`, `--base`, `--entry`, `--svd`). XCOFF is described without function bodies. Anything else is profiled as data: entropy, regions, embedded files, text.
- **Processors**: all 164 processor variants of Ghidra 12.2 that decompile machine code, plus native WebAssembly lifting; among them x86, ARM, AArch64, MIPS, PowerPC, RISC-V, LoongArch, SPARC, AVR, MSP430, 68000, SuperH, Xtensa, Hexagon, 6502, Z80 and 8051; see `binspec --list-archs`. The tests cover x86, x86_64, ARM, AArch64, MIPS, MIPS64, PowerPC64, RISC-V, LoongArch and WebAssembly; expect more rough edges elsewhere.
- **Names**: symbol tables, C++, Rust and MSVC name mangling, C++ vtables and Itanium RTTI inheritance (`_ZTV*`, `_ZTI*`, `??_7*`), Go `.gopclntab` function tables (even in stripped Go binaries), CMSIS-SVD MMIO peripheral registers (`--svd`), DWARF (including cross-unit references, source `file:line`, non-parameter locals, inlined callees, global variables, composite types injected into decompilation, DWARF-in-Wasm custom sections, and Mach-O `.dSYM` bundles via `--dsym` or automatic discovery), and PDB files (names, source lines, locals, globals, composite types and signatures via `--pdb`).

## Options

| Option | Meaning |
|---|---|
| `-f sysml\|plantuml\|mermaid\|dot\|sarif\|html\|sysml-json\|ui-xml\|slint\|qml\|json\|c` | output format; default `sysml` |
| `-o FILE`, `--output-dir DIR` | write one format to a file, or all formats to a directory |
| `--detail interface` | leave out the function bodies |
| `--detail structure` | only headers, sections, imports, exports, resources and protection flags: decompiles nothing, so even large files take seconds |
| `--function NAME` | only this function, by name or address; Mermaid then shows its control flow |
| `--where ADDRESS` | tell what is at an address, or with `-` in a stack trace on standard input ([more](#what-is-at-this-address)); `-f json` for other tools |
| `--bottlenecks` | look for code that wastes time or loses precision ([more](#where-does-the-time-go)); also with `-f json` and `-f sarif` |
| `--profile FILE` | the same, ranked by what a profiler measured, with the hot functions and statements |
| `--loaded-at ADDRESS` | where the program started in memory, for `--where` and `--profile` with addresses of a running process |
| `--skip-runtime` | omit standard C/C++/OS runtime boilerplate functions |
| `--scan-prologues` | scan executable segments for function prologues (useful for stripped raw firmware) |
| `--svd FILE` | annotate memory-mapped peripheral registers from a CMSIS-SVD XML description |
| `--link FILE` | link companion shared libraries/binaries to resolve cross-module imports and exports (repeatable) |
| `--cache`, `--cache-dir DIR` | reuse cached analysis models on disk for fast repeat exports and diffs |
| `--unpack PATH` | only decompress a file from a Windows setup disk (without this option such a file is unpacked and analysed), or write the files that PyInstaller packed into a program, or that are in an archive inside of it, to a directory |
| `--resources DIR` | only write the icons, pointers, bitmaps, texts and other resources of a Windows program to a directory |
| `--bundle` | inspect sibling files beside the binary (`AppxManifest.xml`, Electron `app.asar`, toolkit DLLs, `.ui`/`.qml`, `.desktop`, CLI siblings) |
| `--ui-capture FILE`, `--har FILE` | fuse live UIA/AT-SPI/Win32/TUI snapshots or HAR 1.2 network captures into the model |
| `--redact-secrets` | idempotently scrub JWTs, API keys, Bearer/Basic tokens, and credential URLs before emission |
| `--mcp` | run as a stdio Model Context Protocol (MCP) JSON-RPC server for AI agents |
| `--max-functions N`, `--timeout SECONDS`, `-j JOBS` | limits; default 120 seconds per function, one process per processor core, at most 16 |
| `--stats` | report on standard error where the time went: phases, repeated readings, slowest functions |
| `--diff OTHER` | semantic diff against a second binary (Markdown, `-f json`, `-f sarif`, or `-f html`); add `--fail-on-breaking` for CI gating. A changed signature of an exported function counts as breaking only if both signatures are known, from debug information or from typed bytecode (WebAssembly, JVM, .NET). If one of them is guessed, the change is listed separately |

`binspec --help` lists the rest. Exit code 0 means that a specification was written, 1 that it was not.

## What is at this address?

A crash report names addresses. `--where` says which function each of them is in, who calls that function, the source line if there is DWARF or PDB information, and the statement of the pseudocode that the instruction belongs to, which also works for stripped programs:

```console
$ binspec app.exe --where 0x140026cf3
$ binspec app.exe --pdb app.pdb --where app.exe+0x26cf3 --where main+0x1a
$ binspec app --where - < stack-trace.txt
```

The trace can come from WinDbg, Visual Studio, gdb, lldb, glibc's `backtrace`, AddressSanitizer, systemd, macOS or Android. Lines about other files are named as such.

- Most systems load programs at a random address. `app.exe+0x26cf3`, `./app(+0x1139)` and `main+0x1a` are independent of it. For a bare address, say where the program started: `--loaded-at 0x7ff61c3a0000`. gdb starts position-independent programs on x86-64 Linux at `0x555555554000`.
- In a trace, all addresses but the innermost one are where a call *returns to*. binspec then describes the call. An address given by hand is taken as it is.
- If the file was renamed, the names in the trace do not match; give the distance alone, as in `--where +0x26cf3`.
- The statement is the one with the nearest instruction at or before the address. Compilers move and merge code, so take it as a hint, especially in optimised programs.
- WebAssembly files get no source lines, even if they have DWARF.
- The whole program is analysed first, to find the callers. `--cache` keeps the result for the next question.

## Where does the time go?

`--bottlenecks` looks for patterns in the recovered algorithms that are slow or imprecise for a reason that can be stated. The program does not run for this, and its source is not needed:

- **Time**: measuring the same text in every round of a loop, repeated calculations, appending by searching for the end, blocks that live for one round, transfers of a few bytes, flushing in a loop, dividing by what stays the same.
- **Precision**: sums that add up in 32 bits, steps such as 0.1 that have no exact binary form, integer divisions that drop a fraction, comparing calculated numbers for equality, formulas that cancel out, values that are narrowed in between, and whether the program multiplies and adds with one rounding, as compilers do on ARM, RISC-V and PowerPC but not on x86-64.

Which of them matter is a question for a profiler. `--profile` takes what one has measured, puts it onto functions and statements, and ranks the findings by it:

```console
$ perf record --call-graph dwarf ./app
$ perf script --no-inline --show-mmap-events > profile.txt
$ binspec app --profile profile.txt
```

- It also reads folded stacks (`main;work;copy 57`) and lines with an address and a count (`app.exe+0x26cf3 57`), which other profilers on Windows and macOS can be made to export.
- "own" is the time in the instructions themselves, "total" includes everything that is called from there. Without recorded callers, time spent in libraries cannot be assigned to the place that calls them.
- Processors report a sample a little late, so the time of a statement can show up at the one after it. The function is more reliable than the statement.
- A finding is a hint. The rules are meant to miss something rather than to report what is fine; loops made of `goto` and code with vector instructions are mostly missed. Whether an imprecise formula hurts depends on the numbers, which binspec does not see.

## How far to trust it

The test suite compiles one C program for 17 platforms, recovers the specification from each binary and checks the facts. For all 17 of them it also *executes* the recovered model with a small interpreter ([tests/replay.py](tests/replay.py)) and compares the output with that of the original program: checksum, linked list, sorting through a callback and text lookup are identical. All SysML output is validated by [Open-MBEE's checker](https://github.com/Open-MBEE/sysml-toolkit) in strict mode.

Still, compiling destroys information that no tool can bring back:

- Names, comments, intent and original types are gone unless there is debug information. The specification says *how* the program works, not *why*.
- Decompilation is a reconstruction. A `partial` function has a reason next to it; `complete` means that nothing suspicious was noticed, not that it was proven right. Check what matters against the program.
- 16-bit programs: Windows finds functions by number, and the names, parameters and constants come from a table of the Windows 3.1 libraries. The parameters of functions inside the program are listed in the order in which they lie on the stack, which for the Pascal convention is the reverse of the source. Pointers without a segment show as numbers where the segment is not known. Overlays, self-loading programs and code that writes jump tables at run time are not followed.
- Packed, encrypted, self-modifying, virtualised (VMProtect and the like) or JIT-compiled code is not unpacked. High entropy and UPX are reported. Python bytecode (`.pyc`) is not decompiled; JVM `.class`/`.jar` and .NET CIL bodies are lifted natively without executing a runtime.
- Variable arguments whose format string is not a compile-time constant (and non-format variadic functions on Apple silicon), and vector instructions, are often recovered incompletely.
- Parameters and results are inferred from use. A result that is only passed on from the last call, and that nothing in the file uses, can be missing; an unused parameter can too, or a leftover register can look like one.
- C++ classes, virtual calls and exceptions appear as the pointer operations they compile to.
- The time limit per function counts real time. On a much slower computer a huge function may hit it, and the output then differs and says so.
- A whole large program is a large model: 800 functions make about 10 MB of SysML. Use `--function` and `--detail interface`. There is no XMI output.

## Law and ethics

Reverse engineering is allowed for some purposes in many countries, for example for interoperability (EU directive 2009/24/EC, article 6), and restricted by licences or law in others. Finding out what applies to you is up to you.

For a clean-room implementation, the output is raw material for the *analysing* team, not a clean document: a function body recovered from machine code can be a derivative of the original. Let that team write its own functional specification, have it reviewed, and give only that to the people who write the new code. `--detail interface` is the better starting point.

## How it works

1. The [`object`](https://github.com/gimli-rs/object) crate reads the file. binspec resolves imports, relocations and unwind tables, and finds functions through symbols, calls, unwind information and pointers.
2. The C++ decompiler of [Ghidra](https://github.com/NationalSecurityAgency/ghidra) turns machine code into structured code. It is linked in without Java and unmodified, except that two orderings no longer depend on memory addresses, that jump tables which turn out not to belong to a jump are dropped, that the merges of a block stay in front of its other operations, that instructions with which compilers stop a program on purpose end a function instead of counting as damage, and that its sorted tables of variables and operations are kept in compact blocks ([ordered.h](cpp/ordered.h)), with all processor descriptions in one compressed pack ([specs](specs)). It runs in worker processes, so that a function that makes it crash, hang or take more than 4 GB does not affect the others (on macOS the memory has no limit).
3. [tree-sitter](https://tree-sitter.github.io) parses the result into a small language-neutral model ([src/ir.rs](src/ir.rs)), which is also the JSON output.
4. The emitters ([src/emit](src/emit)) lower that model to each notation.

## Build

You need Rust 1.85 or later and a C++ compiler:

```console
$ cargo build --release
$ cargo test --profile fast
```

`specs/specs.bin` can be rebuilt from Ghidra's sources: `cargo run --release -p specpack -- PATH_TO_GHIDRA specs/specs.bin`. The result is identical, and [a workflow](.github/workflows/specs.yml) checks that.

binspec is measured on its own executables: `gh workflow run bench.yml --ref BRANCH` starts [bench.yml](.github/workflows/bench.yml), which compares speed, recovery and accuracy with the last release and checks that the number of workers does not change the output. `BINSPEC_CHECK=1` in the environment repeats every reading in a new worker process and names the function whose reading left something behind. `BINSPEC_MEMORY` is the limit of a worker process in KB, on top of what it needs to start.

## Licence

MIT or Apache-2.0, at your choice. The executable contains third-party software, mainly the Ghidra decompiler (Apache-2.0); `binspec --licenses` prints all notices, which are also in [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt). This project is not affiliated with the National Security Agency or the Ghidra project.
