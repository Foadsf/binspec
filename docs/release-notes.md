Point `binspec` at any binary and get its architecture, interfaces and algorithms as SysML v2, PlantUML, Mermaid, Graphviz DOT, SARIF v2.1.0, JSON or C-like pseudocode, or compare two binaries semantically with `--diff`. Each file below is the complete program: download the one for your computer and run it.

### Highlights in v0.3.0

- **DWARF and PDB type injection into Ghidra**: structs, unions and enums from DWARF and PDB are registered directly into Ghidra's `TypeFactory` (topologically ordered for nested fields) so decompiled functions recover named struct field accesses (`pt->x`, `pt->y`) instead of raw pointer arithmetic.
- **DWARF and PDB global variable recovery**: extracts `DW_TAG_variable` (`DW_OP_addr`) and PDB `S_GDATA32`/`S_LDATA32` global variable names, types and sizes.
- **Native WebAssembly v1 lifting**: pure-Rust decoder and structured control-flow lifter turns `.wasm` modules directly into `ir::Model` and every output format without requiring a SLEIGH spec.
- **Platform accuracy**: adds UTF-16LE wide string extraction and wide `wprintf`/`fwprintf`/`swprintf` format recovery, Win32 32-bit `__stdcall` API prototypes, Mach-O compact `__unwind_info` parsing, Windows ARM64/ARM packed `.pdata`/`.xdata` function lengths, C++ vtable recovery (Itanium `_ZTV*` and MSVC `??_7*`), and `--skip-runtime` CRT filtering.
- **Performance and scalability**: single-parse binary snapshot handoff to workers (eliminates repeated binary/DWARF/PDB parsing across N workers), streaming work-stealing function discovery with deterministic fixed-point convergence, zero-clone read-only AST walks (`walk_ref`), `HashMap` indexing in SysML emission and import deduplication, Myers `O((N+M)D)` line diff with address-normalized stripped matching and Jaccard similarity fallback, and `--cache` / `--cache-dir` disk caching.
- **New formats and Rust library crate**: adds Graphviz DOT (`-f dot`), SARIF v2.1.0 (`-f sarif` for both binary analysis and `--diff`), and a public Rust library crate (`src/lib.rs`, `binspec::analyze_file`) with an in-process worker transport.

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
