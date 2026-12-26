Point `binspec` at any binary and get its architecture, interfaces and algorithms as SysML v2, PlantUML, Mermaid, Graphviz DOT, SARIF v2.1.0, interactive HTML, SysML v2 JSON-API, JSON or C-like pseudocode, compare two binaries semantically with `--diff`, or connect AI agents over stdio MCP (`--mcp`). Each file below is the complete program: download the one for your computer and run it.

### Highlights in v0.4.0

- **Exact struct field types and byte offsets in SysML v2**: `lower::Types` and `emit::sysml` resolve debug struct/union field types and numeric byte offsets (`toSigned(load(pt + 4, 4), 32)` instead of symbolic `fieldOffset(...)` with guessed width), and `settle_unsigned` receives real type sizes and callee return types.
- **Ghidra global symbol injection & static format-string recovery**: registers DWARF/PDB typed globals into Ghidra's global scope (`bs_add_global`), and extends call-site format-string recovery to statically linked `printf`/`__mingw_printf` symbols and GOT-loaded format pointers (`CPUI_LOAD`).
- **Go `.gopclntab` & stripped-firmware prologue scanning**: parses Go 1.2 through 1.20+ `.gopclntab`/`__gopclntab` tables to recover function names and sizes in stripped Go executables, and adds `--scan-prologues` for stripped x86, x86_64, AArch64, ARM Thumb, and RISC-V raw firmware.
- **WebAssembly element tables & DWARF-in-Wasm**: parses Wasm element sections (`id=9`) to resolve `call_indirect` targets into the call graph and extracts debug types from embedded `.debug_*` custom sections.
- **Performance upgrades**: reuses `thread_local!` tree-sitter `Parser` instances, lifts C ASTs inside parallel worker processes (`Output::lifted`), shares SysML type/return/field maps via `Rc` with zero per-function cloning, and guards Ghidra static init and `parse_C` with `std::call_once` and `std::mutex`.
- **Interactive HTML, SysML v2 JSON-API, C++ vtables in SysML/PlantUML, and MCP server (`--mcp`)**: adds `-f html` (single-file searchable report and diff viewer), `-f sysml-json` (deterministic RFC 4122 UUID SysML v2 API payload), vtable rendering in SysML v2 and PlantUML, built-in stdio MCP server (`analyze_binary`, `list_functions`, `decompile_function`, `inspect_types`, `diff_binaries`), and `scripts/bench.py`.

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
