Point `binspec` at any binary and get its architecture, interfaces and algorithms as SysML v2, PlantUML, Mermaid, Graphviz DOT, SARIF v2.1.0, interactive HTML, SysML v2 JSON-API, JSON or C-like pseudocode, link multi-binary systems with `--link`, compare two binaries semantically with `--diff`, or connect AI agents over stdio MCP (`--mcp`). Each file below is the complete program: download the one for your computer and run it.

### Highlights in v0.5.0

- **Deterministic typed globals across scheduling and platforms**: locks injected DWARF/PDB/SVD global symbols in Ghidra (`Varnode::typelock | Varnode::namelock`) inside `bs_add_global`, eliminating cross-function type-propagation order drift between `-j 1`, `-j N`, Linux, and Windows.
- **DWARF/PDB source lines, non-parameter locals, inlined callees, and C++ RTTI inheritance**: extracts `file:line` source locations, scoped non-parameter locals, and inlined callee names from DWARF and PDB debug info, and parses Itanium `_ZTI*` (`__si_class_type_info` and `__vmi_class_type_info`) base classes into `Vtable::bases` across JSON, SysML v2, PlantUML, and HTML.
- **Embedded firmware loaders and CMSIS-SVD MMIO annotation (`--svd`)**: auto-detects and decodes Intel HEX and Motorola S-Record firmware containers, and parses CMSIS-SVD XML peripheral descriptions (including `derivedFrom` inheritance and register arrays) to inject named MMIO registers directly into decompilation.
- **WebAssembly 128-bit SIMD, multi-value blocks, and stripped pattern recognition**: decodes Wasm `0xfd` SIMD instructions with exact immediate handling and multi-value block/loop/if signatures, and identifies common stripped CRT/libc patterns (`crt:*`, `libc:strlen`, `libc:memset`, `libc:memcpy`, `libc:strcmp`).
- **Multi-binary system linking (`--link`)**: analyses an application together with companion shared libraries/binaries, resolves cross-module imports to exports, and emits unified `binspec-system/1` JSON, strict SysML v2 `LinkedSystem` models, Graphviz DOT, and interactive HTML reports.
- **Performance and transport upgrades**: parallelizes `assemble()` and `emit::sysml` lowering with deterministic ordering, upgrades worker IPC to 4-byte length-prefixed binary frames, derives `Clone` on IR models (removing JSON-roundtrip cloning in `mcp.rs`), and enables persistent disk caching in `--mcp`.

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
