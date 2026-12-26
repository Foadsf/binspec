Point `binspec` at any binary and get its architecture, interfaces and algorithms as SysML v2, PlantUML, Mermaid, JSON or C-like pseudocode, or compare two binaries semantically with `--diff`. Each file below is the complete program: download the one for your computer and run it.

### Highlights in this release

- **Semantic binary diff (`--diff OTHER`)**: compares libraries, sections, imports, exports, data types, globals, and function signatures/bodies (including moved stripped functions) in Markdown or JSON (`binspec-diff/1`).
- **Format-string variadic argument recovery**: recovers floating-point `printf`/`scanf` arguments on all targets and stack-passed variadic arguments on Apple silicon (`sample.aarch64-macos` now passes replay alongside all other 16 platforms).
- **Full PDB types and signatures (`--pdb`)**: extracts structs, unions, enums, field offsets, return types, and parameter names/types from TPI/IPI streams.
- **Data vs. function imports (`kind: "data" | "function"`)**: distinguishes imported data symbols such as `stderr` from callable functions across JSON, SysML v2, PlantUML, and Mermaid.
- **Mach-O and DWARF fixes**: supports Mach-O `__eh_frame`, `__debug_*`, `__const` pointer tables, `.dSYM` bundles (`--dsym` and automatic discovery), cross-CU DWARF `DW_FORM_ref_addr`, and DWARF 2/3 `DW_OP_plus_uconst` member offsets.
- **Correctness and hardening**: fixes C-lifter comments/2D arrays/postfix updates, SysML mixed signed/unsigned conversions and step-name collisions, PlantUML C struct links and clipped condition parentheses, `.rodata` string newline/tab truncation, `.fini` naming, RISC-V `gp` phantom globals, `noreturn` preservation, and jump-table warning reporting.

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
