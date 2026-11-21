# rea-ctf

A terminal-first reverse engineering toolchain, CTF binary solver, and MCP server built on top of [morluto/rea](https://github.com/morluto/rea).

Powered by **Ghidra**, **JADX**, **angr**, **Frida**, **YARA**, **pwntools**, and **Z3**.

---

## Overview

`rea-ctf` bridges high-throughput static decompiler engines with automated constraint solvers and dynamic instrumentation. Designed for CTF competitions, malware analysis, and binary exploitation, it offers a dedicated 28-command CLI interface (`npm run ctf`) that handles binary triage, decompilation, anti-debug detection, symbolic execution, and automated constraint solving directly from your terminal.

In addition to native ELF, PE, and Mach-O binaries, `rea-ctf` includes complete support for Android APKs, Electron applications, .NET CIL assemblies, and Web bundles.

---

## Core Capabilities

- **Headless Decompilation & Disassembly:** Ghidra analysis executed in headless mode, emitting normalized C pseudocode or raw assembly instructions directly to stdout.
- **Fast Binary Triage & Packing Detection:** Extracts architecture, sections, entrypoints, and Shannon entropy. Automatically identifies signatures for UPX, VMProtect, Themida, ASPack, Enigma, MPRESS, and PyInstaller.
- **Automated SMT Solver Scaffolding:** Decompiles target validation functions, extracts algebraic equations (XOR chains, addition, multiplication, direct equality), and writes fully runnable Z3 Python scripts.
- **Symbolic Execution:** Integrated `angr` wrapper to explore binary state space and solve for inputs reaching target winning branches.
- **Anti-Debug & Trap Scanning:** Statically identifies anti-reversing mechanisms including `ptrace`, `IsDebuggerPresent`, `NtQueryInformationProcess`, timing probes (`rdtsc`, `QueryPerformanceCounter`), and interrupt traps (`int 3`, `int 2d`).
- **Pre-Built Dynamic Instrumentation:** One-command Frida recipes for cleartext `strcmp`/`memcmp` leakage, anti-debug bypass, cryptographic key dumping, and heap allocation tracking.
- **Cryptographic Constant Scanning:** Embedded YARA scanning for AES S-Boxes, DES S-Boxes, RC4 KSA, Base64 tables, MD5/SHA256 constants, and CTF flag formats.
- **Autonomous Auto-Solve Pipeline:** 6-phase chain (Triage → Trap Scan → Crypto Scan → Target Function Selection → Ghidra Decompile → Z3 SMT Solve) that analyzes and solves binaries in seconds.
- **Android APK Reverse Engineering:** Full JADX headless MCP bridge integration plus standalone JADX CLI/GUI execution for Dalvik bytecode, manifest decoding, and attack-surface mapping.
- **Multi-Agent MCP Integration:** Registers 207 reverse engineering tools across Antigravity, Claude Code, Cursor, VS Code, Codex, and other AI assistants.

---

## Installation & Setup

### Prerequisites

- **Node.js:** `^22.19.0 || ^24.11.0 || >=26.0.0`
- **Java:** JDK 21+ (required for Ghidra and JADX)
- **Python:** 3.10+ with `angr`, `z3-solver`, `pwntools`, and `yara-python`

### Quick Setup (Windows PowerShell)

```powershell
.\bootstrap.ps1
```

### Quick Setup (Linux: Kali / Debian / Ubuntu)

```bash
chmod +x bootstrap.sh && ./bootstrap.sh
```

---

## Command Reference

Run commands via `npm run ctf -- <command> [arguments]`:

| Command      | Arguments                                | Category       | Description                                                                                                 |
| :----------- | :--------------------------------------- | :------------- | :---------------------------------------------------------------------------------------------------------- |
| `inspect`    | `<binary>`                               | Triage         | File format, architecture, section layout, entropy, and entrypoint.                                         |
| `detect`     | `<binary>`                               | Triage         | Per-section Shannon entropy and packer signatures (UPX, VMProtect, Themida, ASPack, PyInstaller).           |
| `decompile`  | `<binary> <symbol\|addr>`                | Static         | Decompiles target function via Ghidra and outputs normalized C pseudocode.                                  |
| `disasm`     | `<binary> <symbol\|addr>`                | Static         | Dumps raw disassembly instructions for the specified address or symbol.                                     |
| `strings`    | `<binary> [query]`                       | Search         | Searches string literals, symbols, and imports with optional text filtering.                                |
| `xrefs`      | `<binary> <symbol\|addr>`                | Static         | Resolves incoming and outgoing cross-references for a symbol or address.                                    |
| `callgraph`  | `<binary> [func] [mermaid\|dot] [depth]` | Visual         | Truthful BFS callee traversal rendered in Mermaid markdown or Graphviz DOT.                                 |
| `taint`      | `<binary> [func]`                        | Static         | Intra/inter-procedural dataflow taint tracking from input sources to sinks.                                 |
| `pwn`        | `<subcmd> [args]`                        | Exploitation   | Checksec (ELF/PE), De Bruijn cyclic generator/offset, badchars, fmtstr helper.                              |
| `rop`        | `<binary> [--call <func,args>]`          | Exploitation   | ROP gadget identification and automatic return-oriented chain synthesis.                                    |
| `concolic`   | `<binary> [options]`                     | Solver         | Symbion concrete-to-symbolic execution via gdbserver or standalone angr.                                    |
| `unflatten`  | `<binary> <func> [options]`              | Deobfuscation  | OLLVM control flow dispatcher state-variable recovery and CFG unflattening.                                 |
| `gscript`    | `<binary> <script> [args]`               | Scripting      | Headless FlatProgramAPI script runner for custom Ghidra Java/Python scripts.                                |
| `driver`     | `<sys> \| ioctl <0xcode>`                | Kernel         | Windows kernel driver MajorFunction table recovery and IOCTL decoder.                                       |
| `wasm`       | `<module.wasm>`                          | Multi-arch     | WebAssembly module analysis, section inventory, and export/import checks.                                   |
| `fw`         | `<firmware.bin>`                         | Firmware       | Firmware header inspection and partition candidate identification.                                          |
| `ebpf`       | `<bytecode.bin>`                         | Kernel         | Raw eBPF bytecode disassembler via Capstone.                                                                |
| `traps`      | `<binary>`                               | Recon          | Anti-debug APIs, timing probes, and hardware trap instructions (de-noised).                                 |
| `scan`       | `<binary> [--rules <file>]`              | Recon          | YARA scan for crypto constants (AES S-Boxes, Base64, hashes, flag formats).                                 |
| `crypto`     | `<binary> [--json]`                      | Recon / Crypto | Mathematical scanner for S-boxes, rolling/affine permutations, and 4x4 MDS matrices.                        |
| `struct`     | `<binary> [func] [--pcode]`              | Static / Type  | Recovers C struct definitions and field offsets from P-code or decompiled pseudocode.                       |
| `microexec`  | `<binary> <start,end> [probe\|invert]`   | Emulation      | Black-box basic-block slice emulation via Unicorn with separable/causal inversion.                          |
| `template`   | `<binary> [func] [out.py]`               | Solver         | Generates a Z3 solver script; auto-extracts constraints if a function is supplied.                          |
| `emulate`    | `<binary> [options]`                     | Solver         | Symbolic execution via `angr` (`--find`, `--avoid`, `--length`, `--prefix`).                                |
| `hook`       | `<binary> <recipe>`                      | Dynamic        | Injects pre-built Frida hooks: `strcmp`, `ptrace`, `debugger`, `crypto`, `malloc`.                          |
| `diff`       | `<binaryA> <binaryB> [func]`             | Comparison     | Compares binary procedures, unique symbols, and decompiled pseudocode.                                      |
| `auto-solve` | `<binary>`                               | Pipeline       | Autonomous 8-phase chain (triage -> traps -> crypto -> candidate -> callgraph -> taint -> SMT -> concolic). |
| `doctor`     |                                          | Diagnostics    | Verifies Ghidra, Java, JADX, angr, z3, pwntools, yara, capstone, unicorn, and upx.                          |

---

## Detailed Usage & Examples

### 1. Triage & Packing Detection

```bash
# General layout inspection
npm run ctf -- inspect ./challenge.elf

# Check if binary is packed or compressed
npm run ctf -- detect ./challenge.exe

# Search for flag indicators
npm run ctf -- strings ./challenge.elf "CTF{"
```

### 2. Decompilation & Call Graphs

```bash
# Decompile the main validation function
npm run ctf -- decompile ./challenge.elf validate_flag

# Render a Mermaid call graph for documentation
npm run ctf -- callgraph ./challenge.elf main mermaid
```

### 3. Anti-Analysis & Dynamic Hooks

```bash
# Detect evasion mechanisms before running the target
npm run ctf -- traps ./challenge.elf

# Run target with Frida hook to leak cleartext string comparisons
npm run ctf -- hook ./challenge.elf strcmp

# Run target with ptrace anti-debug bypass
npm run ctf -- hook ./challenge.elf ptrace
```

### 4. Constraint Solving & Symbolic Execution

```bash
# Auto-extract constraints from decompiled function into a Z3 script
npm run ctf -- template ./challenge.elf check_key solve.py
python solve.py

# Use angr to solve for the input that reaches the success address
npm run ctf -- emulate ./challenge.elf --find 0x401337 --avoid 0x401350 --length 24 --prefix "CTF{"

# Run the complete autonomous pipeline
npm run ctf -- auto-solve ./challenge.elf
```

### 5. Binary Diffing

```bash
# Identify modifications between an original binary and a patched binary
npm run ctf -- diff ./original.elf ./patched.elf
```

---

## Android Security Analysis (JADX)

`rea-ctf` integrates directly with JADX for mobile reversing:

```bash
# Inspect APK manifest, permissions, exported components, and attack surface
node scripts/rea.mjs inspect-android-package ./target.apk

# Query class inventories
node scripts/rea.mjs search-android-classes ./target.apk "MainActivity"

# Trace cross-references within DEX bytecode
node scripts/rea.mjs trace-android-references ./target.apk "com.example.app.SecretValidator"
```

---

## Application Security Mode

For non-native targets:

```bash
# Electron / Node.js AST and IPC channel reconstruction
node scripts/rea.mjs analyze-javascript-application ./extracted-app

# .NET / C# CIL metadata and native P/Invoke boundary inspection
node scripts/rea.mjs inspect-managed-artifact ./target.dll

# Recover formatted JavaScript sources with source map provenance
node scripts/rea.mjs recover-javascript-sources ./bundle.js
```

---

## Engine Discovery Order

The runtime discovers analysis engines automatically:

1. `$GHIDRA_INSTALL_DIR` environment variable
2. Local workspace directories (`../ghidra` or `./ghidra`)
3. Standard Linux system paths (`/usr/share/ghidra`, `/opt/ghidra`)
4. Standard Windows paths (`C:\tools\ghidra`, `C:\Program Files\ghidra`)
5. `$REA_JADX_MCP_JAR` environment variable or local `../jadx/jadx-headless-mcp-0.7.1-all.jar`
6. Local IDA Pro / IDA Free detection via `config/ida-mcp.json`

---

## Upstream Synchronization

This repository is maintained as an extended downstream distribution of [morluto/rea](https://github.com/morluto/rea). Original documentation is preserved in [README_UPSTREAM.md](README_UPSTREAM.md).

```bash
git remote add upstream https://github.com/morluto/rea.git
git fetch upstream
git merge upstream/main
```

---

## License

- **REA Engine:** MIT License © [morluto](https://github.com/morluto/rea)
- **Ghidra Engine:** Apache 2.0 License © [National Security Agency](https://github.com/NationalSecurityAgency/ghidra)
- **JADX Engine:** Apache 2.0 License © [Skylot](https://github.com/skylot/jadx)
