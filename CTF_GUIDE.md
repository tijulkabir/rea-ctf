# REA // CTF Reverse Engineering Manual & Speedrun Playbook

A structured, tactical guide for solving CTF reverse engineering and binary exploitation challenges using the `rea-ctf` toolchain.

---

## The CTF Reversing Pipeline

```text
[Triage]  ──>  [Traps & Recon]  ──>  [Decompile]  ──>  [Solve]
(inspect/detect)  (traps/scan/strings)  (decompile/callgraph)  (template/emulate/hook)
```

---

## Phase 0: Triage & Detection (0–60 Seconds)

Before opening any heavy tools or decompilers, assess the target artifact:

### 1. Identify Architecture & Section Layout

```bash
npm run ctf -- inspect ./challenge.bin
```

**Look for:**

- File format (ELF, PE32+, Mach-O, WASM)
- Architecture (x86_64, ARM64, MIPS, RISC-V)
- Security mitigations (PIE, Canary, NX, ASLR)

### 2. Check for Packing & High Entropy

```bash
npm run ctf -- detect ./challenge.bin
```

- **Entropy > 7.1:** The binary is compressed or encrypted.
- **UPX match:** Run `upx -d challenge.bin` to decompress, then re-inspect.
- **VMProtect / Themida match:** The binary uses bytecode virtualization; prioritize dynamic tracing (`hook`) or symbolic execution (`emulate`).

---

## Phase 1: Static Reconnaissance (1–3 Minutes)

### 1. Extract Strings & Flag Signatures

```bash
npm run ctf -- strings ./challenge.bin "CTF{"
npm run ctf -- strings ./challenge.bin "flag"
npm run ctf -- strings ./challenge.bin "correct"
```

### 2. Identify Anti-Debug & Anti-Analysis Traps

```bash
npm run ctf -- traps ./challenge.bin
```

Catches:

- Linux: `ptrace(PTRACE_TRACEME)`, `/proc/self/status`, `SIGTRAP`
- Windows: `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess`
- Hardware / timing: `rdtsc`, `QueryPerformanceCounter`, `cpuid`, `int 3`

### 3. Scan for Known Cryptographic Constants

```bash
npm run ctf -- scan ./challenge.bin
```

Detects:

- AES S-Boxes (indicates custom or standard AES encryption)
- DES S-Boxes
- RC4 KSA state permutation tables
- Base64 / URL-safe character sets
- MD5 / SHA-256 initialization constants

---

## Phase 2: Flow & Function Mapping (3–5 Minutes)

### 1. Map the Call Hierarchy

```bash
npm run ctf -- callgraph ./challenge.bin main mermaid
```

Paste the generated Mermaid syntax into any Markdown previewer to visualize the call hierarchy from `main` to the validation logic.

### 2. Decompile the Validation Function

```bash
npm run ctf -- decompile ./challenge.bin main
npm run ctf -- decompile ./challenge.bin validate_flag
```

Emits clean, normalized C pseudocode directly to terminal stdout without running a GUI session.

### 3. Trace References (XREFs)

```bash
npm run ctf -- xrefs ./challenge.bin 0x401200
```

Shows every function and code location that calls or references the target address.

---

## Phase 3: Solving & Flag Recovery

### Scenario A: Linear / Algebraic Constraint Verification (Z3)

When the validation function executes sequential XORs, additions, multiplications, or substitutions:

```bash
# Auto-extract constraints from decompiled function into solve.py
npm run ctf -- template ./challenge.bin validate_flag solve.py

# Run the Z3 solver
python solve.py
```

The script automatically models:

- Printable ASCII constraints (`0x20 <= flag[i] <= 0x7E`)
- Known flag prefix / suffix
- Extracted algebraic equations:
  ```python
  s.add(flag[0] ^ 0x42 == 0x05)
  s.add(flag[1] + flag[2] == 0xAD)
  ```

---

### Scenario B: Complex Branching / Opaque Predicates (angr)

When decompilation is obscured by state machines, complex branch trees, or nested hash rounds:

```bash
# Find the address of the "Correct flag!" block
# Find the address of the "Wrong flag!" failure block
npm run ctf -- emulate ./challenge.bin --find 0x401337 --avoid 0x401350 --length 24 --prefix "CTF{"
```

`angr` will explore states symbolically and print the exact stdin byte sequence that reaches the success address.

---

### Scenario C: One-Click Autonomous Solving

For standard CTF crackmes:

```bash
npm run ctf -- auto-solve ./challenge.bin
```

Runs the 6-phase chain:

1. Packing check
2. Anti-debug check
3. Crypto constant scan
4. Heuristic validation function discovery
5. Ghidra headless decompilation & constraint extraction
6. SMT solution execution via Z3

---

## Phase 4: Dynamic Bypass & Runtime Leakage (Frida)

When the binary compares input dynamically or checks for attached debuggers:

### 1. Leak Comparison Arguments (`strcmp` / `memcmp`)

If the binary hashes or encrypts the flag and then calls `strcmp(user_input, target_flag)`:

```bash
npm run ctf -- hook ./challenge.bin strcmp
```

Intercepts all calls to `strcmp`, `strncmp`, `strcasecmp`, `wcscmp`, and `memcmp`, printing cleartext arguments to stdout as they occur.

### 2. Bypass Linux `ptrace` Anti-Debug

```bash
npm run ctf -- hook ./challenge.bin ptrace
```

Replaces `ptrace` calls with a stub returning `0`, neutralizing anti-attach checks.

### 3. Bypass Windows Debugger Checks

```bash
npm run ctf -- hook ./challenge.exe debugger
```

Replaces `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, and hooks `NtQueryInformationProcess` to hide debugger presence.

### 4. Dump Symmetric Crypto Keys

```bash
npm run ctf -- hook ./challenge.bin crypto
```

Hooks OpenSSL `AES_set_encrypt_key`, `EVP_EncryptInit_ex`, and `RC4_set_key` to dump key bytes and IVs when initialized.

### 5. Trace Heap Allocations

```bash
npm run ctf -- hook ./challenge.bin malloc
```

Logs sizes and returned pointers for all `malloc` and `free` operations.

---

## Phase 5: Patch Analysis & Binary Diffing

When given two binaries (e.g. an unpatched service vs. a patched challenge binary):

```bash
npm run ctf -- diff ./original.bin ./patched.bin
```

**Output highlights:**

- File size differences
- Symbols and procedures unique to the original binary
- Newly introduced or modified functions in the patched binary

Focus analysis immediately on newly added or modified routines.

---

## Phase 6: Android APK Reversing (JADX)

For Android crackmes and mobile CTF challenges:

### 1. Interactive Decompiler GUI

```powershell
..\jadx\bin\jadx-gui.bat challenge.apk
```

### 2. Decompile Directly to Java Source

```powershell
..\jadx\bin\jadx.bat -d src_output challenge.apk
```

### 3. Query APK Attack Surface via REA

```bash
# Decode manifest, permissions, and exported activities
node scripts/rea.mjs inspect-android-package challenge.apk

# Search for flag validation classes
node scripts/rea.mjs search-android-classes challenge.apk "FlagValidator"
```

---

## Phase 7: Dataflow Taint Tracking (`taint`)

Trace attacker-controlled input directly to critical sinks without manual disassembly:

```bash
npm run ctf -- taint ./challenge.elf main
```

- **Tracked Sources:** `argv`, `getenv`, `scanf`, `read`, `recv`, `fgets`, `fread`
- **Tracked Sinks:** `system`, `popen`, `exec*`, `strcpy`, `strcat`, `sprintf`, `memcpy`, `gets`
- Highlights vulnerable parameters and code lines for immediate exploit targeting.

---

## Phase 8: Concolic Execution & Symbion (`concolic`)

Bypass complex anti-re or heavy branching checks by running concretely to a state and handing off to symbolic exploration:

```bash
npm run ctf -- concolic ./challenge.elf --symbolize-at 0x4011a0 --find 0x401250 --avoid 0x401270
```

- Supports `--gdb <host:port>` for live gdbserver concrete execution (Symbion).
- Automatically degrades to symbolic execution if no gdb server is present.

---

## Phase 9: OLLVM Control Flow Unflattening (`unflatten`)

De-obfuscate state-machine dispatchers (switch loops) created by OLLVM:

```bash
npm run ctf -- unflatten ./challenge.elf 0x401190 --dispatcher 0x4011c4 --state-off 0x3c
```

- Symbolically recovers true basic block transition edges.
- Exports clean JSON (`cfg_recovered.json`) and Graphviz DOT (`cfg_recovered.dot`).

---

## Phase 10: Headless Ghidra Scripting (`gscript`)

Execute arbitrary FlatProgramAPI Java or Jython scripts in headless Ghidra:

```bash
npm run ctf -- gscript ./challenge.dll FindCryptoRefs.java
npm run ctf -- gscript ./challenge.bin DumpStrings.py
```

- Leverages throwaway projects with automatic `-deleteProject` cleanup.
- Resolves bundled scripts from `scripts/lib/ghidra-scripts/` automatically.

---

## Phase 11: Windows Kernel Driver & IOCTL Analysis (`driver`)

Audit Windows `.sys` kernel drivers and decode IOCTL codes:

```bash
# Decode any IOCTL hex code into DeviceType, Function, Method, and Access
npm run ctf -- driver ioctl 0x222003

# Automatically recover IRP MajorFunction dispatch table from DriverEntry
npm run ctf -- driver ./vuln_driver.sys
```

---

## Phase 12: WASM, eBPF & Firmware Depth (`wasm`, `ebpf`, `fw`)

Analyze modern non-standard architectures:

```bash
# Inspect WebAssembly interfaces, imports, exports, and sections
npm run ctf -- wasm ./module.wasm

# Disassemble raw eBPF bytecode instructions via Capstone
npm run ctf -- ebpf ./probe.bpf

# Scan firmware images for kernel/filesystem regions
npm run ctf -- fw ./firmware.bin
```

---

## Phase 13: Pwn Scaffolding & ROP Chaining (`pwn`, `rop`)

Rapid exploit prototyping and verification:

```bash
# Checksec on ELF or Windows PE binaries
npm run ctf -- pwn checksec ./challenge.elf

# Generate De Bruijn cyclic pattern or find crash offset
npm run ctf -- pwn cyclic --length 128
npm run ctf -- pwn cyclic --find 0x6161616c

# Filter bad characters from shellcode sets
npm run ctf -- pwn badchars --exclude "00 0a 0d 20"

# Format string parameter leak sentinel payload
npm run ctf -- pwn fmtstr --max 20

# Synthesize ROP chain
npm run ctf -- rop ./vuln.elf --call "system,0x601060"
```

---

## Phase 14: Autonomous Solver Pipeline v2 (`auto-solve`)

Single-command autonomous reverse engineering orchestrator:

```bash
npm run ctf -- auto-solve ./challenge.bin
```

**8-Phase Execution:**

1. Per-section packing & entropy triage
2. Trustworthy anti-analysis trap scan
3. YARA crypto constant scan
4. Validation candidate procedure detection
5. Real BFS call graph construction
6. Source-to-sink dataflow taint tracing
7. Headless decompilation + Z3 constraint extraction & solve
8. Concolic / symbolic fallback on thin constraints
