# REA // CTF — Phase 9 Blueprint & Implementation Record

**Scope:** P-code struct/memory-layout recovery, Unicorn micro-execution slice oracle, cryptographic S-box / rolling-permutation / matrix identification. Also covers the audit of Phases 0–8 that came before them.
**Status:** Implemented in `rev_tools/rea-ctf` (active working copy). Not yet mirrored or committed to the clean git repo `../rea-ctf`.
**Verification:** `npm run test:ctf` gives 89/89 in ~13 s. `REA_CTF_LIVE=1 npm run test:ctf` gives 91/91, adding real Ghidra headless P-code in ~45 s.

---

## 0. Pre-Phase-9 audit: defects found and fixed

The suite reported 25/25, but these defects were live:

| #   | Location                               | Defect                                                                                                                                   | Impact                                                                                                                                                           | Fix                                                                                                                             | Regression test                          |
| --- | -------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------- |
| A1  | `binary-sections.mjs` ELF32            | `e_shnum` read as **u32** at 0x30, fusing it with `e_shstrndx` (`3 \| 1<<16`).                                                           | Every real 32-bit ELF returned `[]` sections, so `detect` silently fell back to whole-file entropy (the D2 failure mode).                                        | `readU16(0x30)`. Also skips `SHT_NOBITS`.                                                                                       | ELF32 mock (fails on old code)           |
| A2  | `auto-solve-pipeline.mjs` stage 7      | Duplicate solver renderer prefixed multi-line loop code with one indent. The first line nested inside the template's `if prefix:` block. | Every loop-table constraint crashed z3 with `UnboundLocalError`. Stage 7 printed only stdout, so the crash was **invisible**.                                    | One shared `renderSolverScript()` for `template` and `auto-solve`. Solver stderr is now surfaced.                               | Real-z3 end-to-end recovers `REA{z3!}`   |
| A3  | `ghidra-script-runner.mjs`             | `spawn(..., {shell:true})` with unquoted args on win32.                                                                                  | Any path with spaces split. On this host (`Cyber Security`) **`gscript` and `driver <file.sys>` never worked**. The earlier audit only exercised `driver ioctl`. | Explicit `cmd.exe /d /s /c "…"` with quoted args. Quotes and newlines are rejected. The scratch project dir is removed on exit. | `quoteCmdArg` test + live Ghidra group   |
| A4  | `yara-scan.py` rule `SHA256_Constants` | Bytes 9–16 mistranscribed (`CF 4C 64 B5 15 F8 8D E9` should be `CF FB C0 B5 A5 DB B5 E9`).                                               | `scan` could never detect SHA-256.                                                                                                                               | Corrected from generated, oracle-verified K.                                                                                    | YARA-rule ↔ generated-table cross-check  |
| A5  | `yara-scan.py` output loop             | Pre-4.3 yara-python tuple API (`m.strings[i][0]`). Masked by A4, because no rule ever matched.                                           | Crashed with `TypeError` on the first real match.                                                                                                                | Supports both `StringMatch.instances` and the legacy tuple form.                                                                | `scan` CLI test asserts `Offset: 0xDD30` |
| A6  | `test-ctf-suite.mjs` group 3           | "Zero int3 false-positives" looped over the pattern table and could never fail.                                                          | False assurance.                                                                                                                                                 | Runs the real `traps` CLI on the DLL, with a precondition that the file contains 0xCC.                                          | —                                        |

---

## 1. Architecture

```
                         ┌────────────────────────── ctf.mjs (router) ──────────────────────────┐
                         │  struct            crypto                microexec        auto-solve  │
                         └────┬────────────────┬──────────────────────┬──────────────────┬──────┘
        --pcode               │                │                      │                  │
  ┌───────────────────────────▼──┐   ┌─────────▼──────────┐   ┌───────▼────────┐  stage 3: crypto-tables
  │ ghidra-script-runner (cmd /s) │   │  crypto-tables.mjs │   │ microexec.py   │  stage 7: struct-recovery
  │   └ StructRecover.java        │   │  generated tables  │   │ (Unicorn)      │           + renderSolverScript
  │     high P-code LOAD/STORE    │   │  known-sig scan    │   │ run|probe|     │  stage 8: nonLinearLoops →
  │     → JSONL access records    │   │  generic bijection │   │ invert         │           microexec hand-off
  └───────────────┬───────────────┘   │  MDS circulants    │   └───────▲────────┘
                  │                    └─────────▲──────────┘           │
  ┌───────────────▼────────────────────┐         │ sections+VA   ┌──────┴──────────────────────┐
  │ struct-recovery.mjs                │   binary-sections.mjs   │ constraint-extractor.mjs     │
  │  LayoutModel  ◄─ recoverFromPcode  │   (PE/ELF32/ELF64, VA,  │  loopBody / loopCarriedVars  │
  │               ◄─ recoverFromPseudo │    bits)                │  classifyLoopTransform       │
  │  renderStructsC                    │                         │  unmatchedLoops/nonLinear    │
  └────────────────────────────────────┘                         └──────────────────────────────┘
```

**Ownership rules (per AGENTS.md):**

- `binary-sections.mjs` owns format parsing (sections, VA, bitness). Nobody else re-parses headers.
- `LayoutModel` owns layout semantics. Both producers (P-code JSONL and pseudocode) feed it, and rendering reads only its finalized view.
- `constraint-extractor.mjs` owns solver rendering (`renderSolverScript`). The duplicate in the pipeline is deleted.
- `crypto-tables.mjs` owns cryptographic constants. They are **generated from defining math** and verified against `node:crypto`. Hand-transcribed copies (YARA) are tested against them.

---

## 2. P9.1 — P-code Struct & Memory Layout Recovery

**Files:** `scripts/lib/struct-recovery.mjs`, `scripts/lib/ghidra-scripts/StructRecover.java`

### Producer A: high P-code (authoritative, `--pcode`)

`StructRecover.java` decompiles the selected function (`name`, `0xaddr`, or `*`) with `DecompInterface`. For every `LOAD` and `STORE`, it decomposes the address varnode's def-chain:

| P-code op                                      | Effect                                                                      |
| ---------------------------------------------- | --------------------------------------------------------------------------- |
| `CAST`, `COPY`                                 | pass through                                                                |
| `PTRSUB base, c`                               | `off += c`                                                                  |
| `PTRADD base, i, el`                           | const `i`: `off += i*el`; var `i`: `stride = el`                            |
| `INT_ADD/SUB x, c`                             | `off ±= c` (sign-extended to the varnode size)                              |
| `INT_ADD x, INT_MULT(i, c)` / `INT_LEFT(i, k)` | `stride = c` / `1<<k`                                                       |
| `INT_ADD p, q` (no const)                      | base = the side whose HighVariable is a `Pointer`, `stride = 1`             |
| `LOAD addr'`                                   | recursive decomposition: `path += [parent.off]`, which gives nested structs |
| const / ram varnode                            | `root = "global"`, `off = absolute address`                                 |

Emits JSONL: `{fn, entry, at, root, path[], offset, size, stride, access, dtype}`.

### Producer B: pseudocode (fallback, default)

`PseudoParser` handles these Ghidra C forms:
`*(T *)(base + c)`, `*(T *)((long)base + (long)i * k + c)`, nested `*(T *)(*(U *)(p + a) + b)`, `p[N]` / `p[i]` on declared pointers, `*p`, `p->field_0xNN`, and aliases `v = *(T *)(...)`, `v = (T *)w`, `v = w`.
**C pointer scaling is resolved from declarations and the data model:** `(long *)param_1 + 1` becomes `0x8`, and `(longlong)param_1 + 8` stays bytewise. The data model is LP64 for ELF64, LLP64 for PE64 (`long` = 4), and ILP32 for 32-bit, auto-selected from `detectBinaryFormat().bits`.

### LayoutModel → output

- Struct keys are function-scoped for P-code (`fn::root`), so `lVar1` in two functions is never merged. Child structs are `parent+0xOFF` (negative offsets: `parent-0xOFF`).
- Fields: offset, size (max observed), type (`uintN_t` / `float` / `double` / `void *` / `struct X *`), array `{stride, count}`, r/w counts, `pointsTo`, overlap, and `lowConfidence` when scaling had to be inferred.
- `renderStructsC`: forward declarations, padding, arrays (a trailing array is marked unbounded), and an interior-pointer section for negative offsets.

**CLI:** `struct <binary> <func|0xaddr|*> [--pcode] [--json] [--model lp64|llp64|ilp32]` and `struct --from-file f.c`.
**Live result:** `native_runtime.dll`, `*`, gives 2343 access records → 453 function-scoped structs in 44 s. `__acrt_free_locale::param_1` correctly shows the UCRT locale's pointer fields at 0xe0/0xe8/0xf0/0x100.

---

## 3. P9.2 — Micro-Execution Slice Runner

**File:** `scripts/lib/microexec.py` (Unicorn 2.x). **CLI:** `microexec …` (gated on `import unicorn`).

- **Loaders:** PE (headers + sections at ImageBase+RVA), ELF PT_LOAD (`--rebase` for PIE; Ghidra's default is 0x100000, which the tool tells you), raw `--code HEX` / `--raw FILE` with `--arch {x86,x86_64,arm,arm64} --base`.
- **ABI wiring:** scratch input/output buffers, `--input-reg/--output-reg/--len-reg`, `--reg`, `--mem`, `--input-addr/--output-addr` for globals.
- **Function mode:** if `--until` is omitted, a sentinel return address is pushed (x86) or placed in LR (ARM), and the run stops on return.
- **Determinism:** a `UC_HOOK_MEM_WRITE` undo-log restores memory after every run, including faulted runs. Registers come from a saved context.
- **Externals:** `--stub ADDR=RET` returns `RET` immediately (x86 pops the return address; ARM uses LR).
- **Faults are data, not crashes:** unmapped read/write/fetch → exit 4 with `pc`. Instruction-budget exhaustion → exit 4. `--map-on-fault` maps zero pages instead.
- **Modes:**
  - `probe`: flips each input byte (`^01, ^80, ^5A, ^FF`) and records which outputs change. Classifies the transform as **separable**, **causal** (prefix dependence), or **diffusing**.
  - `invert --target HEX`: separable → per-position 256-entry tables with exact preimages, printable-first, ambiguity reported. Causal → depth-first search with backtracking and a run budget. Diffusing → refuses (exit 3) and recommends `concolic`/`emulate`. Every solution is re-executed and reported `verified`.
- **Performance finding:** Unicorn's `emu_start(timeout=…)` spawns a timer thread per call, about **15 ms/run on Windows versus 0.016 ms** without it. Runs are therefore bounded by `--max-insns` per run plus a whole-job `--deadline-s`. A 15-byte inversion takes 0.77 s instead of 60 s.

**Hand-off:** `extractConstraints()` now returns `unmatchedLoops` and `nonLinearLoops`. Each is the brace-matched body of a loop that touches the input but matches no linear template, classified by ops (`rotate`, `shift`, `multiply`, `modulo`, `sbox_lookup`, `chained_state` via true loop-carried live-in analysis, `xor`, `add`), with the comparison table emitted as `targetHex`. `auto-solve` stage 8 prints a ready `microexec --mode probe` / `invert --target <hex>` command.

---

## 4. P9.3 — Cryptographic Matrix & S-Box Identification

**File:** `scripts/lib/crypto-tables.mjs`. **CLI:** `crypto <binary> [--json] [--no-generic]`. Also `auto-solve` stage 3.

- **Generated tables (no transcription):** AES S-box via GF(2^8) inversion + affine, inverse, Te0/Td0, Rcon, MixColumns and its inverse; SHA-256 K/H from cube and square roots of primes; MD5 T from `sin`; CRC-32 from the polynomial; DES IP generated plus S1; PRESENT; Blowfish P; TEA ±delta; ChaCha sigma/tau; Base64.
- **Encodings searched:** `u8`, `u8w32` (byte tables stored as `int[256]`), `u32le`, `u32be`. Reports `matched/entries`, full or partial, the section, and the **virtual address**.
- **Generic bijection scanner:** O(n) sliding-window distinct-count over u8 and aligned u32 windows. Each permutation is classified as:
  exact AES/inverse · identity · affine `(a·i+b) mod 256` · xor-mask `i^c` · **GF(2)-affine / bit-reversal** · **rolling** `K[(i+r) mod 256]` · output-masked `K[i]^c` · input-masked `K[i^c]` · unknown.
  It reports differential uniformity, Walsh nonlinearity, fixed points, and a strength class. AES gives DU=4 and NL=112.
- **Matrices:** AES MixColumns (forward/inverse, u8/u8w32), plus any 4×4 circulant whose minors are all non-singular over GF(2^8)/0x11b, which makes it **MDS**.
- **Real samples:** the DLL contains SHA-256 K and H in `.rdata` @ `0x18000f330` and the TEA delta in `.text`. The 72 MB EXE contains CRC-32 tables (LE and BE) and a byte **bit-reversal** table (DU=256, correctly identified as GF(2)-linear). Scanning the EXE takes ~2.3 s.

---

## 5. Test coverage map (`scripts/test-ctf-suite.mjs`)

| Group                  | Assertions | Oracle                                                                                                            |
| ---------------------- | ---------- | ----------------------------------------------------------------------------------------------------------------- |
| 1 Formats              | 9          | real PE samples, ELF64 + **ELF32** mocks, PE VA                                                                   |
| 2 Constraints          | 5          | —                                                                                                                 |
| 3 Anti-RE              | 3          | live `traps` CLI on a 0xCC-padded DLL                                                                             |
| 4 IOCTL                | 4          | CTL_CODE math                                                                                                     |
| 5 Pwn                  | 4          | pwntools                                                                                                          |
| 6 CLI gating           | 4          | —                                                                                                                 |
| **7 Crypto constants** | 8          | **node:crypto** AES-128 (FIPS-197 C.1), sha256, md5; CRC check value; YARA cross-check                            |
| **8 Crypto scanner**   | 15         | planted tables in seeded noise, 2 MB pure noise (0 FP), real DLL VA                                               |
| **9 Struct recovery**  | 15         | hand-derived offsets: scaling, aliasing, nesting, arrays, LLP64/LP64, P-code chains, fn-scoping, negative offsets |
| **10 Micro-exec**      | 9          | **real Unicorn** vs JS reference transform; separable + causal inversion; fault/budget/stub                       |
| **11 Hand-off & CLI**  | 13         | **real z3** end-to-end; YARA `scan` live; CLI JSON contracts; cmd quoting                                         |
| **12 Live (opt-in)**   | 2          | **real Ghidra 12.1.3** headless P-code                                                                            |

"100 %" here means every new public function and CLI verb has at least one assertion against an independent oracle. It is **not** line coverage, because no coverage tooling is wired up (see roadmap R5).

---

## 6. Known limits (stated, not hidden)

1. **Pseudocode producer is heuristic.** It is regex plus a recursive term parser, not a C AST. Macro-like Ghidra constructs (`CONCAT44`, `SUB81`, `CARRY4`) and unions are treated as opaque. Use `--pcode` when layout matters.
2. **`microexec` inversion is probe-based.** Dependency classes come from four bit-flips per position, so a transform that depends only on untouched bits can be misclassified. `verified: true` is the ground truth. Thumb mode and big-endian ELF are not supported.
3. **MDS check assumes the AES polynomial 0x11b.** Twofish-style 0x169 matrices are reported only if they also happen to be MDS under 0x11b.
4. **`auto-solve` on a DLL** still falls back to the candidate `main` when no keyword symbol exists. This is pre-existing Phase 8 behaviour, observed on `native_runtime.dll`: stage 7 decompiles nothing.
5. The **clean git mirror (`../rea-ctf`) is untouched**. Copying and committing is left to the owner.

---

## 7. Next roadmap (Phase 10 candidates)

| ID  | Milestone                                                                                                                                                                                       | Why                                                                                              |
| --- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| R1  | **Export-aware candidate selection** for DLL/SO (exports → `DllMain` → largest leaf with input params) instead of `main`                                                                        | Closes limit 4. Today stage 7 is blind on libraries.                                             |
| R2  | **Ghidra type application:** generate a `.gdt` / `DataTypeManager` script from `LayoutModel` and re-decompile with the structs applied                                                          | Turns recovered layouts into cleaner pseudocode, which feeds back into the constraint extractor. |
| R3  | **Automatic slice extraction:** have Ghidra report the loop's basic-block range, compare address, and transformed-buffer varnode, so `microexec` needs no hand-picked `--until`/`--output-addr` | Makes stage 8 fully autonomous.                                                                  |
| R4  | **S-box algebraic fingerprinting:** linear/differential profile → known-cipher candidate (SM4, Camellia, Kuznyechik, Skipjack F-table) without storing the tables                               | Extends recognition to obfuscated and rolled variants of non-AES ciphers.                        |
| R5  | **`c8`/`node --test` coverage reporting** over `scripts/lib` in `test:ctf`                                                                                                                      | Replaces the assertion-count proxy with measured line and branch coverage.                       |
| R6  | **Mirror + CI:** sync to `../rea-ctf`, Conventional Commit per sub-phase, run `test:ctf` in CI with samples via LFS/fixtures                                                                    | Makes regressions of the A1–A6 kind fail in CI rather than in an audit.                          |
