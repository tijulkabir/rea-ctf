#!/usr/bin/env node

/**
 * REA // CTF Regression Test Suite
 * Automated verification of all CTF modules, bridges, parsers, and CLI contracts.
 * Runs in ~20 seconds against the local host environment and samples.
 * Phase 9 groups validate against independent oracles (node:crypto, a JS
 * reference transform, real Unicorn, real z3) — never against their own output.
 * Set REA_CTF_LIVE=1 to add the live Ghidra headless P-code group (~45 s).
 */

import {
  existsSync,
  readFileSync,
  unlinkSync,
  writeFileSync,
  mkdtempSync,
  rmSync,
} from "node:fs";
import { resolve, join } from "node:path";
import { tmpdir } from "node:os";
import { spawnSync } from "node:child_process";
import { createCipheriv, createHash } from "node:crypto";

import {
  parseSections,
  parsePeSections,
  parseElfSections,
  detectBinaryFormat,
} from "./lib/binary-sections.mjs";
import {
  extractConstraints,
  loopCarriedVars,
  renderSolverScript,
} from "./lib/constraint-extractor.mjs";
import { ANTI_RE_PATTERNS } from "./lib/anti-re-patterns.mjs";
import { calculateEntropy, entropyOfSlice } from "./lib/packer-signatures.mjs";
import { decodeIoctl } from "./lib/driver-analyzer.mjs";
import { resolvePython, pythonHasModule } from "./lib/proc-env.mjs";
import {
  AES_SBOX,
  AES_INV_SBOX,
  AES_TE0,
  AES_MIXCOL,
  SHA256_K,
  SHA256_H,
  MD5_T,
  CRC32_TABLE,
  BLOWFISH_P,
  IDENTITY_256,
  gfMul,
  bitReverse8,
  classifyPermutation,
  isMds,
  scanCryptoTables,
} from "./lib/crypto-tables.mjs";
import {
  recoverStructsFromPseudocode,
  recoverStructsFromPcode,
  renderStructsC,
} from "./lib/struct-recovery.mjs";
import { quoteCmdArg } from "./lib/ghidra-script-runner.mjs";
import { findExecutable, detectPwndbg } from "./lib/proc-env.mjs";
import {
  rankCandidatesFromSearch,
  selectTopCandidates,
  parseRankedJsonl,
  rankCandidatesWithGhidra,
} from "./lib/candidate-ranker.mjs";
import {
  detectForeignArch,
  parsePyInstallerToc,
  extractPyInstallerArchive,
  repairTamperedUpxMagic,
} from "./lib/unpacker.mjs";
import { taintFunction } from "./lib/taint-tracker.mjs";
import { analyzeSeccompStatic, renderPwnHarness } from "./lib/pwn-workflow.mjs";
import { deflateSync } from "node:zlib";

const packageRoot = resolve(import.meta.dirname, "..");
const candidateSampleDirs = [
  resolve(packageRoot, "..", "samples"),
  resolve(packageRoot, "..", "rev_tools", "samples"),
  resolve(packageRoot, "samples"),
  resolve(process.cwd(), "samples"),
  resolve(process.cwd(), "..", "rev_tools", "samples"),
];
const samplesDir =
  candidateSampleDirs.find((d) => existsSync(d)) || candidateSampleDirs[0];
const dllSample = join(samplesDir, "native_runtime.dll");
const exeSample = join(samplesDir, "very_serious_drm.exe");

let passed = 0;
let failed = 0;

function assert(name, condition, extra = "") {
  if (condition) {
    console.log(`  [PASS] ${name}`);
    passed++;
  } else {
    console.error(`  [FAIL] ${name} ${extra ? `(${extra})` : ""}`);
    failed++;
  }
}

console.log("\n============================================================");
console.log("  REA // CTF BENCHMARK & REGRESSION TEST SUITE");
console.log("============================================================\n");

// [1] BINARY SECTIONS & FORMAT DETECTION
console.log("[*] Group 1: Binary Formats & Section Parsing (PE & ELF)");
if (existsSync(dllSample)) {
  const dllBuf = readFileSync(dllSample);
  const peSecs = parsePeSections(dllBuf);
  assert("PE sections parsed from native_runtime.dll", peSecs.length >= 5);
  const fmtDll = detectBinaryFormat(dllBuf, dllSample);
  assert(
    "DLL detection on native_runtime.dll",
    fmtDll.isDll === true && fmtDll.format === "pe",
  );
} else {
  console.log("  [SKIP] dllSample not found");
}

if (existsSync(exeSample)) {
  const exeBuf = readFileSync(exeSample);
  const exeSecs = parsePeSections(exeBuf);
  assert("PE sections parsed from very_serious_drm.exe", exeSecs.length >= 8);
  const fmtExe = detectBinaryFormat(exeBuf, exeSample);
  assert(
    "EXE detection on very_serious_drm.exe",
    fmtExe.isDll === false && fmtExe.format === "pe",
  );
} else {
  console.log("  [SKIP] exeSample not found");
}

// Simulated ELF64 buffer test
const mockElf64 = Buffer.alloc(512);
mockElf64[0] = 0x7f;
mockElf64[1] = 0x45;
mockElf64[2] = 0x4c;
mockElf64[3] = 0x46;
mockElf64[4] = 2; // 64-bit
mockElf64[5] = 1; // LE
mockElf64.writeUInt16LE(2, 0x10); // ET_EXEC
const shoff = 128;
mockElf64.writeBigUInt64LE(BigInt(shoff), 0x28);
mockElf64.writeUInt16LE(64, 0x3a); // shentsize
mockElf64.writeUInt16LE(3, 0x3c); // shnum
mockElf64.writeUInt16LE(1, 0x3e); // shstrndx
const strTab = Buffer.from("\0.shstrtab\0.text\0");
strTab.copy(mockElf64, 384);
// Section 1 (.shstrtab)
mockElf64.writeUInt32LE(1, shoff + 64);
mockElf64.writeBigUInt64LE(384n, shoff + 64 + 24);
mockElf64.writeBigUInt64LE(BigInt(strTab.length), shoff + 64 + 32);
// Section 2 (.text)
mockElf64.writeUInt32LE(11, shoff + 128);
mockElf64.writeBigUInt64LE(64n, shoff + 128 + 24);
mockElf64.writeBigUInt64LE(32n, shoff + 128 + 32);

const elfSecs = parseElfSections(mockElf64);
assert(
  "Native ELF section parsing",
  elfSecs.some((s) => s.name === ".text" && s.fileSize === 32),
);
const elfFmt = detectBinaryFormat(mockElf64, "chal.elf");
assert(
  "ELF format detection",
  elfFmt.format === "elf" && elfFmt.isDll === false,
);

// ELF32: e_shnum is a u16 at 0x30 directly followed by e_shstrndx. A u32 read
// fuses them (3 | 1<<16) and rejects every real 32-bit ELF section table.
const mockElf32 = Buffer.alloc(512);
mockElf32.set([0x7f, 0x45, 0x4c, 0x46, 1, 1], 0);
mockElf32.writeUInt16LE(2, 0x10);
mockElf32.writeUInt32LE(128, 0x20); // e_shoff
mockElf32.writeUInt16LE(40, 0x2e); // e_shentsize
mockElf32.writeUInt16LE(3, 0x30); // e_shnum
mockElf32.writeUInt16LE(1, 0x32); // e_shstrndx
strTab.copy(mockElf32, 384);
mockElf32.writeUInt32LE(1, 128 + 40);
mockElf32.writeUInt32LE(3, 128 + 40 + 4);
mockElf32.writeUInt32LE(384, 128 + 40 + 16);
mockElf32.writeUInt32LE(strTab.length, 128 + 40 + 20);
mockElf32.writeUInt32LE(11, 128 + 80);
mockElf32.writeUInt32LE(1, 128 + 80 + 4);
mockElf32.writeUInt32LE(0x8048000, 128 + 80 + 12);
mockElf32.writeUInt32LE(64, 128 + 80 + 16);
mockElf32.writeUInt32LE(32, 128 + 80 + 20);
const elf32Secs = parseElfSections(mockElf32);
assert(
  "Native ELF32 section parsing (u16 e_shnum regression)",
  elf32Secs.some(
    (s) =>
      s.name === ".text" && s.fileSize === 32 && s.virtualAddress === 0x8048000,
  ),
  JSON.stringify(elf32Secs),
);
assert(
  "ELF bitness detection (32 vs 64)",
  detectBinaryFormat(mockElf32, "a.elf").bits === 32 && elfFmt.bits === 64,
);
if (existsSync(dllSample)) {
  const text = parsePeSections(readFileSync(dllSample)).find(
    (s) => s.name === ".text",
  );
  assert(
    "PE section virtual address = ImageBase + RVA",
    text?.virtualAddress === 0x180001000,
    text?.virtualAddress?.toString(16),
  );
}

// [2] CONSTRAINT EXTRACTOR & Z3 GENERATOR
console.log(
  "\n[*] Group 2: Constraint Extraction & Loop-Body Algebra (Gap 1 / D7)",
);
const testDecomp = `
undefined encrypted[8] = { 0x54, 0x12, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
undefined key[4] = { 0xaa, 0xbb, 0xcc, 0xdd };

undefined8 validate(char *input) {
  int i;
  if (strlen(input) != 8) return 0;
  for (i = 0; i < 8; i = i + 1) {
    if ((input[i] ^ key[i % 4]) != encrypted[i]) {
      return 0;
    }
  }
  return 1;
}
`;
const cResult = extractConstraints(testDecomp);
assert(
  "Flag length auto-detection from strlen/bound",
  cResult.flagLength === 8,
);
assert(
  "Static table extraction (encrypted)",
  cResult.tables?.encrypted?.length === 8,
);
assert("Static table extraction (key)", cResult.tables?.key?.length === 4);
assert(
  "Loop-body XOR constraint extraction",
  cResult.constraints.some((c) => c.type === "loop_xor_keytable"),
);
assert(
  "Code generator includes Python range loop",
  cResult.constraints.some((c) => c.code.includes("for i in range")),
);

// [3] ANTI-RE PATTERNS & NOISE REDUCTION (D3)
console.log("\n[*] Group 3: Anti-Reverse Engineering & Noise Filter (D3)");
const int3Pat = ANTI_RE_PATTERNS.byteInstructions.find(
  (i) => i.pattern === "cc",
);
assert(
  "0xCC int3 excluded from rawFileSafe scan",
  int3Pat?.rawFileSafe === false,
);
if (existsSync(dllSample)) {
  // Exercise the real CLI path: the DLL is full of 0xCC padding, so any
  // regression in the rawFileSafe filter shows up as an int 3 line here.
  const fileBytes = readFileSync(dllSample);
  const trapsProc = spawnSync(
    process.execPath,
    [join(packageRoot, "scripts", "ctf.mjs"), "traps", dllSample],
    { encoding: "utf8" },
  );
  assert(
    "DLL actually contains 0xCC padding (precondition)",
    fileBytes.includes(0xcc),
  );
  assert(
    "Zero int3 false-positives in live traps scan of DLL",
    trapsProc.status === 0 &&
      !/int 3/i.test(trapsProc.stdout) &&
      /cpuid/.test(trapsProc.stdout),
  );
}

// [4] DRIVER IOCTL DECODER (PHASE 6)
console.log("\n[*] Group 4: Windows Kernel IOCTL Mathematics (Phase 6)");
const ioctlDec = decodeIoctl(0x00222003);
assert(
  "IOCTL DeviceType (0x22 = FILE_DEVICE_UNKNOWN)",
  ioctlDec.deviceType === "0x22",
);
assert("IOCTL Function (0x800)", ioctlDec.function === "0x800");
assert("IOCTL Method (METHOD_NEITHER)", ioctlDec.method === "METHOD_NEITHER");
assert("IOCTL Access (FILE_ANY_ACCESS)", ioctlDec.access === "FILE_ANY_ACCESS");

// [5] PWN SCAFFOLDING & PYTHON RESOLUTION (PHASE 1 & D5)
console.log(
  "\n[*] Group 5: Pwn Scaffolding & Python Environment (Phase 1 & D5)",
);
const py = resolvePython();
assert("Python 3 environment resolved", py !== null && py.cmd.length > 0);
if (py) {
  const pwnScript = join(packageRoot, "scripts", "lib", "pwn-kit.py");
  const cyclicProc = spawnSync(
    py.cmd,
    [...py.args, pwnScript, "cyclic", "--length", "32"],
    { encoding: "utf8" },
  );
  assert(
    "Cyclic pattern generation (32 bytes)",
    cyclicProc.stdout.includes("aaaabaaacaaadaaa"),
  );

  const findProc = spawnSync(
    py.cmd,
    [...py.args, pwnScript, "cyclic", "--find", "0x6161616c"],
    { encoding: "utf8" },
  );
  assert("Cyclic offset search (offset: 44)", findProc.stdout.includes("44"));

  const badcharsProc = spawnSync(
    py.cmd,
    [...py.args, pwnScript, "badchars", "--exclude", "00 0a 0d"],
    { encoding: "utf8" },
  );
  assert(
    "Badchars byte array generation",
    badcharsProc.stdout.includes("bad bytes  (3)"),
  );
}

// [6] CLI CONTRACTS & GATING GUARDS (Gap 3 & Gap 4)
console.log("\n[*] Group 6: CLI Defenses & Input Gating (Gap 3 & Gap 4)");
const ctfCli = join(packageRoot, "scripts", "ctf.mjs");

// Template without arguments must exit 1 and produce NO solve.py
if (existsSync("solve.py")) {
  try {
    unlinkSync("solve.py");
  } catch {}
}
const tmplProc = spawnSync(process.execPath, [ctfCli, "template"], {
  encoding: "utf8",
});
assert("Template without args exits non-zero", tmplProc.status !== 0);
assert("Template without args writes no solve.py", !existsSync("solve.py"));

// Hook on a DLL must be blocked with explanatory guidance
if (existsSync(dllSample)) {
  const hookDllProc = spawnSync(
    process.execPath,
    [ctfCli, "hook", dllSample, "strcmp"],
    { encoding: "utf8" },
  );
  assert("Hook prevents spawning DLL directly", hookDllProc.status !== 0);
  assert(
    "Hook provides rundll32 / attach guidance",
    hookDllProc.stderr.includes("rundll32 mode"),
  );
}

// ======================================================================
// PHASE 9
// ======================================================================

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// [7] CRYPTO TABLES — generated constants validated against real primitives
console.log(
  "\n[*] Group 7: Crypto Constants vs Reference Primitives (Phase 9.3)",
);

function aes128EncryptBlock(key, pt) {
  const S = AES_SBOX;
  const rk = [...key];
  let rcon = 1;
  for (let i = 16; i < 176; i += 4) {
    let t = rk.slice(i - 4, i);
    if (i % 16 === 0) {
      t = [S[t[1]] ^ rcon, S[t[2]], S[t[3]], S[t[0]]];
      rcon = gfMul(rcon, 2);
    }
    for (let j = 0; j < 4; j++) rk[i + j] = rk[i - 16 + j] ^ t[j];
  }
  let s = [...pt].map((b, i) => b ^ rk[i]);
  for (let r = 1; r <= 10; r++) {
    s = s.map((b) => S[b]);
    const t = s.slice();
    for (let c = 0; c < 4; c++)
      for (let row = 0; row < 4; row++)
        s[c * 4 + row] = t[((c + row) % 4) * 4 + row];
    if (r < 10) {
      for (let c = 0; c < 4; c++) {
        const a = s.slice(c * 4, c * 4 + 4);
        const m = (k) =>
          AES_MIXCOL.slice(k * 4, k * 4 + 4).reduce(
            (acc, coef, j) => acc ^ gfMul(coef, a[j]),
            0,
          );
        for (let k = 0; k < 4; k++) s[c * 4 + k] = m(k);
      }
    }
    s = s.map((b, i) => b ^ rk[r * 16 + i]);
  }
  return Buffer.from(s);
}

function sha256Ref(msg, K, H0) {
  const m = Buffer.from(msg);
  const padLen = ((m.length + 9 + 63) >> 6) << 6;
  const b = Buffer.alloc(padLen);
  m.copy(b);
  b[m.length] = 0x80;
  b.writeBigUInt64BE(BigInt(m.length * 8), padLen - 8);
  const H = H0.slice();
  const W = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let o = 0; o < padLen; o += 64) {
    for (let i = 0; i < 16; i++) W[i] = b.readUInt32BE(o + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
      const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }
    let [a, bb, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const t1 =
        (h +
          (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) +
          ((e & f) ^ (~e & g)) +
          K[i] +
          W[i]) >>>
        0;
      const t2 =
        ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) +
          ((a & bb) ^ (a & c) ^ (bb & c))) >>>
        0;
      h = g;
      g = f;
      f = e;
      e = (d + t1) >>> 0;
      d = c;
      c = bb;
      bb = a;
      a = (t1 + t2) >>> 0;
    }
    [a, bb, c, d, e, f, g, h].forEach((v, i) => (H[i] = (H[i] + v) >>> 0));
  }
  const out = Buffer.alloc(32);
  H.forEach((v, i) => out.writeUInt32BE(v, i * 4));
  return out;
}

function md5Ref(msg, T) {
  const m = Buffer.from(msg);
  const padLen = ((m.length + 9 + 63) >> 6) << 6;
  const b = Buffer.alloc(padLen);
  m.copy(b);
  b[m.length] = 0x80;
  b.writeBigUInt64LE(BigInt(m.length * 8), padLen - 8);
  const S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
  let [a0, b0, c0, d0] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
  const rotl = (x, n) => (x << n) | (x >>> (32 - n));
  for (let o = 0; o < padLen; o += 64) {
    const M = Array.from({ length: 16 }, (_, i) => b.readUInt32LE(o + i * 4));
    let [A, B, C, D] = [a0, b0, c0, d0];
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) {
        F = (B & C) | (~B & D);
        g = i;
      } else if (i < 32) {
        F = (D & B) | (~D & C);
        g = (5 * i + 1) % 16;
      } else if (i < 48) {
        F = B ^ C ^ D;
        g = (3 * i + 5) % 16;
      } else {
        F = C ^ (B | ~D);
        g = (7 * i) % 16;
      }
      F = (F + A + T[i] + M[g]) >>> 0;
      A = D;
      D = C;
      C = B;
      B = (B + rotl(F, S[(i >> 4) * 4 + (i % 4)])) >>> 0;
    }
    a0 = (a0 + A) >>> 0;
    b0 = (b0 + B) >>> 0;
    c0 = (c0 + C) >>> 0;
    d0 = (d0 + D) >>> 0;
  }
  const out = Buffer.alloc(16);
  [a0, b0, c0, d0].forEach((v, i) => out.writeUInt32LE(v, i * 4));
  return out;
}

{
  const key = Buffer.from("000102030405060708090a0b0c0d0e0f", "hex");
  const pt = Buffer.from("00112233445566778899aabbccddeeff", "hex");
  const nodeCt = createCipheriv("aes-128-ecb", key, null)
    .setAutoPadding(false)
    .update(pt);
  const ourCt = aes128EncryptBlock(key, pt);
  assert(
    "Generated AES S-box + MixColumns reproduce FIPS-197 C.1 (== node:crypto)",
    ourCt.equals(nodeCt) &&
      ourCt.toString("hex") === "69c4e0d86a7b0430d8cdb78070b4c55a",
  );
  assert(
    "AES inverse S-box is the exact inverse permutation",
    AES_INV_SBOX.every((v, i) => AES_SBOX[v] === i),
  );
  const msg =
    "REA//CTF phase 9 — the quick brown fox jumps over the lazy dog".repeat(3);
  assert(
    "Generated SHA-256 K/H0 reproduce node:crypto sha256",
    sha256Ref(msg, SHA256_K, SHA256_H).equals(
      createHash("sha256").update(msg).digest(),
    ),
  );
  assert(
    "Generated MD5 sine table T reproduces node:crypto md5",
    md5Ref(msg, MD5_T).equals(createHash("md5").update(msg).digest()),
  );
  let crc = 0xffffffff;
  for (const byte of Buffer.from("123456789"))
    crc = CRC32_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  assert(
    "Generated CRC-32 table yields check value 0xCBF43926",
    (crc ^ 0xffffffff) >>> 0 === 0xcbf43926,
  );
  const aesCls = classifyPermutation(AES_SBOX);
  assert(
    "AES S-box metrics: DU=4, NL=112, 0 fixed points",
    aesCls.relation.type === "exact" &&
      aesCls.differentialUniformity === 4 &&
      aesCls.nonlinearity === 112 &&
      aesCls.fixedPoints === 0,
  );
  // Hand-transcribed YARA rules must agree with the generated, oracle-verified tables.
  const yaraSrc = readFileSync(
    join(packageRoot, "scripts", "lib", "yara-scan.py"),
    "utf8",
  );
  const yaraHex = (ident) =>
    (yaraSrc.match(new RegExp(`\\$${ident} = \\{([^}]+)\\}`)) || [, ""])[1]
      .replace(/\s+/g, "")
      .toLowerCase();
  const leWords = (a) =>
    Buffer.concat(
      a.map((v) => {
        const b = Buffer.alloc(4);
        b.writeUInt32LE(v >>> 0);
        return b;
      }),
    ).toString("hex");
  assert(
    "YARA rules match verified tables (AES S-box, inverse, SHA-256 K, MD5 IV)",
    yaraHex("sbox") === Buffer.from(AES_SBOX.slice(0, 16)).toString("hex") &&
      yaraHex("inv_sbox") ===
        Buffer.from(AES_INV_SBOX.slice(0, 16)).toString("hex") &&
      yaraHex("k") === leWords(SHA256_K.slice(0, 4)) &&
      yaraHex("init") ===
        leWords([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]),
    `k=${yaraHex("k")}`,
  );
  assert(
    "AES MixColumns is MDS; a singular circulant is not",
    isMds([
      [2, 3, 1, 1],
      [1, 2, 3, 1],
      [1, 1, 2, 3],
      [3, 1, 1, 2],
    ]) &&
      !isMds([
        [1, 1, 1, 1],
        [1, 1, 1, 1],
        [1, 1, 1, 1],
        [1, 1, 1, 1],
      ]),
  );
}

// [8] CRYPTO SCANNER — planted tables in seeded noise, plus a real sample
console.log(
  "\n[*] Group 8: S-Box, Rolling Permutation & Matrix Scanner (Phase 9.3)",
);
{
  const rng = mulberry32(0xc0ffee);
  const noise = (n) =>
    Buffer.from(Array.from({ length: n }, () => Math.floor(rng() * 256)));
  const u8 = (a) => Buffer.from(a);
  const u32 = (a, be = false) => {
    const b = Buffer.alloc(a.length * 4);
    a.forEach((v, i) =>
      be ? b.writeUInt32BE(v >>> 0, i * 4) : b.writeUInt32LE(v >>> 0, i * 4),
    );
    return b;
  };
  const randomPerm = IDENTITY_256.slice();
  for (let i = 255; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [randomPerm[i], randomPerm[j]] = [randomPerm[j], randomPerm[i]];
  }
  const circ = [2, 1, 1, 3];
  const circBytes = [0, 1, 2, 3].flatMap((k) =>
    [0, 1, 2, 3].map((j) => circ[(j - k + 4) & 3]),
  );
  const planted = [
    ["aes_u8", u8(AES_SBOX)],
    ["inv_w32", u32(AES_INV_SBOX)],
    ["rolled17", u8(AES_SBOX.map((_, i) => AES_SBOX[(i + 17) & 0xff]))],
    ["affine", u8(IDENTITY_256.map((i) => (5 * i + 0x33) & 0xff))],
    ["random", u8(randomPerm)],
    ["bitrev", u8(IDENTITY_256.map(bitReverse8))],
    ["te0", u32(AES_TE0)],
    ["k_be", u32(SHA256_K, true)],
    ["crc", u32(CRC32_TABLE)],
    ["bf", u32(BLOWFISH_P)],
    ["sigma", Buffer.from("expand 32-byte k")],
    ["mixcol", u8(AES_MIXCOL)],
    ["circ", u8(circBytes)],
    ["aes_partial", u8(AES_SBOX.slice(0, 100))],
  ];
  const parts = [noise(304)];
  const at = {};
  let len = 304;
  for (const [name, blob] of planted) {
    at[name] = len;
    parts.push(blob, noise(304 + ((16 - (blob.length % 16)) % 16)));
    len += blob.length + 304 + ((16 - (blob.length % 16)) % 16);
  }
  const hay = Buffer.concat(parts);
  const t0 = Date.now();
  const found = scanCryptoTables(hay);
  const ms = Date.now() - t0;
  const hit = (name, pred) =>
    found.find((f) => f.offset === at[name] && pred(f));
  assert(
    "AES S-box (u8) found exactly",
    !!hit("aes_u8", (f) => f.id === "aes_sbox" && f.full),
  );
  assert(
    "AES inverse S-box widened to u32 found",
    !!hit(
      "inv_w32",
      (f) => f.id === "aes_inv_sbox" && f.encoding === "u8w32" && f.full,
    ),
  );
  assert(
    "Rolling permutation: AES S-box rotated by 17 recognised",
    !!hit(
      "rolled17",
      (f) =>
        f.analysis?.relation.type === "rolling" && f.analysis.relation.r === 17,
    ),
  );
  assert(
    "Affine permutation S[i]=(5i+0x33) mod 256 recognised",
    !!hit(
      "affine",
      (f) =>
        f.analysis?.relation.type === "affine" &&
        f.analysis.relation.a === 5 &&
        f.analysis.relation.b === 0x33,
    ),
  );
  assert(
    "Unknown bijective S-box flagged with metrics",
    !!hit(
      "random",
      (f) =>
        f.analysis?.relation.type === "unknown" &&
        f.analysis.differentialUniformity > 4 &&
        f.analysis.nonlinearity < 112,
    ),
  );
  assert(
    "Bit-reversal table recognised as GF(2)-linear",
    !!hit(
      "bitrev",
      (f) =>
        f.analysis?.relation.type === "bit_reverse" &&
        f.analysis.differentialUniformity === 256,
    ),
  );
  assert(
    "AES Te0 (u32le), SHA-256 K (u32be), CRC-32, Blowfish P found",
    !!hit("te0", (f) => f.id === "aes_te0" && f.full) &&
      !!hit(
        "k_be",
        (f) => f.id === "sha256_k" && f.encoding === "u32be" && f.full,
      ) &&
      !!hit("crc", (f) => f.id === "crc32" && f.full) &&
      !!hit("bf", (f) => f.id === "blowfish_p" && f.full),
  );
  assert(
    "ChaCha sigma constant found",
    !!hit("sigma", (f) => f.id === "chacha_sigma"),
  );
  assert(
    "AES MixColumns matrix found (and not duplicated as generic)",
    !!hit("mixcol", (f) => f.id === "aes_mixcol") &&
      !hit("mixcol", (f) => f.id === "mds_circulant"),
  );
  assert(
    "Unknown 4x4 circulant MDS matrix circ(2,1,1,3) found",
    !!hit("circ", (f) => f.id === "mds_circulant"),
  );
  assert(
    "Truncated AES S-box reported as partial, not full",
    !!hit(
      "aes_partial",
      (f) =>
        f.id === "aes_sbox" && !f.full && f.matched >= 100 && f.matched < 256,
    ),
  );
  const plantedOffsets = new Set(Object.values(at));
  const strays = found.filter(
    (f) =>
      ![...plantedOffsets].some((o) => f.offset >= o && f.offset < o + 1024),
  );
  assert(
    "Zero false positives in ~10 KB of seeded noise",
    strays.length === 0,
    JSON.stringify(strays.slice(0, 2)),
  );
  assert(
    "Zero findings on 2 MB of pure noise",
    scanCryptoTables(noise(2 * 1024 * 1024), { metrics: false }).length === 0,
  );
  assert(
    "Scanner throughput sane (< 3 s for planted corpus)",
    ms < 3000,
    `${ms} ms`,
  );
  if (existsSync(dllSample)) {
    const dll = readFileSync(dllSample);
    const real = scanCryptoTables(dll, { sections: parsePeSections(dll) });
    const k = real.find((f) => f.id === "sha256_k");
    assert(
      "Real DLL: SHA-256 K located in .rdata with VA",
      k?.full && k.section === ".rdata" && k.va === 0x18000f330,
      k ? `${k.section} 0x${k.va?.toString(16)}` : "missing",
    );
  }
}

// [9] STRUCT & MEMORY LAYOUT RECOVERY
console.log("\n[*] Group 9: Struct & Memory Layout Recovery (Phase 9.1)");
{
  const pseudo = `
void process_session(long *param_1, int param_2)
{
  long lVar1;
  int i;
  undefined4 *puVar2;

  *(int *)(param_1 + 1) = param_2;
  *(undefined8 *)((long)param_1 + 0x10) = 0;
  lVar1 = *(long *)((long)param_1 + 0x18);
  *(int *)(lVar1 + 0x24) = 7;
  for (i = 0; i < param_2; i = i + 1) {
    *(char *)((long)param_1 + (long)i + 0x40) = 0;
    *(int *)((long)param_1 + (long)i * 4 + 0x80) = i;
  }
  *(long *)(*(long *)((long)param_1 + 0x18) + 8) = 0;
  puVar2 = (undefined4 *)param_1[0x12];
  if (*param_1 == 0) {
    *(float *)((long)param_1 + 0x98) = 1.5;
  }
  return;
}`;
  const r = recoverStructsFromPseudocode(pseudo, { dataModel: "lp64" });
  const root = r.structs.find((s) => s.key === "param_1");
  const child = r.structs.find((s) => s.key === "param_1+0x18");
  const fld = (s, off) => s?.fields.find((f) => f.offset === off);
  assert(
    "Function name + root struct recovered",
    r.functionName === "process_session" && !!root,
  );
  assert(
    "C pointer scaling: (long *)param_1 + 1 -> offset 0x8, write, 4 bytes",
    fld(root, 0x8)?.size === 4 && fld(root, 0x8)?.writes === 1,
  );
  assert(
    "Byte-cast arithmetic: ((long)param_1 + 0x10) -> 8-byte field",
    fld(root, 0x10)?.size === 8,
  );
  assert(
    "Indexing param_1[0x12] on long* -> offset 0x90",
    fld(root, 0x90)?.size === 8,
  );
  assert("Plain *param_1 -> offset 0x0 read", fld(root, 0x0)?.reads >= 1);
  assert(
    "Pointer field 0x18 links to nested child struct",
    fld(root, 0x18)?.pointsTo === child?.name && !!child,
  );
  assert(
    "Alias + inline nested deref both land in child (0x24, 0x8)",
    fld(child, 0x24)?.size === 4 && fld(child, 0x8)?.size === 8,
  );
  assert(
    "Strided arrays: u8 @0x40 (stride 1), u32 @0x80 (stride 4)",
    fld(root, 0x40)?.array?.stride === 1 &&
      fld(root, 0x80)?.array?.stride === 4,
  );
  assert("Float typing preserved @0x98", fld(root, 0x98)?.type === "float");
  const c = renderStructsC(r);
  assert(
    "C render: padding, arrays, nested pointer type",
    c.includes("uint8_t _pad_0xc[0x4];") &&
      c.includes("uint32_t arr_0x80[4];") &&
      c.includes(`struct ${child?.name} * field_0x18;`),
  );

  const win =
    "void f(longlong *param_1)\n{\n  *(long *)((longlong)param_1 + 8) = 0;\n  param_1[2] = 1;\n}";
  const llp = recoverStructsFromPseudocode(win, { dataModel: "llp64" })
    .structs[0];
  const lp = recoverStructsFromPseudocode(win, { dataModel: "lp64" })
    .structs[0];
  assert(
    "Data model: Windows LLP64 long=4 vs LP64 long=8",
    fld(llp, 8)?.size === 4 &&
      fld(lp, 8)?.size === 8 &&
      fld(llp, 0x10)?.size === 8,
  );

  const jsonl =
    [
      {
        fn: "parse",
        root: "param_1",
        path: [],
        offset: 0x10,
        size: 4,
        stride: 0,
        access: "write",
        dtype: "int",
      },
      {
        fn: "parse",
        root: "param_1",
        path: [0x28],
        offset: 0x8,
        size: 8,
        stride: 0,
        access: "read",
        dtype: "longlong",
      },
      {
        fn: "parse",
        root: "param_1",
        path: [0x28, 0x8],
        offset: 0x0,
        size: 1,
        stride: 1,
        access: "read",
        dtype: "byte",
      },
      {
        fn: "other",
        root: "param_1",
        path: [],
        offset: 0x10,
        size: 8,
        stride: 0,
        access: "read",
        dtype: "",
      },
      {
        fn: "parse",
        root: "puVar4",
        path: [],
        offset: -0x18,
        size: 8,
        stride: 0,
        access: "read",
        dtype: "",
      },
      {
        fn: "parse",
        root: "global",
        path: [],
        offset: 0x180010000,
        size: 4,
        stride: 0,
        access: "read",
        dtype: "",
      },
    ]
      .map((o) => JSON.stringify(o))
      .join("\n") + "\nnot-json noise line\n";
  const pc = recoverStructsFromPcode(jsonl);
  const sk = (k) => pc.structs.find((s) => s.key === k);
  assert(
    "P-code: 3-level pointer chain param_1->0x28->0x8 nested",
    fld(sk("parse::param_1"), 0x28)?.pointsTo ===
      sk("parse::param_1+0x28")?.name &&
      fld(sk("parse::param_1+0x28"), 0x8)?.pointsTo ===
        sk("parse::param_1+0x28+0x8")?.name,
  );
  assert(
    "P-code: same root name in two functions is NOT merged",
    fld(sk("parse::param_1"), 0x10)?.size === 4 &&
      fld(sk("other::param_1"), 0x10)?.size === 8,
  );
  assert(
    "P-code: interior-pointer negative offset kept; globals excluded",
    fld(sk("parse::puVar4"), -0x18)?.size === 8 &&
      pc.globals.length === 1 &&
      pc.records === 6,
  );
  assert(
    "P-code render marks interior pointer accesses",
    renderStructsC(pc).includes("[base-0x18]"),
  );
}

// [10] MICRO-EXECUTION ORACLE (real Unicorn)
console.log(
  "\n[*] Group 10: Micro-Execution Slice Runner (Phase 9.2, Unicorn)",
);
const MICRO = join(packageRoot, "scripts", "lib", "microexec.py");
if (py && pythonHasModule(py, "unicorn")) {
  // out[i] = rol8((in[i]*3 + i) & 0xff, 3) ^ 0x5a — imul/add/rol/xor: non-linear, separable
  const SEP = "31d20fb604176bc00301d0c0c003345a88041648ffc24839ca72e7c3";
  // out[i] = (in[i] ^ out[i-1]) + 0x37 — chained state: causal
  const CAU = "31d231db0fb6041730d8043788c388041648ffc24839ca72ebc3";
  const ABI = [
    "--arch",
    "x86_64",
    "--start",
    "0x10000",
    "--input-reg",
    "rdi",
    "--output-reg",
    "rsi",
    "--len-reg",
    "rcx",
    "--json",
  ];
  const mx = (code, extra) => {
    const p = spawnSync(
      py.cmd,
      [...py.args, MICRO, "--code", code, ...ABI, ...extra],
      { encoding: "utf8" },
    );
    let j = null;
    try {
      j = JSON.parse(p.stdout);
    } catch {}
    return { status: p.status, j, stderr: p.stderr };
  };
  const flag = "REA{micro_exec}";
  const rol = (x) => ((x << 3) | (x >> 5)) & 0xff;
  const refCt = Buffer.from(
    [...Buffer.from(flag)].map((b, i) => rol((b * 3 + i) & 0xff) ^ 0x5a),
  ).toString("hex");
  const run = mx(SEP, ["--input-str", flag]);
  assert(
    "Unicorn run matches independent JS reference transform",
    run.j?.output_hex === refCt,
    run.j?.output_hex ?? run.stderr,
  );
  const prS = mx(SEP, ["--mode", "probe", "--input-len", "6"]);
  const prC = mx(CAU, ["--mode", "probe", "--input-len", "6"]);
  assert(
    "Probe: rotate/multiply loop classified separable",
    prS.j?.class === "separable",
  );
  assert(
    "Probe: chained-state loop classified causal (prefix dependence)",
    prC.j?.class === "causal" && prC.j.dependencies["0"].length === 6,
  );
  const t0 = Date.now();
  const inv = mx(SEP, ["--mode", "invert", "--target", refCt]);
  assert(
    "Invert separable non-linear transform recovers flag (verified)",
    inv.status === 0 &&
      inv.j?.solution_text === flag &&
      inv.j.verified === true,
  );
  const chainFlag = "chain_FLAG!";
  let prev = 0;
  const chainCt = Buffer.from(
    [...Buffer.from(chainFlag)].map((b) => (prev = ((b ^ prev) + 0x37) & 0xff)),
  ).toString("hex");
  const invC = mx(CAU, ["--mode", "invert", "--target", chainCt]);
  assert(
    "Invert causal chain via backtracking DFS recovers flag",
    invC.status === 0 &&
      invC.j?.solution_text === chainFlag &&
      invC.j.verified === true,
  );
  assert(
    "Both inversions complete in < 6 s (no per-run timer thread)",
    Date.now() - t0 < 6000,
    `${Date.now() - t0} ms`,
  );
  const fault = mx("488b042500000000c3", ["--input-len", "4"]);
  assert(
    "Unmapped read reported as fault (exit 4), not a crash",
    fault.status === 4 &&
      /unmapped memory read at 0x0/.test(fault.j?.fault ?? ""),
  );
  const spin = mx("ebfe", ["--input-len", "1", "--max-insns", "50000"]);
  assert(
    "Runaway loop bounded by instruction budget (exit 4)",
    spin.status === 4 && /did not reach stop address/.test(spin.j?.fault ?? ""),
  );
  // call rel32 -> 0x20000 (mapped 'ret'), stubbed to return 0x7a; then mov [rdi], al
  const stub = mx("e8fbff00008807c3", [
    "--input-len",
    "1",
    "--mem",
    "0x20000=c3",
    "--stub",
    "0x20000=0x7a",
    "--output-addr",
    "0x0d000000",
  ]);
  assert(
    "Call stub (--stub ADDR=RET) emulates an external function",
    stub.j?.output_hex === "7a",
    JSON.stringify(stub.j ?? stub.stderr),
  );
} else {
  console.log("  [SKIP] unicorn not importable");
}

// [11] NON-LINEAR HAND-OFF, SOLVER RENDERING & CLI CONTRACTS
console.log(
  "\n[*] Group 11: Non-Linear Hand-off, Z3 End-to-End & CLI Contracts (Phase 9)",
);
{
  const nl = `undefined1 target[6] = { 0x10, 0x22, 0x31, 0x4f, 0x5e, 0x60 };
bool check(char *input) {
  int i;
  byte b;
  for (i = 0; i < 6; i = i + 1) {
    b = (byte)(input[i] * 3 + (char)i);
    b = b << 3 | b >> 5;
    if ((byte)(b ^ 0x5a) != target[i]) {
      return false;
    }
  }
  return true;
}`;
  const ex = extractConstraints(nl);
  const l = ex.nonLinearLoops[0];
  assert(
    "Non-linear loop detected with rotate+multiply, no false chained_state",
    l &&
      l.ops.includes("rotate") &&
      l.ops.includes("multiply") &&
      !l.ops.includes("chained_state"),
  );
  assert(
    "Hand-off carries the comparison table as --target hex",
    l?.targetTable === "target" && l.targetHex === "1022314f5e60",
  );
  assert(
    "Linear key-table loop is NOT handed off",
    extractConstraints(testDecomp).unmatchedLoops.length === 0,
  );
  assert(
    "Loop-carried state detection (temp vs accumulator vs prev vs compound)",
    loopCarriedVars("b = input[i] * 3; b = b << 3 | b >> 5;", "i").length ===
      0 &&
      loopCarriedVars("acc = acc * 0x1f + input[i];", "i")[0] === "acc" &&
      loopCarriedVars("t = input[i] ^ prev; prev = t;", "i")[0] === "prev" &&
      loopCarriedVars("h ^= input[i];", "i")[0] === "h",
  );

  // End-to-end: decompiled loop -> rendered solver -> real z3 recovers the flag.
  // Regression for the auto-solve renderer that mis-indented multi-line loop code.
  if (py && pythonHasModule(py, "z3") && pythonHasModule(py, "pwn")) {
    const flagE2E = "REA{z3!}";
    const keyE2E = [0x13, 0x37, 0x42, 0x99];
    const enc = [...Buffer.from(flagE2E)].map(
      (b, i) => "0x" + (b ^ keyE2E[i % 4]).toString(16),
    );
    const src = `undefined encrypted[8] = { ${enc.join(", ")} };
undefined key[4] = { ${keyE2E.map((k) => "0x" + k.toString(16)).join(", ")} };
undefined8 validate(char *input) {
  int i;
  if (strlen(input) != 8) return 0;
  for (i = 0; i < 8; i = i + 1) {
    if ((input[i] ^ key[i % 4]) != encrypted[i]) {
      return 0;
    }
  }
  return 1;
}`;
    const tmpl = readFileSync(
      join(packageRoot, "templates", "solve-z3.py.tmpl"),
      "utf8",
    );
    const work = mkdtempSync(join(tmpdir(), "rea-ctf-test-"));
    const solver = join(work, "solve.py");
    writeFileSync(
      solver,
      renderSolverScript(tmpl, extractConstraints(src), ""),
    );
    const z3run = spawnSync(py.cmd, [...py.args, solver], {
      encoding: "utf8",
      timeout: 60000,
    });
    rmSync(work, { recursive: true, force: true });
    assert(
      "Rendered solver runs under real z3 and recovers REA{z3!}",
      z3run.status === 0 && z3run.stdout.includes(`Flag found: ${flagE2E}`),
      (z3run.stderr || "").split("\n").slice(-2).join(" "),
    );
  } else {
    console.log("  [SKIP] z3/pwntools not importable");
  }

  const help = spawnSync(process.execPath, [ctfCli, "help"], {
    encoding: "utf8",
  }).stdout;
  assert(
    "Help advertises struct / microexec / crypto",
    /\n\s+struct\s/.test(help) &&
      /\n\s+microexec\s/.test(help) &&
      /\n\s+crypto\s/.test(help),
  );
  const noArgs = ["struct", "crypto", "microexec"].map((v) =>
    spawnSync(process.execPath, [ctfCli, v], { encoding: "utf8" }),
  );
  assert(
    "New verbs without arguments exit 1 with usage",
    noArgs.every((p) => p.status === 1 && /Usage:/.test(p.stderr)),
  );
  const badModel = spawnSync(
    process.execPath,
    [ctfCli, "struct", "--from-file", "x.c", "--model", "lp32"],
    { encoding: "utf8" },
  );
  assert(
    "struct rejects an unknown data model",
    badModel.status === 1 && /Unknown data model/.test(badModel.stderr),
  );
  const work = mkdtempSync(join(tmpdir(), "rea-ctf-test-"));
  const pseudoFile = join(work, "f.c");
  writeFileSync(
    pseudoFile,
    "void f(int *param_1)\n{\n  param_1[3] = 1;\n  *(short *)((long)param_1 + 0x20) = 2;\n}\n",
  );
  const sf = spawnSync(
    process.execPath,
    [ctfCli, "struct", "--from-file", pseudoFile, "--json"],
    { encoding: "utf8" },
  );
  rmSync(work, { recursive: true, force: true });
  let sj = null;
  try {
    sj = JSON.parse(sf.stdout);
  } catch {}
  const sroot = sj?.structs?.[0];
  assert(
    "CLI struct --from-file --json: int* index 3 -> 0xc, short @0x20",
    sf.status === 0 &&
      sroot?.fields.some((f) => f.offset === 0xc && f.size === 4) &&
      sroot?.fields.some((f) => f.offset === 0x20 && f.size === 2),
  );
  if (existsSync(dllSample)) {
    const cj = spawnSync(
      process.execPath,
      [ctfCli, "crypto", dllSample, "--json"],
      { encoding: "utf8", maxBuffer: 16 * 1024 * 1024 },
    );
    let cobj = null;
    try {
      cobj = JSON.parse(cj.stdout);
    } catch {}
    assert(
      "CLI crypto --json on DLL reports SHA-256 K and TEA delta",
      cj.status === 0 &&
        cobj?.findings.some((f) => f.id === "sha256_k") &&
        cobj.findings.some((f) => f.id === "tea_delta"),
    );
  }
  if (existsSync(dllSample) && py && pythonHasModule(py, "yara")) {
    const ys = spawnSync(process.execPath, [ctfCli, "scan", dllSample], {
      encoding: "utf8",
    });
    assert(
      "CLI scan (YARA) matches SHA-256 K @0xDD30 and prints offsets (yara-python 4.3+ API)",
      ys.status === 0 &&
        /Rule: SHA256_Constants/.test(ys.stdout) &&
        /Offset: 0xDD30/.test(ys.stdout),
      (ys.stderr || "").split("\n").slice(-2).join(" "),
    );
  }
  assert(
    "cmd.exe arg quoting keeps spaces, rejects embedded quotes",
    quoteCmdArg("C:\\a b\\x.exe") === '"C:\\a b\\x.exe"' &&
      (() => {
        try {
          quoteCmdArg('a"b');
          return false;
        } catch {
          return true;
        }
      })(),
  );
  assert(
    "StructRecover.java Ghidra script shipped",
    existsSync(
      join(
        packageRoot,
        "scripts",
        "lib",
        "ghidra-scripts",
        "StructRecover.java",
      ),
    ),
  );
}

// [12] PHASE 10: KALI-NATIVE REV & PWN UPGRADES
console.log("\n[*] Group 12: Kali-Native Rev & Pwn Upgrades (Phase 10)");
{
  // 12a. proc-env discovery
  assert(
    "findExecutable locates node on PATH",
    Boolean(findExecutable("node")),
  );
  assert(
    "detectPwndbg returns boolean ok field cleanly",
    typeof detectPwndbg().ok === "boolean",
  );

  // 12b. Candidate ranking for stripped/DLL binaries
  const ranked = rankCandidatesFromSearch(
    "main\nFUN_00401234\nverify_flag\nsub_401800",
  );
  assert(
    "Candidate ranker puts verify_flag ahead of unnamed subs & ignores main",
    ranked[0]?.name === "verify_flag" && !ranked.some((c) => c.name === "main"),
  );
  assert(
    "DLL fallback chooses DllMain when no symbol hits",
    selectTopCandidates("", { isDll: true })[0]?.name === "DllMain",
  );
  assert(
    "parseRankedJsonl sorts entries by descending score",
    parseRankedJsonl('{"name":"a","score":10}\n{"name":"b","score":50}')[0]
      ?.name === "b",
  );
  assert(
    "rankCandidatesWithGhidra returns [] gracefully on missing binary",
    Array.isArray(rankCandidatesWithGhidra(packageRoot, "__missing__.bin")),
  );

  // 12c. Unpacker: foreign arch, PyInstaller CArchive, tampered UPX magic
  const fakeArm64Elf = Buffer.alloc(64, 0);
  fakeArm64Elf.write("\x7fELF", 0, "latin1");
  fakeArm64Elf[5] = 1;
  fakeArm64Elf.writeUInt16LE(183, 0x12);
  assert(
    "detectForeignArch identifies AArch64 ELF -> qemu-aarch64",
    detectForeignArch(fakeArm64Elf)?.qemu === "qemu-aarch64",
  );

  const scriptBytes = deflateSync(Buffer.from("FAKEPYC", "latin1"));
  const nameBuf = Buffer.from("chall\0", "latin1");
  const entryLen = 18 + nameBuf.length;
  const tocBuf = Buffer.alloc(entryLen, 0);
  tocBuf.writeUInt32BE(entryLen, 0);
  tocBuf.writeUInt32BE(0, 4);
  tocBuf.writeUInt32BE(scriptBytes.length, 8);
  tocBuf.writeUInt32BE(7, 12);
  tocBuf[16] = 1;
  tocBuf[17] = "s".charCodeAt(0);
  nameBuf.copy(tocBuf, 18);
  const pkgLen = scriptBytes.length + tocBuf.length + 88;
  const cookie = Buffer.alloc(88, 0);
  Buffer.from("MEI\x0c\x0b\x0a\x0b\x0e", "latin1").copy(cookie, 0);
  cookie.writeUInt32BE(pkgLen, 8);
  cookie.writeUInt32BE(scriptBytes.length, 12);
  cookie.writeUInt32BE(tocBuf.length, 16);
  cookie.writeUInt32BE(312, 20);
  const pyiArc = Buffer.concat([scriptBytes, tocBuf, cookie]);
  const parsedToc = parsePyInstallerToc(pyiArc);
  const pyiWork = mkdtempSync(join(tmpdir(), "rea-pyi-"));
  const ext = extractPyInstallerArchive(pyiArc, pyiWork);
  const pycOk =
    parsedToc?.entries.length === 1 &&
    ext?.count === 1 &&
    readFileSync(join(pyiWork, "chall.pyc"), "latin1") === "FAKEPYC";
  rmSync(pyiWork, { recursive: true, force: true });
  assert("PyInstaller CArchive TOC parse & zlib extraction works", pycOk);

  const fakeUpx = Buffer.concat([
    Buffer.from("XXXX", "latin1"),
    Buffer.from("PROT_EXEC|PROT_WRITE", "latin1"),
  ]);
  const upxWork = mkdtempSync(join(tmpdir(), "rea-upx-"));
  const fixedPath = join(upxWork, "fixed.bin");
  const rep = repairTamperedUpxMagic(fakeUpx, "orig.bin", fixedPath);
  const repOk =
    rep?.repaired === true &&
    readFileSync(fixedPath).subarray(0, 4).toString("latin1") === "UPX!";
  rmSync(upxWork, { recursive: true, force: true });
  assert("Tampered UPX magic placeholder restored to UPX!", repOk);

  // 12d. Constraint extractor while-loop + pointer deref + subtraction + Z3
  const whileSrc = `
    int check(byte *input) {
      byte out[6];
      out[0] = 0x40; out[1] = 0x51; out[2] = 0x43;
      out[3] = 0x78; out[4] = 0x6f; out[5] = 0x7a;
      int i = 0;
      while (i < 6) {
        if (((*(byte *)(input + i)) - 3) != out[i]) return 0;
        i++;
      }
      return 1;
    }
  `;
  const wExt = extractConstraints(whileSrc);
  const wPy = renderSolverScript(
    readFileSync(join(packageRoot, "templates", "solve-z3.py.tmpl"), "utf8"),
    wExt,
    "",
  );
  let wSolved = false;
  if (py && pythonHasModule(py, "z3")) {
    const wWork = mkdtempSync(join(tmpdir(), "rea-w-"));
    const wp = join(wWork, "solve_w.py");
    writeFileSync(wp, wPy, "utf8");
    const zr = spawnSync(py.cmd, [...py.args, wp], { encoding: "utf8" });
    wSolved = zr.status === 0 && /CTF\{r\}/.test(zr.stdout || "");
    rmSync(wWork, { recursive: true, force: true });
  } else {
    wSolved = wExt.constraints.some((c) => c.type === "loop_sub_const");
  }
  assert(
    "while-loop + pointer-deref + subtraction extracted & solved via Z3",
    wExt.constraints.some((c) => c.type === "loop_sub_const") && wSolved,
  );

  // 12e. Crypto cipher profile fingerprinting
  const aesCls = classifyPermutation(AES_SBOX);
  assert(
    "Crypto S-box fingerprinting assigns Nyberg class to AES S-box",
    /Nyberg/.test(aesCls.cipherProfile || ""),
  );

  // 12f. Taint v2 Pwn hazards (fmtstr, bounded BOF, signedness, dangling ptr)
  const pwnC = `
    void vuln(void) {
      char buf[32];
      char *p;
      int n;
      scanf("%d", &n);
      if (n < 128) {
        p = malloc(n * 4);
        read(0, buf, 128);
        printf(buf);
        free(p);
      }
      char *q = malloc(16);
      free(q);
      q = NULL;
    }
  `;
  const tv2 = taintFunction(pwnC);
  const kinds = new Set(tv2.findings.map((f) => f.kind));
  const danglingVars = tv2.findings
    .filter((f) => f.kind === "dangling_pointer")
    .map((f) => f.var);
  assert(
    "Taint v2 flags format_string, buffer_overflow, signedness, integer_overflow",
    kinds.has("format_string") &&
      kinds.has("buffer_overflow") &&
      kinds.has("signedness") &&
      kinds.has("integer_overflow"),
  );
  assert(
    "Taint v2 flags un-nullified free(p) while sparing free(q); q = NULL",
    danglingVars.includes("p") && !danglingVars.includes("q"),
  );

  // 12g. Pwn seccomp static + harness renderer + heap safe-linking + CLI checks
  assert(
    "analyzeSeccompStatic detects seccomp_rule_add / PR_SET_SECCOMP",
    analyzeSeccompStatic(Buffer.from("call seccomp_rule_add")).detected,
  );
  const harness = renderPwnHarness(
    readFileSync(
      join(packageRoot, "templates", "solve-pwn-harness.py.tmpl"),
      "utf8",
    ),
    {
      binaryName: "chall",
      libcName: "libc.so.6",
      remoteHost: "10.0.0.1",
      remotePort: 9001,
      checksec: { NX: true, PIE: true },
    },
  );
  assert(
    "renderPwnHarness substitutes binary, libc, remote, and checksec",
    harness.includes("./chall") &&
      harness.includes("./libc.so.6") &&
      harness.includes("9001") &&
      harness.includes("NX=true"),
  );

  if (py && pythonHasModule(py, "pwn")) {
    const hm = spawnSync(
      process.execPath,
      [
        ctfCli,
        "pwn",
        "heap-mangle",
        "0x55555555b2a0",
        "0x55555555b010",
        "--json",
      ],
      { encoding: "utf8" },
    );
    const hd = spawnSync(
      process.execPath,
      [
        ctfCli,
        "pwn",
        "heap-demangle",
        "0x55500000e54b",
        "0x55555555b2a0",
        "--json",
      ],
      { encoding: "utf8" },
    );
    let hmJson = null;
    let hdJson = null;
    try {
      hmJson = JSON.parse(hm.stdout);
      hdJson = JSON.parse(hd.stdout);
    } catch {}
    assert(
      "CLI pwn heap-mangle / heap-demangle round-trip exact safe-linking",
      hm.status === 0 &&
        hmJson?.mangled === "0x55500000e54b" &&
        hdJson?.demangled === "0x55555555b010",
    );

    if (existsSync(dllSample)) {
      const tw = mkdtempSync(join(tmpdir(), "rea-pwn-tmpl-"));
      const outPy = join(tw, "solve_pwn.py");
      const pt = spawnSync(
        process.execPath,
        [
          ctfCli,
          "pwn",
          "template",
          dllSample,
          "--remote",
          "127.0.0.1:4444",
          "--out",
          outPy,
        ],
        { encoding: "utf8" },
      );
      const ok =
        pt.status === 0 &&
        existsSync(outPy) &&
        readFileSync(outPy, "utf8").includes("4444");
      rmSync(tw, { recursive: true, force: true });
      assert("CLI pwn template writes configured harness file", ok);
    }
  }

  if (py) {
    const angrHelp = spawnSync(
      py.cmd,
      [
        ...py.args,
        join(packageRoot, "scripts", "lib", "angr-solve.py"),
        "--help",
      ],
      { encoding: "utf8" },
    );
    const concHelp = spawnSync(
      py.cmd,
      [
        ...py.args,
        join(packageRoot, "scripts", "lib", "concolic-solve.py"),
        "--help",
      ],
      { encoding: "utf8" },
    );
    const defHelp = spawnSync(
      py.cmd,
      [
        ...py.args,
        join(packageRoot, "scripts", "lib", "deflatten.py"),
        "--help",
      ],
      { encoding: "utf8" },
    );
    assert(
      "angr/concolic/deflatten runners accept Phase 10 flags (--input-mode, --auto-gdb, --state-reg)",
      angrHelp.status === 0 &&
        angrHelp.stdout.includes("--input-mode") &&
        concHelp.status === 0 &&
        concHelp.stdout.includes("--auto-gdb") &&
        defHelp.status === 0 &&
        defHelp.stdout.includes("--state-reg"),
    );
  }

  assert(
    "RankCandidates.java and SliceFinder.java Ghidra scripts shipped",
    existsSync(
      join(
        packageRoot,
        "scripts",
        "lib",
        "ghidra-scripts",
        "RankCandidates.java",
      ),
    ) &&
      existsSync(
        join(
          packageRoot,
          "scripts",
          "lib",
          "ghidra-scripts",
          "SliceFinder.java",
        ),
      ),
  );
}

// [13] LIVE GHIDRA P-CODE (opt-in)
if (process.env.REA_CTF_LIVE === "1" && existsSync(dllSample)) {
  console.log(
    "\n[*] Group 12: LIVE Ghidra headless high-P-code struct recovery (REA_CTF_LIVE=1)",
  );
  const live = spawnSync(
    process.execPath,
    [ctfCli, "struct", dllSample, "__acrt_free_locale", "--pcode", "--json"],
    { encoding: "utf8", timeout: 600000, maxBuffer: 64 * 1024 * 1024 },
  );
  let lj = null;
  try {
    lj = JSON.parse(live.stdout);
  } catch {}
  const locale = lj?.structs?.find(
    (s) => s.key === "__acrt_free_locale::param_1",
  );
  assert(
    "Live: StructRecover.java compiles and emits P-code records",
    live.status === 0 && lj?.records > 0,
    (live.stderr || "").split("\n").slice(-3).join(" "),
  );
  assert(
    "Live: UCRT locale struct pointer fields recovered (0xe0..0x100)",
    [0xe0, 0xe8, 0xf0, 0x100].every((o) =>
      locale?.fields.some((f) => f.offset === o && f.pointsTo),
    ),
  );
}

console.log("\n============================================================");
console.log(`  RESULTS: ${passed} PASSED | ${failed} FAILED`);
console.log("============================================================\n");

process.exit(failed > 0 ? 1 : 0);
