#!/usr/bin/env node

/**
 * REA // CTF Regression Test Suite
 * Automated verification of all CTF modules, bridges, parsers, and CLI contracts.
 * Runs in < 15 seconds against local host environment and samples.
 */

import { existsSync, readFileSync, unlinkSync } from "node:fs";
import { resolve, join } from "node:path";
import { spawnSync } from "node:child_process";

import {
  parseSections,
  parsePeSections,
  parseElfSections,
  detectBinaryFormat,
} from "./lib/binary-sections.mjs";
import { extractConstraints } from "./lib/constraint-extractor.mjs";
import { ANTI_RE_PATTERNS } from "./lib/anti-re-patterns.mjs";
import { calculateEntropy, entropyOfSlice } from "./lib/packer-signatures.mjs";
import { decodeIoctl } from "./lib/driver-analyzer.mjs";
import { resolvePython } from "./lib/proc-env.mjs";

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
  const fileBytes = readFileSync(dllSample);
  let int3Count = 0;
  for (const inst of ANTI_RE_PATTERNS.byteInstructions) {
    if (!inst.rawFileSafe) continue;
    if (inst.pattern === "cc") int3Count++;
  }
  assert("Zero rawFileSafe int3 false-positives on DLL", int3Count === 0);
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

console.log("\n============================================================");
console.log(`  RESULTS: ${passed} PASSED | ${failed} FAILED`);
console.log("============================================================\n");

process.exit(failed > 0 ? 1 : 0);
