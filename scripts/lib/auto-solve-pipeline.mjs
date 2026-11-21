/**
 * REA // CTF Auto-Solve Pipeline v2
 * Autonomous, multi-phase reversing pipeline that chains triage, per-section packing,
 * trustworthy trap scanning, crypto constant search, real callgraph BFS, source-to-sink taint,
 * constraint extraction, SMT/Z3 solving, and concolic execution fallback.
 */

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve, basename } from "node:path";
import { spawnSync } from "node:child_process";
import { extractConstraints } from "./constraint-extractor.mjs";
import {
  PACKER_SIGNATURES,
  calculateEntropy,
  entropyOfSlice,
  detectPackersBySection,
} from "./packer-signatures.mjs";
import { ANTI_RE_PATTERNS } from "./anti-re-patterns.mjs";
import { resolvePython } from "./proc-env.mjs";
import { buildCallGraph } from "./callgraph-build.mjs";
import { traceTaint } from "./taint-tracker.mjs";

function parseSections(stdout, buffer) {
  try {
    const j = JSON.parse(stdout);
    const secs = j?.sections ?? j?.normalized_result?.sections ?? [];
    const res = secs
      .map((s) => ({
        name: String(s.name ?? s.sectionName ?? "?"),
        fileOffset: Number(s.fileOffset ?? s.offset ?? s.file_offset ?? 0),
        fileSize: Number(s.fileSize ?? s.size ?? s.file_size ?? 0),
      }))
      .filter((s) => s.fileSize > 0);
    if (res.length > 0) return res;
  } catch {}

  if (buffer && buffer.length > 0x40 && buffer.readUInt16LE(0) === 0x5a4d) {
    try {
      const peOff = buffer.readUInt32LE(0x3c);
      if (buffer.toString("utf8", peOff, peOff + 4) === "PE\0\0") {
        const numSec = buffer.readUInt16LE(peOff + 6);
        const optHdrSize = buffer.readUInt16LE(peOff + 20);
        let secOff = peOff + 24 + optHdrSize;
        const sections = [];
        for (let i = 0; i < numSec && secOff + 40 <= buffer.length; i++) {
          const name = buffer
            .toString("utf8", secOff, secOff + 8)
            .replace(/\0+$/, "");
          const fileSize = buffer.readUInt32LE(secOff + 16);
          const fileOffset = buffer.readUInt32LE(secOff + 20);
          if (fileSize > 0) sections.push({ name, fileOffset, fileSize });
          secOff += 40;
        }
        if (sections.length > 0) return sections;
      }
    } catch {}
  }
  return [];
}

export function runAutoSolve(targetPath, packageRoot) {
  const binaryName = basename(targetPath);
  console.log(`\n==== REA // CTF AUTONOMOUS SOLVER v2 : ${binaryName} ====`);

  const fileBytes = readFileSync(targetPath);
  const reaScript = join(packageRoot, "scripts", "rea.mjs");
  const py = resolvePython();

  // [1/8] PER-SECTION PACKING & ENTROPY
  console.log("\n[*] [1/8] Running per-section packing & entropy triage...");
  const layout = spawnSync(
    process.execPath,
    [
      reaScript,
      "inspect-binary-layout",
      targetPath,
      "--filter-output",
      "normalized_result",
    ],
    { encoding: "utf8", env: process.env, maxBuffer: 64 * 1024 * 1024 },
  );
  const sections = parseSections(layout.stdout || "", fileBytes);
  const totalH = calculateEntropy(fileBytes);
  console.log(
    `    File size: ${fileBytes.length} bytes | Total entropy: ${totalH}`,
  );

  let highEntropySections = 0;
  for (const sec of sections) {
    const h = entropyOfSlice(
      fileBytes,
      sec.fileOffset,
      sec.fileOffset + sec.fileSize,
    );
    if (h > 7.0 && sec.fileSize > 512) highEntropySections++;
    console.log(
      `    Section ${sec.name.padEnd(10)} off=0x${sec.fileOffset.toString(16)} size=${sec.fileSize} H=${h}`,
    );
  }
  const packerHits = detectPackersBySection(sections.map((s) => s.name));
  for (const { sig, section } of packerHits) {
    console.log(
      `    [!] Detected packer: ${sig.name} (via section ${section})`,
    );
  }
  if (!packerHits.length && !highEntropySections) {
    console.log("    [+] Binary appears unpacked (normal section entropies).");
  }

  // [2/8] TRUSTWORTHY TRAP SCAN
  console.log("\n[*] [2/8] Scanning for anti-analysis traps (de-noised)...");
  const fileStr = fileBytes.toString("latin1");
  let trapsFound = 0;
  for (const api of [
    ...ANTI_RE_PATTERNS.windowsApis,
    ...ANTI_RE_PATTERNS.linuxApis,
  ]) {
    if (fileStr.includes(api.name)) {
      trapsFound++;
      console.log(`    [!] Trap API: ${api.name} (${api.desc})`);
    }
  }
  for (const inst of ANTI_RE_PATTERNS.byteInstructions) {
    if (!inst.rawFileSafe) continue;
    const needle = Buffer.from(inst.pattern, "hex");
    if (fileBytes.indexOf(needle) !== -1) {
      trapsFound++;
      console.log(`    [!] Trap opcode: ${inst.name} (${inst.desc})`);
    }
  }
  if (trapsFound === 0) {
    console.log("    [+] No anti-debug or evasion traps detected.");
  }

  // [3/8] YARA CRYPTO & CONSTANT SCAN
  console.log("\n[*] [3/8] Scanning cryptographic constants...");
  if (py) {
    const yaraScript = join(packageRoot, "scripts", "lib", "yara-scan.py");
    const yaraProc = spawnSync(py.cmd, [...py.args, yaraScript, targetPath], {
      encoding: "utf8",
    });
    if (yaraProc.stdout) {
      const lines = yaraProc.stdout
        .split("\n")
        .filter((l) => l.startsWith("[+]"));
      for (const l of lines) console.log(`    ${l}`);
      if (lines.length === 0)
        console.log("    [-] No standard crypto tables detected.");
    }
  } else {
    console.log("    [-] Python 3 not available; skipping crypto scan.");
  }

  // [4/8] LOCATING VALIDATION FUNCTION CANDIDATE
  console.log("\n[*] [4/8] Querying procedures for validation candidates...");
  const searchProc = spawnSync(
    process.execPath,
    [reaScript, "search", targetPath, "--filter-output", "normalized_result"],
    { encoding: "utf8", env: process.env },
  );

  let candidateFunc = "main";
  const funcKeywords = [
    "validate",
    "check",
    "verify",
    "flag",
    "auth",
    "license",
    "solve",
  ];
  if (searchProc.stdout) {
    for (const kw of funcKeywords) {
      const match = searchProc.stdout.match(new RegExp(`(\\w*${kw}\\w*)`, "i"));
      if (match && match[1]) {
        candidateFunc = match[1];
        console.log(
          `    [+] High-probability validation candidate: ${candidateFunc}`,
        );
        break;
      }
    }
  }

  // [5/8] REAL CALLGRAPH OF CANDIDATE
  console.log(
    `\n[*] [5/8] Building real callgraph for candidate '${candidateFunc}'...`,
  );
  const edges = buildCallGraph(packageRoot, targetPath, candidateFunc, 1);
  if (edges.length) {
    console.log(
      `    [+] ${edges.length} callee edge(s) found from '${candidateFunc}':`,
    );
    for (const e of edges.slice(0, 5))
      console.log(`        ${e.from} -> ${e.to}`);
  } else {
    console.log(
      `    [*] Leaf function or external entry point (0 callee edges).`,
    );
  }

  // [6/8] SOURCE->SINK TAINT TRACKING
  console.log("\n[*] [6/8] Tracing source-to-sink dataflow taint...");
  const taintResults = traceTaint(packageRoot, targetPath, candidateFunc, 1);
  if (taintResults.length) {
    for (const r of taintResults) {
      for (const f of r.findings) {
        console.log(`    [!] ${r.fn}: tainted '${f.var}' reaches ${f.sink}()`);
      }
    }
  } else {
    console.log(
      "    [+] No unconstrained source-to-sink flow in candidate scope.",
    );
  }

  // [7/8] HEADLESS DECOMPILATION + CONSTRAINT EXTRACTION + Z3 SOLVE
  console.log(
    `\n[*] [7/8] Headless decompilation and algebraic constraint modeling...`,
  );
  const decompileProc = spawnSync(
    process.execPath,
    [
      reaScript,
      "decompile",
      targetPath,
      candidateFunc,
      "--filter-output",
      "normalized_result",
    ],
    { encoding: "utf8", env: process.env },
  );

  const pseudocode = decompileProc.stdout || "";
  let constraintsExtracted = 0;
  if (pseudocode && pseudocode.length > 20) {
    const extraction = extractConstraints(pseudocode);
    constraintsExtracted = extraction.constraints.length;
    console.log(`    [+] Decompiled ${pseudocode.split("\n").length} lines.`);
    console.log(
      `    [+] Extracted ${constraintsExtracted} constraint(s). Flag length estimate: ${extraction.flagLength}`,
    );

    if (constraintsExtracted > 0) {
      const solverPath = resolve(process.cwd(), "auto_solve.py");
      const tmplPath = join(packageRoot, "templates", "solve-z3.py.tmpl");
      let solverCode = "";
      if (existsSync(tmplPath)) {
        solverCode = readFileSync(tmplPath, "utf8");
        solverCode = solverCode.replace(
          "{{FLAG_LEN}}",
          String(extraction.flagLength),
        );
        solverCode = solverCode.replace("{{PREFIX}}", "");
        const constraintLines = extraction.constraints
          .map((c) => `    # ${c.comment}\n    ${c.code}`)
          .join("\n");
        solverCode = solverCode.replace("{{CONSTRAINTS}}", constraintLines);
      }
      writeFileSync(solverPath, solverCode, "utf8");
      console.log(`    [+] Saved Z3 solver script: ${solverPath}`);
      if (py) {
        console.log("    [*] Executing Z3 solver...");
        const z3Proc = spawnSync(py.cmd, [...py.args, solverPath], {
          encoding: "utf8",
        });
        if (z3Proc.stdout) console.log(z3Proc.stdout.trim());
      }
    }
  } else {
    console.log("    [-] Decompilation did not yield code.");
  }

  // [8/8] CONCOLIC / SYMBOLIC FALLBACK ON THIN CONSTRAINTS
  console.log("\n[*] [8/8] Checking concolic / symbolic fallback necessity...");
  if (constraintsExtracted === 0) {
    console.log(
      "    [*] Thin static constraints. Recommending symbolic exploration or concolic handoff:",
    );
    console.log(
      `        npm run ctf -- concolic ${targetPath} --symbolize-at 0x<addr> --find 0x<addr>`,
    );
    console.log(`        npm run ctf -- emulate ${targetPath} --find 0x<addr>`);
  } else {
    console.log("    [+] Static constraints yielded model.");
  }

  console.log("\n============================================================");
  console.log("==== pipeline complete ====");
  console.log("============================================================\n");
}
