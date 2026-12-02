/**
 * REA // CTF Auto-Solve Pipeline v2
 * Autonomous, multi-phase reversing pipeline that chains triage, per-section packing,
 * trustworthy trap scanning, crypto constant search, real callgraph BFS, source-to-sink taint,
 * constraint extraction, SMT/Z3 solving, and concolic execution fallback.
 * Phase 9: native crypto-table / S-box / MDS recognition (stage 3), struct
 * layout recovery of the candidate (stage 7), and micro-execution hand-off for
 * non-linear loops the static extractor cannot model (stage 8).
 */

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve, basename } from "node:path";
import { spawnSync } from "node:child_process";
import {
  extractConstraints,
  renderSolverScript,
} from "./constraint-extractor.mjs";
import { scanCryptoTables, formatCryptoFinding } from "./crypto-tables.mjs";
import { recoverStructsFromPseudocode } from "./struct-recovery.mjs";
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
import { parseSections, detectBinaryFormat } from "./binary-sections.mjs";
import { selectTopCandidates } from "./candidate-ranker.mjs";

function dataModelFor(fmt) {
  if (fmt.bits === 32) return "ilp32";
  return fmt.format === "pe" ? "llp64" : "lp64";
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

  // [3/8] CRYPTO TABLES (native, Phase 9.3) + YARA CONSTANT SCAN
  console.log(
    "\n[*] [3/8] Scanning cryptographic tables, S-boxes & constants...",
  );
  const cryptoFindings = scanCryptoTables(fileBytes, { sections });
  for (const f of cryptoFindings.slice(0, 12)) {
    console.log(`    [+] ${formatCryptoFinding(f)}`);
  }
  if (cryptoFindings.length > 12) {
    console.log(
      `    ... and ${cryptoFindings.length - 12} more (npm run ctf -- crypto <binary>)`,
    );
  }
  if (!cryptoFindings.length) {
    console.log("    [-] No native table / S-box / MDS matches.");
  }
  if (py) {
    const yaraScript = join(packageRoot, "scripts", "lib", "yara-scan.py");
    const yaraProc = spawnSync(py.cmd, [...py.args, yaraScript, targetPath], {
      encoding: "utf8",
    });
    if (yaraProc.stdout) {
      const lines = yaraProc.stdout
        .split("\n")
        .filter((l) => l.startsWith("[+]"));
      for (const l of lines) console.log(`    YARA ${l}`);
      if (lines.length === 0) console.log("    [-] YARA: no rule matches.");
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

  const fmtInfo = detectBinaryFormat(fileBytes, targetPath);
  const ranked = selectTopCandidates(searchProc.stdout || "", {
    isDll: fmtInfo.isDll,
    packageRoot,
    binaryPath: targetPath,
    deep: process.env.REA_CTF_DEEP_RANK === "1",
  });
  const candidateFunc = ranked[0]?.name || "main";
  for (const c of ranked.slice(0, 3)) {
    console.log(
      `    [+] Candidate: ${c.name} (score=${c.score}, ${c.reasons.join(", ")})`,
    );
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
      "--detail",
      "complete",
      "--filter-output",
      "normalized_result",
    ],
    { encoding: "utf8", env: process.env },
  );

  const pseudocode = decompileProc.stdout || "";
  let constraintsExtracted = 0;
  let extraction = null;
  if (pseudocode && pseudocode.length > 20) {
    extraction = extractConstraints(pseudocode);
    constraintsExtracted = extraction.constraints.length;
    console.log(`    [+] Decompiled ${pseudocode.split("\n").length} lines.`);
    console.log(
      `    [+] Extracted ${constraintsExtracted} constraint(s). Flag length estimate: ${extraction.flagLength}`,
    );

    if (constraintsExtracted > 0) {
      const solverPath = resolve(process.cwd(), "auto_solve.py");
      const tmplPath = join(packageRoot, "templates", "solve-z3.py.tmpl");
      if (!existsSync(tmplPath)) {
        console.log(`    [-] Solver template missing: ${tmplPath}`);
      } else {
        const solverCode = renderSolverScript(
          readFileSync(tmplPath, "utf8"),
          extraction,
          "",
        );
        writeFileSync(solverPath, solverCode, "utf8");
        console.log(`    [+] Saved Z3 solver script: ${solverPath}`);
        if (py) {
          console.log("    [*] Executing Z3 solver...");
          const z3Proc = spawnSync(py.cmd, [...py.args, solverPath], {
            encoding: "utf8",
          });
          if (z3Proc.stdout) console.log(z3Proc.stdout.trim());
          if (z3Proc.status !== 0 && z3Proc.stderr) {
            console.log(
              `    [-] Solver error: ${z3Proc.stderr.trim().split("\n").slice(-1)[0]}`,
            );
          }
        }
      }
    }

    const layout = recoverStructsFromPseudocode(pseudocode, {
      dataModel: dataModelFor(detectBinaryFormat(fileBytes, targetPath)),
    });
    if (layout.structs.length) {
      console.log(
        `    [+] Recovered ${layout.structs.length} struct layout(s) from pointer accesses:`,
      );
      for (const st of layout.structs.slice(0, 4)) {
        console.log(
          `        struct ${st.name}: ${st.fields.length} field(s), size >= 0x${st.size.toString(16)}`,
        );
      }
      console.log(
        `        Full C layout: npm run ctf -- struct <binary> ${candidateFunc} [--pcode]`,
      );
    }
  } else {
    console.log("    [-] Decompilation did not yield code.");
  }

  // [8/8] CONCOLIC / SYMBOLIC FALLBACK ON THIN CONSTRAINTS
  console.log("\n[*] [8/8] Checking concolic / symbolic fallback necessity...");
  const nonLinear = extraction?.nonLinearLoops ?? [];
  if (nonLinear.length) {
    const fmt = detectBinaryFormat(fileBytes, targetPath);
    const named = candidateFunc.match(/^(?:FUN|sub)_([0-9a-fA-F]+)$/);
    const start = named
      ? `0x${named[1]}`
      : `<entry of ${candidateFunc}: npm run ctf -- disasm <binary> ${candidateFunc}>`;
    const argReg = fmt.bits === 32 ? null : fmt.format === "pe" ? "rcx" : "rdi";
    for (const l of nonLinear) {
      console.log(
        `    [!] Non-linear loop over '${l.loopVar}' (bound ${l.bound}; ops: ${l.ops.join(", ")}) is outside the static algebra.`,
      );
      console.log(
        `        Probe:  npm run ctf -- microexec ${targetPath} --start ${start}${argReg ? ` --input-reg ${argReg}` : ""} --input-len ${l.bound} --mode probe`,
      );
      if (l.targetHex) {
        console.log(
          `        Invert: add --until <compare addr> --output-addr <transformed buffer> --mode invert --target ${l.targetHex}  ('${l.targetTable}')`,
        );
      }
    }
  }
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
