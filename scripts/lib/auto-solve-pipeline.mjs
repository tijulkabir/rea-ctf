/**
 * REA // CTF Auto-Solve Pipeline
 * Autonomous, multi-phase reversing pipeline that chains triage, trap scanning,
 * decompilation, constraint extraction, and SMT/symbolic solving.
 */

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve, basename } from "node:path";
import { spawnSync } from "node:child_process";
import { extractConstraints } from "./constraint-extractor.mjs";
import { PACKER_SIGNATURES, calculateEntropy } from "./packer-signatures.mjs";
import { ANTI_RE_PATTERNS } from "./anti-re-patterns.mjs";
import { resolvePython } from "./proc-env.mjs";

export function runAutoSolve(targetPath, packageRoot) {
  const binaryName = basename(targetPath);
  console.log(`
============================================================
  REA // CTF AUTONOMOUS SOLVER PIPELINE
  Target: ${binaryName}
============================================================`);

  const fileBytes = readFileSync(targetPath);

  // [1/6] PACKING / OBFUSCATION DETECTION
  console.log("\n[*] [1/6] Running packing & entropy triage...");
  const entropy = calculateEntropy(fileBytes);
  console.log(`    Overall file entropy: ${entropy} / 8.0`);
  let isPacked = entropy > 7.1;
  const detectedPackers = [];

  for (const sig of PACKER_SIGNATURES) {
    if (sig.magicHex) {
      const needle = Buffer.from(sig.magicHex, "hex");
      if (fileBytes.indexOf(needle) !== -1) {
        detectedPackers.push(sig);
      }
    }
  }

  if (detectedPackers.length > 0) {
    for (const p of detectedPackers) {
      console.log(`    [!] Detected packer signature: ${p.name}`);
      console.log(`        Remediation: ${p.remediation}`);
    }
    isPacked = true;
  } else if (isPacked) {
    console.log(
      `    [!] High entropy detected (${entropy}) -> likely compressed or encrypted!`,
    );
  } else {
    console.log("    [+] Binary appears unpacked (normal entropy).");
  }

  // [2/6] ANTI-DEBUG / TRAP DETECTION
  console.log("\n[*] [2/6] Scanning for anti-analysis traps...");
  const fileStr = fileBytes.toString("latin1");
  const foundTraps = [];

  for (const api of [
    ...ANTI_RE_PATTERNS.windowsApis,
    ...ANTI_RE_PATTERNS.linuxApis,
  ]) {
    if (fileStr.includes(api.name)) {
      foundTraps.push(api);
      console.log(`    [!] Trap found: ${api.name} (${api.desc})`);
    }
  }
  if (foundTraps.length === 0) {
    console.log("    [+] No obvious static anti-debug imports detected.");
  }

  // [3/6] YARA CRYPTO & CONSTANT SCAN
  console.log("\n[*] [3/6] Scanning cryptographic constants...");
  const yaraScript = join(packageRoot, "scripts", "lib", "yara-scan.py");
  const py = resolvePython();
  if (py) {
    const yaraProc = spawnSync(py.cmd, [...py.args, yaraScript, targetPath], {
      encoding: "utf8",
    });
    if (yaraProc.stdout) {
      const lines = yaraProc.stdout
        .split("\n")
        .filter((l) => l.startsWith("[+]"));
      for (const l of lines) {
        console.log(`    ${l}`);
      }
      if (lines.length === 0) {
        console.log("    [-] No standard crypto tables detected.");
      }
    }
  } else {
    console.log("    [-] Python 3 not found; skipping crypto YARA scan.");
  }

  // [4/6] LOCATING VALIDATION FUNCTION
  console.log(
    "\n[*] [4/6] Querying Ghidra symbols for validation candidates...",
  );
  const reaScript = join(packageRoot, "scripts", "rea.mjs");
  const searchProc = spawnSync(
    process.execPath,
    [reaScript, "search", targetPath, "--filter-output", "normalized_result"],
    {
      encoding: "utf8",
      env: process.env,
    },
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
          `    [+] High-probability validation candidate found: ${candidateFunc}`,
        );
        break;
      }
    }
  }

  // [5/6] DECOMPILING CANDIDATE & EXTRACTING CONSTRAINTS
  console.log(
    `\n[*] [5/6] Headless decompilation of '${candidateFunc}' via Ghidra...`,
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
    {
      encoding: "utf8",
      env: process.env,
    },
  );

  const pseudocode = decompileProc.stdout || "";
  if (!pseudocode || pseudocode.length < 20) {
    console.log(
      "    [-] Decompilation did not yield code. Suggest running `npm run ctf -- decompile <target> <addr>` manually.",
    );
  } else {
    console.log(
      `    [+] Decompiled ${pseudocode.split("\n").length} lines of pseudocode.`,
    );
    const extraction = extractConstraints(pseudocode);
    console.log(
      `    [+] Extracted ${extraction.constraints.length} constraint equation(s). Flag length estimate: ${extraction.flagLength}`,
    );

    // [6/6] GENERATING & TESTING SOLVER
    console.log("\n[*] [6/6] Generating automated Z3 solver script...");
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
      solverCode = solverCode.replace(
        "{{CONSTRAINTS}}",
        constraintLines ||
          "    # (No static constraints extracted - manual modeling required)",
      );
    }

    writeFileSync(solverPath, solverCode, "utf8");
    console.log(`    [+] Saved solver to: ${solverPath}`);

    if (extraction.constraints.length > 0) {
      console.log("\n[*] Executing Z3 solver...");
      if (py) {
        const z3Proc = spawnSync(py.cmd, [...py.args, solverPath], {
          encoding: "utf8",
        });
        console.log(z3Proc.stdout || z3Proc.stderr);
      } else {
        console.log("    [-] Python 3 not found; run solver manually.");
      }
    } else {
      console.log(
        "    [*] Zero explicit algebraic constraints. If branching logic is complex, use angr:",
      );
      console.log(
        `        npm run ctf -- emulate ${targetPath} --find <target_address>`,
      );
    }
  }

  console.log("============================================================");
  console.log("[+] Auto-solve pipeline completed.");
  console.log("============================================================\n");
}
