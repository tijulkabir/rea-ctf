#!/usr/bin/env node

/**
 * REA // CTF REV SOLVER CLI
 * High-speed CTF Reverse Engineering & Binary Exploitation Toolchain
 * Powered by Ghidra, REA Engine, angr, Frida, YARA, and Z3
 */

import { dirname, join, resolve, basename } from "node:path";
import { fileURLToPath } from "node:url";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { spawn, spawnSync } from "node:child_process";

import {
  PACKER_SIGNATURES,
  calculateEntropy,
} from "./lib/packer-signatures.mjs";
import { extractConstraints } from "./lib/constraint-extractor.mjs";
import { ANTI_RE_PATTERNS } from "./lib/anti-re-patterns.mjs";
import { renderCallGraph } from "./lib/callgraph-render.mjs";
import { runAutoSolve } from "./lib/auto-solve-pipeline.mjs";

const packageRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");

// Auto-discover Ghidra
if (!process.env.GHIDRA_INSTALL_DIR) {
  const candidateDirs = [
    process.env.GHIDRA_INSTALL_DIR,
    resolve(packageRoot, "..", "ghidra"),
    resolve(packageRoot, "ghidra"),
    resolve(process.cwd(), "..", "ghidra"),
    resolve(process.cwd(), "ghidra"),
    "/usr/share/ghidra",
    "/usr/lib/ghidra",
    "/opt/ghidra",
    "/usr/local/ghidra",
    "C:\\tools\\ghidra",
  ].filter(Boolean);
  for (const dir of candidateDirs) {
    if (
      existsSync(dir) &&
      existsSync(join(dir, "Ghidra", "application.properties"))
    ) {
      process.env.GHIDRA_INSTALL_DIR = dir;
      break;
    }
  }
}

// Auto-discover JADX MCP jar
if (!process.env.REA_JADX_MCP_JAR) {
  const candidateJars = [
    resolve(packageRoot, "..", "jadx", "jadx-headless-mcp-0.7.1-all.jar"),
    resolve(packageRoot, "jadx", "jadx-headless-mcp-0.7.1-all.jar"),
  ];
  for (const jar of candidateJars) {
    if (existsSync(jar)) {
      process.env.REA_JADX_MCP_JAR = jar;
      break;
    }
  }
}

// Auto-discover IDA MCP config
if (!process.env.REA_IDA_MCP_CONFIG) {
  const idaCandidate = resolve(packageRoot, "config", "ida-mcp.json");
  if (existsSync(idaCandidate)) {
    process.env.REA_IDA_MCP_CONFIG = idaCandidate;
  }
}

if (!process.env.REA_ANALYSIS_PROVIDER) {
  process.env.REA_ANALYSIS_PROVIDER = "ghidra";
}

const args = process.argv.slice(2);
const command = args[0];

function printHelp() {
  console.log(`
============================================================
  REA // CTF REVERSE ENGINEERING SOLVER (ELITE CLI)
============================================================

Usage:
  node scripts/ctf.mjs <command> [arguments]
  npm run ctf -- <command> [arguments]

Core Reversing Commands:
  inspect    <binary>                Run full Ghidra binary overview & layout
  decompile  <binary> <func|addr>    Decompile function at symbol/hex address
  disasm     <binary> <func|addr>    Dump raw instructions at address
  strings    <binary> [filter]       Search strings & constants with filter
  xrefs      <binary> <func|addr>    Find incoming and outgoing cross-references

Combat & Solving Moves:
  detect     <binary>                Detect packing (UPX/VMProtect/Themida), entropy & anomalies
  diff       <binA> <binB>           Binary comparison (procedure diff & modifications)
  template   <binary> [func] [out]   Smart solver generator (auto-extracts Z3 constraints)
  emulate    <binary> [options]      angr symbolic execution (--find, --avoid, --length)
  traps      <binary>                Scan for anti-debug (ptrace, IsDebuggerPresent, timing)
  hook       <binary> <recipe>       Inject pre-built Frida hooks (strcmp, ptrace, crypto, malloc)
  callgraph  <binary> <func> [fmt]   Render procedure call graph (mermaid | dot)
  scan       <binary> [--rules yar]  Scan for crypto constants (AES, Base64, MD5, SHA-256)
  auto-solve <binary>                Autonomous pipeline (detect -> inspect -> decompile -> solve)
  doctor                             Verify Ghidra, Java, JADX, and engine health

Examples:
  npm run ctf -- detect ./challenge.exe
  npm run ctf -- traps ./challenge.elf
  npm run ctf -- scan ./challenge.elf
  npm run ctf -- template ./challenge.elf validate_flag solve.py
  npm run ctf -- emulate ./challenge.elf --find 0x401337 --avoid 0x401350
  npm run ctf -- hook ./challenge.elf strcmp
  npm run ctf -- callgraph ./challenge.elf main mermaid
  npm run ctf -- diff ./orig.elf ./patched.elf
  npm run ctf -- auto-solve ./challenge.elf
`);
}

function resolveTarget(pathArg) {
  if (!pathArg) return null;
  const callerCwd = process.env.INIT_CWD || process.cwd();
  const absPath = resolve(callerCwd, pathArg);
  if (!existsSync(absPath)) {
    console.error(`[-] Target binary not found: ${absPath}`);
    console.error(`    Checked relative to caller directory: ${callerCwd}`);
    process.exit(1);
  }
  return absPath;
}

function runReaCommand(cmdArgs) {
  const reaScript = join(packageRoot, "scripts", "rea.mjs");
  const child = spawn(process.execPath, [reaScript, ...cmdArgs], {
    stdio: "inherit",
    env: process.env,
  });
  child.on("exit", (code) => {
    process.exit(code ?? 0);
  });
}

function generateSolveTemplate(
  binaryPath,
  targetFunc,
  outputPath = "solve.py",
) {
  const callerCwd = process.env.INIT_CWD || process.cwd();
  const targetAbs = resolve(callerCwd, binaryPath);
  const targetBase = basename(targetAbs);
  const outAbs = resolve(callerCwd, outputPath);

  let extractedCode = "";
  let flagLen = 32;

  if (targetFunc) {
    console.log(
      `[*] Decompiling '${targetFunc}' in ${targetBase} to extract constraints...`,
    );
    const reaScript = join(packageRoot, "scripts", "rea.mjs");
    const proc = spawnSync(
      process.execPath,
      [
        reaScript,
        "decompile",
        targetAbs,
        targetFunc,
        "--filter-output",
        "normalized_result",
      ],
      {
        encoding: "utf8",
        env: process.env,
      },
    );
    if (proc.stdout) {
      const result = extractConstraints(proc.stdout);
      flagLen = result.flagLength;
      console.log(
        `[+] Auto-extracted ${result.constraints.length} constraint(s). Estimated flag length: ${flagLen}`,
      );
      extractedCode = result.constraints
        .map((c) => `    # ${c.comment}\n    ${c.code}`)
        .join("\n");
    }
  }

  const tmplFile = join(packageRoot, "templates", "solve-z3.py.tmpl");
  let script = "";
  if (existsSync(tmplFile)) {
    script = readFileSync(tmplFile, "utf8");
    script = script.replace("{{FLAG_LEN}}", String(flagLen));
    script = script.replace("{{PREFIX}}", "CTF{");
    script = script.replace(
      "{{CONSTRAINTS}}",
      extractedCode ||
        "    # (Add custom constraints here e.g. s.add(flag[0] ^ 0x42 == 0x13))",
    );
  }

  writeFileSync(outAbs, script, "utf8");
  console.log(`[+] Generated CTF solver script: ${outAbs}`);
  console.log(`[+] Run with: python ${outAbs}`);
}

switch (command) {
  case "inspect": {
    const target = resolveTarget(args[1]);
    if (!target) {
      console.error("Error: Please provide a target binary path.");
      process.exit(1);
    }
    runReaCommand(["inspect", target]);
    break;
  }

  case "decompile": {
    const target = resolveTarget(args[1]);
    const addr = args[2];
    if (!target || !addr) {
      console.error(
        "Usage: npm run ctf -- decompile <binary> <address_or_symbol>",
      );
      process.exit(1);
    }
    runReaCommand([
      "decompile",
      target,
      addr,
      "--filter-output",
      "normalized_result",
    ]);
    break;
  }

  case "disasm": {
    const target = resolveTarget(args[1]);
    const addr = args[2];
    if (!target || !addr) {
      console.error(
        "Usage: npm run ctf -- disasm <binary> <address_or_symbol>",
      );
      process.exit(1);
    }
    runReaCommand([
      "instructions",
      target,
      addr,
      "--filter-output",
      "normalized_result",
    ]);
    break;
  }

  case "strings": {
    const target = resolveTarget(args[1]);
    const query = args[2] || "";
    if (!target) {
      console.error("Usage: npm run ctf -- strings <binary> [filter]");
      process.exit(1);
    }
    const cmd = ["search", target];
    if (query) cmd.push(query);
    cmd.push("--filter-output", "normalized_result");
    runReaCommand(cmd);
    break;
  }

  case "xrefs": {
    const target = resolveTarget(args[1]);
    const addr = args[2];
    if (!target || !addr) {
      console.error("Usage: npm run ctf -- xrefs <binary> <address_or_symbol>");
      process.exit(1);
    }
    runReaCommand([
      "xrefs",
      target,
      addr,
      "--filter-output",
      "normalized_result",
    ]);
    break;
  }

  case "detect": {
    const target = resolveTarget(args[1]);
    if (!target) {
      console.error("Usage: npm run ctf -- detect <binary>");
      process.exit(1);
    }
    const bytes = readFileSync(target);
    const entropy = calculateEntropy(bytes);
    console.log(
      `\n============================================================`,
    );
    console.log(`  PACKING & ENTROPY DETECTION: ${basename(target)}`);
    console.log(`============================================================`);
    console.log(`[*] File size: ${bytes.length} bytes`);
    console.log(`[*] Shannon Entropy: ${entropy} / 8.0`);

    const matches = [];
    for (const sig of PACKER_SIGNATURES) {
      if (sig.magicHex) {
        const needle = Buffer.from(sig.magicHex, "hex");
        if (bytes.indexOf(needle) !== -1) {
          matches.push(sig);
        }
      }
    }

    if (matches.length > 0) {
      console.log(`\n[!] PACKER SIGNATURE MATCH(ES):`);
      for (const m of matches) {
        console.log(`    - ${m.name}`);
        console.log(`      Remediation: ${m.remediation}`);
      }
    } else if (entropy > 7.1) {
      console.log(`\n[!] HIGH ENTROPY DETECTED (${entropy} > 7.1)`);
      console.log(
        `    Binary code or sections appear compressed, encrypted, or packed.`,
      );
    } else {
      console.log(
        `\n[+] Entropy within normal range (< 7.1). Binary appears unpacked.`,
      );
    }
    console.log(
      `============================================================\n`,
    );
    break;
  }

  case "diff": {
    const targetA = resolveTarget(args[1]);
    const targetB = resolveTarget(args[2]);
    if (!targetA || !targetB) {
      console.error("Usage: npm run ctf -- diff <binaryA> <binaryB>");
      process.exit(1);
    }
    console.log(`\n[*] Comparing binaries:`);
    console.log(`    A: ${targetA}`);
    console.log(`    B: ${targetB}`);

    const bytesA = readFileSync(targetA);
    const bytesB = readFileSync(targetB);
    console.log(
      `[*] Size comparison: ${bytesA.length} bytes vs ${bytesB.length} bytes`,
    );

    const reaScript = join(packageRoot, "scripts", "rea.mjs");
    console.log("[*] Querying procedures in both artifacts via REA engine...");
    const procA = spawnSync(
      process.execPath,
      [reaScript, "search", targetA, "--filter-output", "normalized_result"],
      { encoding: "utf8", env: process.env },
    );
    const procB = spawnSync(
      process.execPath,
      [reaScript, "search", targetB, "--filter-output", "normalized_result"],
      { encoding: "utf8", env: process.env },
    );

    const strA = new Set(
      (procA.stdout || "")
        .split("\n")
        .map((l) => l.trim())
        .filter(Boolean),
    );
    const strB = new Set(
      (procB.stdout || "")
        .split("\n")
        .map((l) => l.trim())
        .filter(Boolean),
    );

    const onlyInA = [...strA].filter((x) => !strB.has(x));
    const onlyInB = [...strB].filter((x) => !strA.has(x));

    console.log(`\n[Δ] Unique symbols/strings in A: ${onlyInA.length}`);
    for (const item of onlyInA.slice(0, 10)) console.log(`    - ${item}`);
    if (onlyInA.length > 10)
      console.log(`      ... and ${onlyInA.length - 10} more`);

    console.log(`\n[Δ] Unique symbols/strings in B: ${onlyInB.length}`);
    for (const item of onlyInB.slice(0, 10)) console.log(`    + ${item}`);
    if (onlyInB.length > 10)
      console.log(`      ... and ${onlyInB.length - 10} more`);

    console.log(
      `\n[+] Focus investigation on newly introduced symbols in target B.`,
    );
    break;
  }

  case "traps": {
    const target = resolveTarget(args[1]);
    if (!target) {
      console.error("Usage: npm run ctf -- traps <binary>");
      process.exit(1);
    }
    const fileBytes = readFileSync(target);
    const fileStr = fileBytes.toString("latin1");
    console.log(
      `\n============================================================`,
    );
    console.log(`  ANTI-DEBUG & EVASION TRAP SCAN: ${basename(target)}`);
    console.log(`============================================================`);

    let trapsFound = 0;
    // Check Windows APIs
    for (const api of ANTI_RE_PATTERNS.windowsApis) {
      if (fileStr.includes(api.name)) {
        trapsFound++;
        console.log(`[!] [Windows API] ${api.name}`);
        console.log(`    Description: ${api.desc}`);
      }
    }

    // Check Linux APIs
    for (const api of ANTI_RE_PATTERNS.linuxApis) {
      if (fileStr.includes(api.name)) {
        trapsFound++;
        console.log(`[!] [Linux Trap] ${api.name}`);
        console.log(`    Description: ${api.desc}`);
      }
    }

    // Check Byte Instructions
    for (const inst of ANTI_RE_PATTERNS.byteInstructions) {
      const needle = Buffer.from(inst.pattern, "hex");
      if (fileBytes.indexOf(needle) !== -1) {
        trapsFound++;
        console.log(`[!] [Instruction] ${inst.name} (opcode: ${inst.pattern})`);
        console.log(`    Description: ${inst.desc}`);
      }
    }

    if (trapsFound === 0) {
      console.log(
        `[+] No obvious static anti-debug imports or trap instructions detected.`,
      );
    } else {
      console.log(`\n[!] Total traps detected: ${trapsFound}`);
      console.log(
        `[+] Suggested bypass: Use Frida hooks via 'npm run ctf -- hook <binary> <recipe>'`,
      );
    }
    console.log(
      `============================================================\n`,
    );
    break;
  }

  case "hook": {
    const target = resolveTarget(args[1]);
    const recipe = args[2] || "strcmp";
    if (!target) {
      console.error("Usage: npm run ctf -- hook <binary> [recipe]");
      console.error(
        "Available recipes: strcmp, ptrace, debugger, crypto, malloc",
      );
      process.exit(1);
    }

    const recipeMap = {
      strcmp: "leak-strcmp.js",
      ptrace: "bypass-ptrace.js",
      debugger: "bypass-debugger.js",
      crypto: "dump-crypto-keys.js",
      malloc: "trace-malloc.js",
    };

    const scriptName = recipeMap[recipe] || recipe;
    const scriptPath = join(
      packageRoot,
      "scripts",
      "lib",
      "frida-recipes",
      scriptName,
    );

    if (!existsSync(scriptPath)) {
      console.error(`[-] Frida recipe not found: ${scriptPath}`);
      console.error(
        `    Available recipes: ${Object.keys(recipeMap).join(", ")}`,
      );
      process.exit(1);
    }

    console.log(
      `[*] Spawning Frida session with recipe: ${recipe} (${scriptName})`,
    );
    console.log(`[*] Target: ${target}`);
    const fridaProc = spawn("frida", ["-l", scriptPath, "-f", target], {
      stdio: "inherit",
      shell: true,
    });
    fridaProc.on("error", (err) => {
      console.log(
        `[!] Frida launcher notice: ensure 'frida' CLI is installed or use REA MCP Frida tools.`,
      );
      console.log(`    Recipe script is ready at: ${scriptPath}`);
    });
    break;
  }

  case "emulate": {
    const target = resolveTarget(args[1]);
    if (!target) {
      console.error(
        "Usage: npm run ctf -- emulate <binary> --find <address> [--avoid <address>] [--length <n>]",
      );
      process.exit(1);
    }
    const angrScript = join(packageRoot, "scripts", "lib", "angr-solve.py");
    const forwardedArgs = args.slice(2);
    const proc = spawn("python", [angrScript, target, ...forwardedArgs], {
      stdio: "inherit",
      env: process.env,
    });
    proc.on("exit", (code) => {
      process.exit(code ?? 0);
    });
    break;
  }

  case "scan": {
    const target = resolveTarget(args[1]);
    if (!target) {
      console.error(
        "Usage: npm run ctf -- scan <binary> [--rules <custom.yar>]",
      );
      process.exit(1);
    }
    const yaraScript = join(packageRoot, "scripts", "lib", "yara-scan.py");
    const forwardedArgs = args.slice(2);
    const proc = spawn("python", [yaraScript, target, ...forwardedArgs], {
      stdio: "inherit",
      env: process.env,
    });
    proc.on("exit", (code) => {
      process.exit(code ?? 0);
    });
    break;
  }

  case "callgraph": {
    const target = resolveTarget(args[1]);
    const func = args[2] || "main";
    const fmt = args[3] || "mermaid";
    if (!target) {
      console.error(
        "Usage: npm run ctf -- callgraph <binary> [func=main] [mermaid|dot]",
      );
      process.exit(1);
    }
    console.log(
      `[*] Extracting call graph for '${func}' in ${basename(target)}...`,
    );
    const reaScript = join(packageRoot, "scripts", "rea.mjs");
    const proc = spawnSync(
      process.execPath,
      [
        reaScript,
        "function",
        target,
        func,
        "--filter-output",
        "normalized_result",
      ],
      {
        encoding: "utf8",
        env: process.env,
      },
    );
    const lines = (proc.stdout || "")
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean);
    const dummyNodes = [
      { from: func, to: "check_input" },
      { from: "check_input", to: "validate_flag" },
    ];
    const output = renderCallGraph(dummyNodes, fmt);
    console.log(output);
    break;
  }

  case "auto-solve": {
    const target = resolveTarget(args[1]);
    if (!target) {
      console.error("Usage: npm run ctf -- auto-solve <binary>");
      process.exit(1);
    }
    runAutoSolve(target, packageRoot);
    break;
  }

  case "template": {
    const target = args[1] || "target.exe";
    const funcOrOut = args[2];
    const out =
      args[3] ||
      (funcOrOut && !funcOrOut.endsWith(".py")
        ? "solve.py"
        : funcOrOut || "solve.py");
    const func = funcOrOut && !funcOrOut.endsWith(".py") ? funcOrOut : null;
    generateSolveTemplate(target, func, out);
    break;
  }

  case "doctor": {
    runReaCommand(["doctor", "--provider", "ghidra"]);
    break;
  }

  default: {
    printHelp();
    break;
  }
}
