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
  entropyOfSlice,
  detectPackersBySection,
} from "./lib/packer-signatures.mjs";
import { extractConstraints } from "./lib/constraint-extractor.mjs";
import { ANTI_RE_PATTERNS } from "./lib/anti-re-patterns.mjs";
import { renderCallGraph } from "./lib/callgraph-render.mjs";
import { buildCallGraph } from "./lib/callgraph-build.mjs";
import { runAutoSolve } from "./lib/auto-solve-pipeline.mjs";
import { resolvePython, pythonHasModule } from "./lib/proc-env.mjs";
import { doctorCtf } from "./lib/doctor-ctf.mjs";
import { traceTaint } from "./lib/taint-tracker.mjs";
import { runGhidraScript } from "./lib/ghidra-script-runner.mjs";
import { decodeIoctl, IRP_MJ } from "./lib/driver-analyzer.mjs";
import { parseSections, detectBinaryFormat } from "./lib/binary-sections.mjs";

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
  pwn        <subcmd> [args]         Pwn kit: checksec, cyclic, badchars, fmtstr
  rop        <binary> [opts]         ROP gadget finding & chain generator (--call)
  taint      <binary> [func=main]    Source-to-sink dataflow taint tracking
  concolic   <binary> [options]      Concolic Symbion solver (--find, --symbolize-at, --gdb)
  unflatten  <binary> <func> [opts]  OLLVM control-flow dispatcher unflattener
  gscript    <binary> <script>       Headless Ghidra FlatProgramAPI script runner
  driver     <sys> | ioctl <0xcode>  Windows kernel driver & IOCTL dispatch analyzer
  wasm       <module.wasm>           WASM inspection and interface comparison
  fw         <firmware.bin>          Firmware header and region analyzer
  ebpf       <bytecode.bin>          eBPF bytecode disassembler
  detect     <binary>                Detect packing (UPX/VMProtect/Themida), entropy & anomalies
  diff       <binA> <binB> [func]    Binary comparison (pseudocode diff & modifications)
  template   <binary> [func] [out]   Smart solver generator (auto-extracts Z3 constraints)
  emulate    <binary> [options]      angr symbolic execution (--find, --avoid, --length)
  traps      <binary>                Scan for anti-debug (ptrace, IsDebuggerPresent, timing)
  hook       <binary> <recipe>       Inject pre-built Frida hooks (strcmp, ptrace, crypto, malloc)
  callgraph  <binary> <func> [fmt]   Render procedure call graph (mermaid | dot)
  scan       <binary> [--rules yar]  Scan for crypto constants (AES, Base64, MD5, SHA-256)
  auto-solve <binary>                Autonomous pipeline (triage -> callgraph -> taint -> SMT)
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

function runReaCommandSync(cmdArgs) {
  const reaScript = join(packageRoot, "scripts", "rea.mjs");
  return spawnSync(process.execPath, [reaScript, ...cmdArgs], {
    stdio: "inherit",
    env: process.env,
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

  if (!existsSync(targetAbs)) {
    console.error(`[-] Target binary not found: ${targetAbs}`);
    process.exit(1);
  }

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
        .map((c) => {
          const indentedCode = c.code
            .split("\n")
            .map((line) => (line.startsWith("    ") ? line : `    ${line}`))
            .join("\n");
          return `    # ${c.comment}\n${indentedCode}`;
        })
        .join("\n\n");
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
    const reaScript = join(packageRoot, "scripts", "rea.mjs");
    const layout = spawnSync(
      process.execPath,
      [
        reaScript,
        "inspect-binary-layout",
        target,
        "--filter-output",
        "normalized_result",
      ],
      { encoding: "utf8", env: process.env, maxBuffer: 64 * 1024 * 1024 },
    );

    const sections = parseSections(layout.stdout || "", bytes);
    console.log(`\n==== PACKING & ENTROPY: ${basename(target)} ====`);
    console.log(
      `[*] File size: ${bytes.length} bytes | Whole-file entropy: ${calculateEntropy(bytes)}`,
    );

    let suspicious = 0;
    for (const sec of sections) {
      const h = entropyOfSlice(
        bytes,
        sec.fileOffset,
        sec.fileOffset + sec.fileSize,
      );
      const flag = h > 7.0 ? "  <-- HIGH (packed/encrypted)" : "";
      if (h > 7.0 && sec.fileSize > 512) suspicious++;
      console.log(
        `    ${sec.name.padEnd(12)} off=0x${sec.fileOffset.toString(16)} size=${sec.fileSize} H=${h}${flag}`,
      );
    }
    const nameHits = detectPackersBySection(sections.map((s) => s.name));
    for (const { sig, section } of nameHits) {
      console.log(
        `[!] PACKER by section '${section}': ${sig.name}\n    ${sig.remediation}`,
      );
    }
    if (!nameHits.length && !suspicious) {
      console.log(`[+] No packer sections or high-entropy regions detected.`);
    }
    console.log(`====\n`);
    break;
  }

  case "diff": {
    const targetA = resolveTarget(args[1]);
    const targetB = resolveTarget(args[2]);
    const funcOrAddr = args[3];
    if (!targetA || !targetB) {
      console.error(
        "Usage: npm run ctf -- diff <binaryA> <binaryB> [function_or_addr]",
      );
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

    if (funcOrAddr) {
      console.log(`\n[*] Decompiling and diffing function '${funcOrAddr}'...`);
      const decompA = spawnSync(
        process.execPath,
        [
          reaScript,
          "decompile",
          targetA,
          funcOrAddr,
          "--filter-output",
          "normalized_result",
        ],
        { encoding: "utf8", env: process.env },
      );
      const decompB = spawnSync(
        process.execPath,
        [
          reaScript,
          "decompile",
          targetB,
          funcOrAddr,
          "--filter-output",
          "normalized_result",
        ],
        { encoding: "utf8", env: process.env },
      );

      const linesA = (decompA.stdout || "").split(/\r?\n/);
      const linesB = (decompB.stdout || "").split(/\r?\n/);

      console.log(`\n==== PSEUDOCODE DIFF: ${funcOrAddr} ====`);
      let diffCount = 0;
      const maxLines = Math.max(linesA.length, linesB.length);
      for (let i = 0; i < maxLines; i++) {
        const la = linesA[i] ?? "";
        const lb = linesB[i] ?? "";
        if (la !== lb) {
          diffCount++;
          if (la) console.log(`  - ${la}`);
          if (lb) console.log(`  + ${lb}`);
        }
      }
      if (diffCount === 0) {
        console.log(`[+] Pseudocode is identical for '${funcOrAddr}'.`);
      } else {
        console.log(
          `\n[!] Found ${diffCount} modified line(s) in '${funcOrAddr}'.`,
        );
      }
      console.log(`====\n`);
      break;
    }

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

    console.log(`\n[+] To diff a specific decompiled function, run:`);
    console.log(`    npm run ctf -- diff <binaryA> <binaryB> <function_name>`);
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
      if (!inst.rawFileSafe) continue; // skip 0xCC-class noise in raw-file mode
      const needle = Buffer.from(inst.pattern, "hex");
      if (fileBytes.indexOf(needle) !== -1) {
        trapsFound++;
        console.log(
          `[!] [Instruction] ${inst.name} (opcode: ${inst.pattern}) — ${inst.desc}`,
        );
      }
    }

    if (trapsFound === 0) {
      console.log(
        `[+] No obvious static anti-debug imports or trap instructions detected.`,
      );
    } else {
      console.log(`\n[!] Total traps detected: ${trapsFound}`);
      const { isDll } = detectBinaryFormat(fileBytes, target);
      if (isDll) {
        console.log(
          `[+] Suggested bypass: Target is a dynamic library (DLL). Attach Frida to host process loading this library or invoke via rundll32.`,
        );
      } else {
        console.log(
          `[+] Suggested bypass: Use Frida hooks via 'npm run ctf -- hook <binary> <recipe>'`,
        );
      }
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

    const fileBuf = existsSync(target) ? readFileSync(target) : null;
    const { isDll } = detectBinaryFormat(fileBuf, target);
    if (isDll) {
      console.error(
        `[-] Cannot spawn '${basename(target)}' directly: target is a dynamic library (DLL / shared object).`,
      );
      console.error(
        `[*] For libraries, inject via an active host process or rundll32:`,
      );
      console.error(
        `    rundll32 mode:   npm run ctf -- hook rundll32.exe ${recipe} -- "${target},DllMain"`,
      );
      console.error(
        `    attach to PID:   npx rea instrument-with-frida attach <PID> --script-file <path>`,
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
    runReaCommand([
      "instrument-with-frida",
      "spawn",
      target,
      "--script-file",
      scriptPath,
    ]);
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
    const py = resolvePython();
    if (!py) {
      console.error("[-] Python 3 not found on PATH or via py launcher.");
      process.exit(1);
    }
    const angrScript = join(packageRoot, "scripts", "lib", "angr-solve.py");
    const forwardedArgs = args.slice(2);
    const proc = spawn(
      py.cmd,
      [...py.args, angrScript, target, ...forwardedArgs],
      {
        stdio: "inherit",
        env: process.env,
      },
    );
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
    const py = resolvePython();
    if (!py) {
      console.error("[-] Python 3 not found on PATH or via py launcher.");
      process.exit(1);
    }
    const yaraScript = join(packageRoot, "scripts", "lib", "yara-scan.py");
    const forwardedArgs = args.slice(2);
    const proc = spawn(
      py.cmd,
      [...py.args, yaraScript, target, ...forwardedArgs],
      {
        stdio: "inherit",
        env: process.env,
      },
    );
    proc.on("exit", (code) => {
      process.exit(code ?? 0);
    });
    break;
  }

  case "callgraph": {
    const target = resolveTarget(args[1]);
    const func = args[2] || "main";
    const fmt = args[3] || "mermaid";
    const depth = parseInt(args[4] || "1", 10);
    if (!target) {
      console.error(
        "Usage: npm run ctf -- callgraph <binary> [func=main] [mermaid|dot] [depth=1]",
      );
      process.exit(1);
    }
    console.log(
      `[*] Building real call graph for '${func}' in ${basename(target)} (BFS depth ${depth})...`,
    );
    const edges = buildCallGraph(packageRoot, target, func, depth);
    if (edges.length === 0) {
      console.error(
        `[-] No callee edges resolved. Is '${func}' a defined function? Try an 0x address.`,
      );
      process.exit(2);
    }
    console.log(renderCallGraph(edges, fmt));
    console.error(
      `[+] ${edges.length} edges across ${new Set(edges.flatMap((e) => [e.from, e.to])).size} nodes.`,
    );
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
    if (!args[1] || args[1] === "--help" || args[1] === "-h") {
      console.error(
        "Usage: npm run ctf -- template <binary> [func] [output_solve.py]",
      );
      console.error(
        "Example: npm run ctf -- template ./challenge.exe validate_flag solve.py",
      );
      process.exit(1);
    }
    const target = resolveTarget(args[1]);
    if (!target) {
      console.error(`[-] Target binary not found: ${args[1]}`);
      process.exit(1);
    }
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

  case "pwn": {
    const sub = args[1];
    const rest = args.slice(2);
    if (!sub) {
      console.error(
        "Usage: npm run ctf -- pwn <checksec|cyclic|badchars|fmtstr> [arguments]",
      );
      console.error("Examples:");
      console.error("  npm run ctf -- pwn checksec <binary>");
      console.error("  npm run ctf -- pwn cyclic --length 64");
      console.error("  npm run ctf -- pwn cyclic --find 0x6161616c");
      console.error('  npm run ctf -- pwn badchars --exclude "00 0a 0d"');
      console.error("  npm run ctf -- pwn fmtstr --max 20");
      process.exit(1);
    }
    const py = resolvePython();
    if (!py) {
      console.error("[-] Python 3 not found.");
      process.exit(3);
    }
    const kit = join(packageRoot, "scripts", "lib", "pwn-kit.py");
    // checksec takes a binary (resolve it); others are offline math.
    if (sub === "checksec") {
      if (!rest[0]) {
        console.error("Usage: npm run ctf -- pwn checksec <binary>");
        process.exit(1);
      }
      const t = resolveTarget(rest[0]);
      rest[0] = t;
    }
    const proc = spawn(py.cmd, [...py.args, kit, sub, ...rest], {
      stdio: "inherit",
      env: process.env,
    });
    proc.on("exit", (c) => process.exit(c ?? 0));
    break;
  }

  case "taint": {
    const target = resolveTarget(args[1]);
    const root = args[2] || "main";
    if (!target) {
      console.error("Usage: npm run ctf -- taint <binary> [func=main]");
      process.exit(1);
    }
    console.log(`[*] Source->sink taint from '${root}' (depth 2)...`);
    const res = traceTaint(packageRoot, target, root);
    if (!res.length) {
      console.log("[+] No source-to-sink flow found in scanned functions.");
      break;
    }
    for (const { fn, findings } of res) {
      for (const f of findings) {
        console.log(
          `[!] ${fn}: tainted '${f.var}' reaches ${f.sink}()  >> ${f.line}`,
        );
      }
    }
    console.log(
      `[+] ${res.reduce((n, r) => n + r.findings.length, 0)} tainted sink(s). Prioritize these for exploitation/fuzzing.`,
    );
    break;
  }

  case "rop": {
    const target = resolveTarget(args[1]);
    if (!target) {
      console.error(
        "Usage: npm run ctf -- rop <binary> [--call func,arg1,...]",
      );
      process.exit(1);
    }
    const py = resolvePython();
    if (!py || !pythonHasModule(py, "pwn")) {
      console.error("[-] pwntools unavailable.");
      process.exit(3);
    }
    const kit = join(packageRoot, "scripts", "lib", "pwn-kit.py");
    const proc = spawn(
      py.cmd,
      [...py.args, kit, "rop", target, ...args.slice(2)],
      {
        stdio: "inherit",
        env: process.env,
      },
    );
    proc.on("exit", (c) => process.exit(c ?? 0));
    break;
  }

  case "concolic": {
    const target = resolveTarget(args[1]);
    if (!target) {
      console.error(
        "Usage: npm run ctf -- concolic <binary> --find <0xaddr> --symbolize-at <0xaddr> [--gdb host:port] [--avoid a,b]",
      );
      process.exit(1);
    }
    const py = resolvePython();
    if (!py || !pythonHasModule(py, "angr")) {
      console.error("[-] angr unavailable.");
      process.exit(3);
    }
    const script = join(packageRoot, "scripts", "lib", "concolic-solve.py");
    const proc = spawn(py.cmd, [...py.args, script, target, ...args.slice(2)], {
      stdio: "inherit",
      env: process.env,
    });
    proc.on("exit", (c) => process.exit(c ?? 0));
    break;
  }

  case "unflatten": {
    const target = resolveTarget(args[1]);
    const fn = args[2];
    if (!target || !fn) {
      console.error(
        "Usage: npm run ctf -- unflatten <binary> <func_0xaddr> --dispatcher <0xaddr> [--state-off 0x3c]",
      );
      process.exit(1);
    }
    const py = resolvePython();
    if (!py || !pythonHasModule(py, "angr")) {
      console.error("[-] angr unavailable.");
      process.exit(3);
    }
    const script = join(packageRoot, "scripts", "lib", "deflatten.py");
    const proc = spawn(
      py.cmd,
      [...py.args, script, target, fn, ...args.slice(3)],
      {
        stdio: "inherit",
        env: process.env,
      },
    );
    proc.on("exit", (c) => process.exit(c ?? 0));
    break;
  }

  case "gscript": {
    const target = resolveTarget(args[1]);
    let script = args[2];
    if (!target || !script) {
      console.error(
        "Usage: npm run ctf -- gscript <binary> <Script.java|.py> [script-args...]",
      );
      process.exit(1);
    }
    if (!existsSync(script)) {
      const bundled = join(
        packageRoot,
        "scripts",
        "lib",
        "ghidra-scripts",
        script,
      );
      if (existsSync(bundled)) script = bundled;
    }
    try {
      const proc = runGhidraScript(
        target,
        resolve(process.env.INIT_CWD || process.cwd(), script),
        args.slice(3),
      );
      proc.on("exit", (c) => process.exit(c ?? 0));
    } catch (e) {
      console.error(`[-] ${e.message}`);
      process.exit(4);
    }
    break;
  }

  case "driver": {
    const sub = args[1];
    if (sub === "ioctl") {
      const code = args[2];
      if (!code) {
        console.error("Usage: npm run ctf -- driver ioctl <0xcode>");
        process.exit(1);
      }
      const dec = decodeIoctl(code);
      console.log(`==== IOCTL ${dec.raw} ====`);
      for (const [k, v] of Object.entries(dec)) {
        console.log(`  ${k.padEnd(11)}: ${v}`);
      }
      break;
    }
    const target = resolveTarget(args[1]);
    if (!target) {
      console.error(
        "Usage: npm run ctf -- driver <driver.sys> | driver ioctl <0xcode>",
      );
      process.exit(1);
    }
    console.log(
      `[*] Recovering IRP MajorFunction dispatch table via Ghidra headless...`,
    );
    try {
      const proc = runGhidraScript(
        target,
        join(
          packageRoot,
          "scripts",
          "lib",
          "ghidra-scripts",
          "IoctlDispatch.java",
        ),
      );
      proc.on("exit", (c) => process.exit(c ?? 0));
    } catch (e) {
      console.error(`[-] ${e.message}`);
      process.exit(4);
    }
    break;
  }

  case "wasm": {
    const target = resolveTarget(args[1]);
    if (!target) {
      console.error("Usage: npm run ctf -- wasm <module.wasm>");
      process.exit(1);
    }
    runReaCommand([
      "inspect-wasm-artifact",
      target,
      "--filter-output",
      "normalized_result",
    ]);
    break;
  }

  case "fw": {
    const target = resolveTarget(args[1]);
    if (!target) {
      console.error("Usage: npm run ctf -- fw <firmware.bin>");
      process.exit(1);
    }
    runReaCommand([
      "inspect-firmware-regions",
      target,
      "--filter-output",
      "normalized_result",
    ]);
    break;
  }

  case "ebpf": {
    const target = resolveTarget(args[1]);
    if (!target) {
      console.error("Usage: npm run ctf -- ebpf <bytecode.bin> [--offset 0]");
      process.exit(1);
    }
    const py = resolvePython();
    if (!py || !pythonHasModule(py, "capstone")) {
      console.error("[-] capstone unavailable.");
      process.exit(3);
    }
    const s = join(packageRoot, "scripts", "lib", "ebpf-disasm.py");
    const proc = spawn(py.cmd, [...py.args, s, target, ...args.slice(2)], {
      stdio: "inherit",
      env: process.env,
    });
    proc.on("exit", (c) => process.exit(c ?? 0));
    break;
  }

  case "doctor": {
    runReaCommandSync(["doctor", "--provider", "ghidra"]);
    const ok = doctorCtf();
    process.exit(ok ? 0 : 1);
  }

  default: {
    printHelp();
    break;
  }
}
