#!/usr/bin/env node

/**
 * REA // CTF REV SOLVER CLI
 * High-speed CTF Reverse Engineering & Binary Exploitation Toolchain
 * Powered by Ghidra, REA Engine, angr, Frida, YARA, and Z3
 */

import { dirname, join, resolve, basename } from "node:path";
import { fileURLToPath } from "node:url";
import {
  existsSync,
  readFileSync,
  writeFileSync,
  mkdtempSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { spawn, spawnSync } from "node:child_process";

import {
  PACKER_SIGNATURES,
  calculateEntropy,
  entropyOfSlice,
  detectPackersBySection,
} from "./lib/packer-signatures.mjs";
import {
  extractConstraints,
  renderSolverScript,
} from "./lib/constraint-extractor.mjs";
import {
  recoverStructsFromPseudocode,
  recoverStructsFromPcode,
  renderStructsC,
} from "./lib/struct-recovery.mjs";
import { scanCryptoTables, formatCryptoFinding } from "./lib/crypto-tables.mjs";
import { ANTI_RE_PATTERNS } from "./lib/anti-re-patterns.mjs";
import { renderCallGraph } from "./lib/callgraph-render.mjs";
import { buildCallGraph } from "./lib/callgraph-build.mjs";
import { runAutoSolve } from "./lib/auto-solve-pipeline.mjs";
import { resolvePython, pythonHasModule } from "./lib/proc-env.mjs";
import { doctorCtf } from "./lib/doctor-ctf.mjs";
import { traceTaint } from "./lib/taint-tracker.mjs";
import {
  runGhidraScript,
  runGhidraScriptSync,
} from "./lib/ghidra-script-runner.mjs";
import { decodeIoctl, IRP_MJ } from "./lib/driver-analyzer.mjs";
import { parseSections, detectBinaryFormat } from "./lib/binary-sections.mjs";
import { runHookCommand } from "./lib/hook-runner.mjs";
import { runUnpackCommand } from "./lib/unpacker.mjs";
import { dispatchPwnSubcommand } from "./lib/pwn-workflow.mjs";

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
  pwn        <subcmd> [args]         Pwn kit: checksec, init, template, libc, seccomp, offset, dbg, fmtstr, cyclic, badchars, heap-mangle, heap-demangle, audit
  rop        <binary> [opts]         ROP gadget inventory/sequence (--libc, --gadgets, --call)
  taint      <binary> [func=main]    Static taint, fmtstr, bounds & heap lifecycle audit
  concolic   <binary> [options]      Concolic Symbion solver (--find, --symbolize-at, --auto-gdb)
  unflatten  <binary> <func> [opts]  OLLVM control-flow dispatcher unflattener
  gscript    <binary> <script>       Headless Ghidra FlatProgramAPI script runner
  driver     <sys> | ioctl <0xcode>  Windows kernel driver & IOCTL dispatch analyzer
  wasm       <module.wasm>           WASM inspection and interface comparison
  fw         <firmware.bin>          Firmware header and region analyzer
  ebpf       <bytecode.bin>          eBPF bytecode disassembler
  detect     <binary>                Detect packing (UPX/VMProtect/Themida), entropy & anomalies
  unpack     <binary> [--out <p>]    Unpack UPX (with magic repair) or extract PyInstaller CArchive
  slices     <binary> <func|0xaddr>  Locate loop basic-block slices in Ghidra for microexec
  diff       <binA> <binB> [func]    Binary comparison (pseudocode diff & modifications)
  template   <binary> [func] [out]   Smart solver generator (auto-extracts Z3 constraints)
  emulate    <binary> [options]      angr symbolic execution (--find, --avoid, --input-mode)
  traps      <binary>                Scan for anti-debug (ptrace, IsDebuggerPresent, timing)
  hook       <binary> <recipe>       Inject Frida hooks or run --ltrace/--strace (--duration-ms)
  callgraph  <binary> <func> [fmt]   Render procedure call graph (mermaid | dot)
  scan       <binary> [--rules yar]  Scan for crypto constants (AES, Base64, MD5, SHA-256)
  auto-solve <binary>                Autonomous pipeline (triage -> callgraph -> taint -> SMT)
  doctor                             Verify Ghidra, Java, JADX, and engine health

Layout, Micro-Execution & Crypto Recognition (Phase 9):
  struct     <binary> <func> [opts]  Recover struct fields & pointer offsets as C (--pcode, --json, --model)
  microexec  <binary> --start <a>    Unicorn slice oracle: --mode run | probe | invert --target <hex>
  crypto     <binary> [--json]       Identify S-boxes, rolling permutations, MDS matrices, hash/cipher tables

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
  npm run ctf -- struct ./challenge.elf parse_packet --pcode
  npm run ctf -- crypto ./challenge.exe
  npm run ctf -- microexec ./challenge.elf --start 0x401200 --input-reg rdi --len-reg rsi --mode invert --target 1022314f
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

/** Split argv into positionals and --flags (boolean or value-taking). */
function splitFlags(list, booleanFlags, valueFlags) {
  const pos = [];
  const opts = {};
  for (let i = 0; i < list.length; i++) {
    const a = list[i];
    if (a.startsWith("--")) {
      const name = a.slice(2);
      if (booleanFlags.includes(name)) opts[name] = true;
      else if (valueFlags.includes(name)) {
        if (i + 1 >= list.length) {
          console.error(`[-] --${name} requires a value`);
          process.exit(1);
        }
        opts[name] = list[++i];
      } else {
        console.error(`[-] Unknown option --${name}`);
        process.exit(1);
      }
    } else pos.push(a);
  }
  return { pos, opts };
}

function emitStructs(result, asJson) {
  if (asJson) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }
  if (!result.structs.length) {
    console.error(
      `[-] No pointer-relative memory accesses recovered (source: ${result.source}).`,
    );
    process.exit(2);
  }
  console.log(renderStructsC(result));
  const fields = result.structs.reduce((n, s) => n + s.fields.length, 0);
  console.error(
    `[+] ${result.structs.length} struct(s), ${fields} field(s) recovered from ${result.source}${result.records !== undefined ? ` (${result.records} P-code access records)` : ""}.`,
  );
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

  let extraction = { flagLength: 32, constraints: [] };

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
      extraction = extractConstraints(proc.stdout);
      console.log(
        `[+] Auto-extracted ${extraction.constraints.length} constraint(s). Estimated flag length: ${extraction.flagLength}`,
      );
      for (const l of extraction.nonLinearLoops) {
        console.log(
          `[!] Non-linear loop over '${l.loopVar}' (${l.ops.join(", ")}) not modelled statically — use 'microexec --mode invert'${l.targetHex ? ` --target ${l.targetHex}` : ""}`,
        );
      }
    }
  }

  const tmplFile = join(packageRoot, "templates", "solve-z3.py.tmpl");
  if (!existsSync(tmplFile)) {
    console.error(`[-] Solver template missing: ${tmplFile}`);
    process.exit(1);
  }
  const script = renderSolverScript(
    readFileSync(tmplFile, "utf8"),
    extraction,
    "CTF{",
  );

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
    runHookCommand(args.slice(1), packageRoot, resolveTarget, runReaCommand);
    break;
  }

  case "unpack": {
    runUnpackCommand(args, resolveTarget);
    break;
  }

  case "slices": {
    const target = resolveTarget(args[1]);
    const func = args[2] || "main";
    if (!target) {
      console.error("Usage: npm run ctf -- slices <binary> <func|0xaddr>");
      process.exit(1);
    }
    const work = mkdtempSync(join(tmpdir(), "rea-slices-"));
    const outFile = join(work, "slices.jsonl");
    try {
      runGhidraScriptSync(
        target,
        join(
          packageRoot,
          "scripts",
          "lib",
          "ghidra-scripts",
          "SliceFinder.java",
        ),
        [func, outFile],
      );
      if (!existsSync(outFile)) {
        console.error("[-] No loop slices recovered.");
        process.exit(2);
      }
      const raw = readFileSync(outFile, "utf8").trim();
      console.log(raw || "[-] Zero back-edge loop slices found.");
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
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
        "Usage: npm run ctf -- pwn <checksec|init|template|libc|seccomp|offset|dbg|cyclic|badchars|fmtstr|heap-mangle|heap-demangle|audit> [args]",
      );
      console.error("Examples:");
      console.error("  npm run ctf -- pwn checksec <binary>");
      console.error(
        "  npm run ctf -- pwn init <binary> --libc libc.so.6 --ld ld.so",
      );
      console.error(
        "  npm run ctf -- pwn template <binary> --libc libc.so.6 --remote 127.0.0.1:9001",
      );
      console.error("  npm run ctf -- pwn libc <libc.so.6>");
      console.error("  npm run ctf -- pwn seccomp <binary>");
      console.error("  npm run ctf -- pwn offset <binary>");
      console.error(
        '  npm run ctf -- pwn dbg <binary> --break main --cmds "vmmap;canary;bins"',
      );
      console.error("  npm run ctf -- pwn cyclic --length 64");
      console.error(
        "  npm run ctf -- pwn heap-mangle 0x55555555b2a0 0x55555555b010",
      );
      console.error("  npm run ctf -- pwn audit <binary>");
      process.exit(1);
    }
    const handled = dispatchPwnSubcommand(
      sub,
      rest,
      packageRoot,
      resolveTarget,
    );
    if (handled !== false) break;

    const py = resolvePython();
    if (!py) {
      console.error("[-] Python 3 not found.");
      process.exit(3);
    }
    const kit = join(packageRoot, "scripts", "lib", "pwn-kit.py");
    if (sub === "checksec" || sub === "libc") {
      if (!rest[0] || rest[0].startsWith("--")) {
        console.error(`Usage: npm run ctf -- pwn ${sub} <file>`);
        process.exit(1);
      }
      rest[0] = resolveTarget(rest[0]);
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
    console.log(
      `[*] Static taint & Pwn bounds audit from '${root}' (depth 2)...`,
    );
    const res = traceTaint(packageRoot, target, root);
    if (!res.length) {
      console.log(
        "[+] No source-to-sink or bounds/format-string hazards found in scanned functions.",
      );
      break;
    }
    for (const { fn, findings } of res) {
      for (const f of findings) {
        console.log(
          `[!] ${fn} [${f.kind || "taint"}]: '${f.var}' -> ${f.sink}  >> ${f.line}`,
        );
      }
    }
    console.log(
      `[+] ${res.reduce((n, r) => n + r.findings.length, 0)} hazard(s) detected.`,
    );
    break;
  }

  case "rop": {
    const target = resolveTarget(args[1]);
    if (!target) {
      console.error(
        'Usage: npm run ctf -- rop <binary> [--libc libc.so.6] [--gadgets "pop rdi"|*] [--call func,arg1,...]',
      );
      process.exit(1);
    }
    const py = resolvePython();
    if (!py || !pythonHasModule(py, "pwn")) {
      console.error("[-] pwntools unavailable.");
      process.exit(3);
    }
    const ropArgs = args.slice(2);
    const libcIdx = ropArgs.indexOf("--libc");
    if (libcIdx >= 0 && ropArgs[libcIdx + 1]) {
      ropArgs[libcIdx + 1] = resolveTarget(ropArgs[libcIdx + 1]);
    }
    const kit = join(packageRoot, "scripts", "lib", "pwn-kit.py");
    const proc = spawn(py.cmd, [...py.args, kit, "rop", target, ...ropArgs], {
      stdio: "inherit",
      env: process.env,
    });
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

  case "struct": {
    const { pos, opts } = splitFlags(
      args.slice(1),
      ["pcode", "json"],
      ["model", "from-file"],
    );
    const usage =
      "Usage: npm run ctf -- struct <binary> <func|0xaddr|*> [--pcode] [--json] [--model lp64|llp64|ilp32]\n" +
      "       npm run ctf -- struct --from-file <pseudocode.c> [--json] [--model lp64|llp64|ilp32]";
    if (opts.model && !["lp64", "llp64", "ilp32"].includes(opts.model)) {
      console.error(`[-] Unknown data model '${opts.model}'.\n${usage}`);
      process.exit(1);
    }
    let result;
    if (opts["from-file"]) {
      const src = resolveTarget(opts["from-file"]);
      result = recoverStructsFromPseudocode(readFileSync(src, "utf8"), {
        dataModel: opts.model || "lp64",
      });
    } else {
      const target = resolveTarget(pos[0]);
      const func = pos[1];
      if (!target || !func) {
        console.error(usage);
        process.exit(1);
      }
      const buf = readFileSync(target);
      const fmt = detectBinaryFormat(buf, target);
      const model =
        opts.model ||
        (fmt.bits === 32 ? "ilp32" : fmt.format === "pe" ? "llp64" : "lp64");
      if (opts.pcode) {
        const work = mkdtempSync(join(tmpdir(), "rea-struct-"));
        const outFile = join(work, "accesses.jsonl");
        console.error(
          `[*] Walking high P-code LOAD/STORE chains for '${func}' (Ghidra headless)...`,
        );
        let tail = "";
        let proc;
        try {
          proc = runGhidraScript(
            target,
            join(
              packageRoot,
              "scripts",
              "lib",
              "ghidra-scripts",
              "StructRecover.java",
            ),
            [func, outFile],
            { stdio: ["ignore", "pipe", "pipe"] },
          );
        } catch (e) {
          console.error(`[-] ${e.message}`);
          process.exit(4);
        }
        const keep = (d) => {
          tail = (tail + d.toString()).slice(-6000);
        };
        proc.stdout.on("data", keep);
        proc.stderr.on("data", keep);
        proc.on("exit", (code) => {
          const ok = existsSync(outFile);
          if (code !== 0 || !ok) {
            console.error(
              `[-] Ghidra headless failed (exit ${code}). Last output:\n${tail}`,
            );
            rmSync(work, { recursive: true, force: true });
            process.exit(4);
          }
          const r = recoverStructsFromPcode(readFileSync(outFile, "utf8"), {
            dataModel: model,
          });
          rmSync(work, { recursive: true, force: true });
          emitStructs(r, opts.json);
        });
        break;
      }
      const reaScript = join(packageRoot, "scripts", "rea.mjs");
      const dec = spawnSync(
        process.execPath,
        [
          reaScript,
          "decompile",
          target,
          func,
          "--filter-output",
          "normalized_result",
        ],
        { encoding: "utf8", env: process.env, maxBuffer: 32 * 1024 * 1024 },
      );
      if (dec.status !== 0 || !dec.stdout || dec.stdout.trim().length < 10) {
        console.error(
          `[-] Decompilation of '${func}' failed (exit ${dec.status}). Retry with --pcode or an 0x address.`,
        );
        if (dec.stderr)
          console.error(dec.stderr.trim().split("\n").slice(-5).join("\n"));
        process.exit(2);
      }
      result = recoverStructsFromPseudocode(dec.stdout, { dataModel: model });
    }
    emitStructs(result, opts.json);
    break;
  }

  case "crypto": {
    const { pos, opts } = splitFlags(args.slice(1), ["json", "no-generic"], []);
    const target = resolveTarget(pos[0]);
    if (!target) {
      console.error(
        "Usage: npm run ctf -- crypto <binary> [--json] [--no-generic]",
      );
      process.exit(1);
    }
    const buf = readFileSync(target);
    const sections = parseSections("", buf);
    const t0 = Date.now();
    const findings = scanCryptoTables(buf, {
      sections,
      generic: !opts["no-generic"],
    });
    if (opts.json) {
      console.log(
        JSON.stringify({ target, bytes: buf.length, findings }, null, 2),
      );
      break;
    }
    console.log(
      `\n==== CRYPTO TABLE & S-BOX SCAN: ${basename(target)} (${buf.length} bytes, ${Date.now() - t0} ms) ====`,
    );
    if (!findings.length) {
      console.log(
        "[+] No known cryptographic tables, bijective S-boxes, or MDS matrices found.",
      );
    } else {
      for (const f of findings) console.log(`  ${formatCryptoFinding(f)}`);
      const fams = [...new Set(findings.map((f) => f.family))];
      console.log(
        `\n[!] ${findings.length} finding(s); families: ${fams.join(", ")}`,
      );
    }
    console.log("====\n");
    break;
  }

  case "microexec": {
    const rest = args.slice(1);
    const usage =
      "Usage: npm run ctf -- microexec <binary> --start <0xaddr> [--until <0xaddr>] [--input-reg rdi] [--len-reg rsi]\n" +
      "                                [--output-reg rdx] [--mode run|probe|invert] [--input-str S | --input HEX] [--target HEX]\n" +
      "       npm run ctf -- microexec --code <hex> --arch x86_64 --start 0x10000 ...";
    if (!rest.length || !rest.includes("--start")) {
      console.error(usage);
      process.exit(1);
    }
    if (rest[0] && !rest[0].startsWith("--")) rest[0] = resolveTarget(rest[0]);
    const py = resolvePython();
    if (!py || !pythonHasModule(py, "unicorn")) {
      console.error("[-] unicorn unavailable (pip install unicorn).");
      process.exit(3);
    }
    const script = join(packageRoot, "scripts", "lib", "microexec.py");
    const proc = spawn(py.cmd, [...py.args, script, ...rest], {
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
