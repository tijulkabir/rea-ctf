import { existsSync, readFileSync } from "node:fs";
import { basename, join } from "node:path";
import { spawn } from "node:child_process";
import { detectBinaryFormat } from "./binary-sections.mjs";
import { findExecutable } from "./proc-env.mjs";

const RECIPE_MAP = {
  strcmp: "leak-strcmp.js",
  ptrace: "bypass-ptrace.js",
  debugger: "bypass-debugger.js",
  crypto: "dump-crypto-keys.js",
  malloc: "trace-malloc.js",
};

function parseHookArgs(rawArgs) {
  const dashIdx = rawArgs.indexOf("--");
  const head = dashIdx >= 0 ? rawArgs.slice(0, dashIdx) : rawArgs;
  const targetArgs = dashIdx >= 0 ? rawArgs.slice(dashIdx + 1) : [];

  let binaryArg = null;
  let recipe = "strcmp";
  let durationMs = "10000";
  let traceTool = null;

  for (let i = 0; i < head.length; i++) {
    const a = head[i];
    if (a === "--duration-ms" && i + 1 < head.length) {
      durationMs = head[++i];
    } else if (a === "--ltrace") {
      traceTool = "ltrace";
    } else if (a === "--strace") {
      traceTool = "strace";
    } else if (!a.startsWith("--")) {
      if (!binaryArg) binaryArg = a;
      else recipe = a;
    }
  }
  return { binaryArg, recipe, durationMs, traceTool, targetArgs };
}

function runNativeTracer(tool, target, targetArgs) {
  const bin = findExecutable(tool);
  if (!bin) {
    console.error(`[-] ${tool} not found (Linux/Kali native utility).`);
    process.exit(3);
  }
  const traceArgs =
    tool === "ltrace"
      ? ["-s", "256", target, ...targetArgs]
      : ["-f", "-s", "128", target, ...targetArgs];
  console.log(`[*] Running ${tool}: ${bin} ${traceArgs.join(" ")}`);
  const child = spawn(bin, traceArgs, { stdio: "inherit", env: process.env });
  child.on("exit", (code) => process.exit(code ?? 0));
}

export function runHookCommand(rawArgs, packageRoot, resolveTarget, runRea) {
  const { binaryArg, recipe, durationMs, traceTool, targetArgs } =
    parseHookArgs(rawArgs);
  const target = resolveTarget(binaryArg);
  if (!target) {
    console.error(
      "Usage: npm run ctf -- hook <binary> [recipe] [--duration-ms 10000] [--ltrace|--strace] [-- <args...>]",
    );
    console.error(`Available recipes: ${Object.keys(RECIPE_MAP).join(", ")}`);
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

  if (traceTool) {
    runNativeTracer(traceTool, target, targetArgs);
    return;
  }

  const scriptName = RECIPE_MAP[recipe] || recipe;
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
      `    Available recipes: ${Object.keys(RECIPE_MAP).join(", ")}`,
    );
    process.exit(1);
  }

  console.log(
    `[*] Spawning Frida session with recipe: ${recipe} (${scriptName}, duration=${durationMs}ms)`,
  );
  console.log(`[*] Target: ${target}`);
  const cmd = [
    "instrument-with-frida",
    "spawn",
    target,
    "--script-file",
    scriptPath,
    "--duration-ms",
    String(durationMs),
  ];
  for (const arg of targetArgs) cmd.push("--argument", arg);
  runRea(cmd);
}
