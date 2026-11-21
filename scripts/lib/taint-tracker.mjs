import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { parseCallees } from "./callgraph-build.mjs";

export const TAINT_SOURCES = [
  "argv",
  "getenv",
  "scanf",
  "__isoc99_scanf",
  "read",
  "recv",
  "fgets",
  "gets",
  "fread",
  "main",
];

export const TAINT_SINKS = [
  "system",
  "popen",
  "execl",
  "execve",
  "execvp",
  "strcpy",
  "strcat",
  "sprintf",
  "vsprintf",
  "memcpy",
  "gets",
  "wcscpy",
];

/** Decompile one function via REA. */
function decompile(packageRoot, binary, fn) {
  const rea = join(packageRoot, "scripts", "rea.mjs");
  const r = spawnSync(
    process.execPath,
    [rea, "decompile", binary, fn, "--filter-output", "normalized_result"],
    { encoding: "utf8", env: process.env, maxBuffer: 32 * 1024 * 1024 },
  );
  return r.stdout || "";
}

/**
 * Intra-procedural taint: track variables assigned from a source call, then
 * report any sink call whose argument text references a tainted variable.
 * Returns {tainted:Set, findings:[{sink,line,var}]}.
 */
export function taintFunction(code) {
  const tainted = new Set();
  const findings = [];
  const assignFromSource = new RegExp(
    `(\\w+)\\s*=\\s*[^;]*\\b(${TAINT_SOURCES.join("|")})\\b`,
  );
  const sourceArgRef = new RegExp(
    `\\b(${TAINT_SOURCES.join("|")})\\s*\\(([^;]*)\\)`,
  );
  const sinkCall = new RegExp(`\\b(${TAINT_SINKS.join("|")})\\s*\\(([^;]*)\\)`);

  for (const raw of code.split(/\r?\n/)) {
    const line = raw.trim();
    const asg = line.match(assignFromSource);
    if (asg) tainted.add(asg[1]);

    // scanf("%s", buf) / read(fd, buf, n): mark &var or var args tainted
    const src = line.match(sourceArgRef);
    if (src && src[2]) {
      for (const v of src[2].split(",")) {
        const name = v.replace(/[&*()\s]/g, "");
        if (/^\w+$/.test(name)) tainted.add(name);
      }
    }

    const sink = line.match(sinkCall);
    if (sink && sink[2]) {
      for (const v of sink[2].split(",")) {
        const name = v.replace(/[&*()\s]/g, "");
        if (tainted.has(name)) {
          findings.push({ sink: sink[1], line, var: name });
        }
      }
    }
  }
  return { tainted, findings };
}

function runFn(packageRoot, binary, fn) {
  const rea = join(packageRoot, "scripts", "rea.mjs");
  return (
    spawnSync(
      process.execPath,
      [rea, "function", binary, fn, "--format", "json"],
      { encoding: "utf8", env: process.env, maxBuffer: 32 * 1024 * 1024 },
    ).stdout || ""
  );
}

/** Inter-procedural: walk callees up to depth, taint-analyzing each. */
export function traceTaint(packageRoot, binary, rootFn, maxDepth = 2) {
  const seen = new Set();
  const results = [];
  const queue = [{ fn: rootFn, depth: 0 }];

  while (queue.length) {
    const { fn, depth } = queue.shift();
    if (seen.has(fn) || depth > maxDepth) continue;
    seen.add(fn);

    const code = decompile(packageRoot, binary, fn);
    if (!code || code.length < 10) continue;

    const { findings } = taintFunction(code);
    if (findings.length) results.push({ fn, findings });

    if (depth + 1 <= maxDepth) {
      for (const callee of parseCallees(runFn(packageRoot, binary, fn))) {
        if (!seen.has(callee)) queue.push({ fn: callee, depth: depth + 1 });
      }
    }
  }
  return results;
}
