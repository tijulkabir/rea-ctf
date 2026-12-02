import { spawnSync } from "node:child_process";
import { join } from "node:path";

/**
 * Build a real call-graph edge list by recursively resolving callees via the
 * REA `function` CLI command (analyze_function). Bounded BFS to avoid runaway.
 * @param {string} packageRoot
 * @param {string} binaryPath   absolute path to target
 * @param {string} rootFunc     symbol or 0x-address
 * @param {number} maxDepth     default 1 (direct callees)
 * @param {number} maxNodes     default 60
 * @returns {{from:string,to:string}[]}
 */
export function buildCallGraph(
  packageRoot,
  binaryPath,
  rootFunc,
  maxDepth = 1,
  maxNodes = 60,
) {
  const reaScript = join(packageRoot, "scripts", "rea.mjs");
  const edges = [];
  const seen = new Set();
  const queue = [{ name: rootFunc, depth: 0 }];

  while (queue.length && seen.size < maxNodes) {
    const { name, depth } = queue.shift();
    if (seen.has(name) || depth >= maxDepth) continue;
    seen.add(name);

    const proc = spawnSync(
      process.execPath,
      [
        reaScript,
        "function",
        binaryPath,
        name,
        "--detail",
        "complete",
        "--format",
        "json",
      ],
      { encoding: "utf8", env: process.env, maxBuffer: 32 * 1024 * 1024 },
    );

    if (proc.status !== 0) continue;

    const callees = parseCallees(proc.stdout || "");
    for (const callee of callees) {
      edges.push({ from: name, to: callee });
      if (!seen.has(callee) && depth + 1 < maxDepth) {
        queue.push({ name: callee, depth: depth + 1 });
      }
    }
  }
  return edges;
}

/**
 * Extract callee names/addresses from analyze_function output.
 * Accepts both JSON (preferred) and the human text fallback.
 */
export function parseCallees(stdout) {
  const out = new Set();
  // Preferred: JSON raw_result.value.callees or normalized_result.callees
  try {
    const j = JSON.parse(stdout.trim());
    if (j?.error || j?.code === "invalid_request") {
      return [];
    }
    const arr =
      j?.raw_result?.value?.callees ??
      j?.normalized_result?.callees ??
      j?.callees ??
      j?.calls ??
      [];
    for (const c of arr) {
      const t = c?.name ?? c?.address ?? c?.target ?? c?.callee;
      if (t) out.add(String(t));
    }
    if (j?.evidence_id || j?.raw_result || j?.normalized_result) {
      return [...out];
    }
    if (out.size) return [...out];
  } catch {
    /* fall through to text */
  }

  // Fallback: only if stdout was NOT JSON, parse text lines
  const re =
    /(?:->|call(?:ee)?s?:\s*)\s*([A-Za-z_][\w.$@]{2,}|0x[0-9a-fA-F]+)/g;
  let m;
  for (const line of stdout.split(/\r?\n/)) {
    while ((m = re.exec(line))) out.add(m[1]);
  }
  return [...out];
}
