import { spawnSync } from "node:child_process";

/**
 * Resolve a working Python 3 interpreter: python3 → python → py -3.
 * Returns {cmd, args: string[]} or null.
 */
export function resolvePython() {
  const candidates = [
    ["python3", []],
    ["python", []],
    ["py", ["-3"]],
  ];
  for (const [cmd, pre] of candidates) {
    const r = spawnSync(cmd, [...pre, "--version"], { encoding: "utf8" });
    if (
      r.status === 0 &&
      /Python 3\./.test((r.stdout || "") + (r.stderr || ""))
    ) {
      return { cmd, args: pre };
    }
  }
  return null;
}

/**
 * Check if a given Python module imports cleanly.
 * @param {{cmd: string, args: string[]}} py
 * @param {string} mod
 * @returns {boolean}
 */
export function pythonHasModule(py, mod) {
  if (!py) return false;
  const r = spawnSync(py.cmd, [...py.args, "-c", `import ${mod}`], {
    encoding: "utf8",
  });
  return r.status === 0;
}
