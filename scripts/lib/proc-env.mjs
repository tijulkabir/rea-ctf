import { spawnSync } from "node:child_process";
import { accessSync, constants, existsSync } from "node:fs";
import { delimiter, join, resolve } from "node:path";

const defaultRoot = resolve(import.meta.dirname, "..", "..");

function isExecutable(filePath) {
  if (!existsSync(filePath)) return false;
  if (process.platform === "win32") return true;
  try {
    accessSync(filePath, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/**
 * Locate an executable on PATH (or check an explicit path).
 * Returns the resolved path or null.
 */
export function findExecutable(name) {
  if (!name) return null;
  if (name.includes("/") || name.includes("\\")) {
    return isExecutable(name) ? resolve(name) : null;
  }
  const pathEnv = process.env.PATH || "";
  const dirs = pathEnv.split(delimiter).filter(Boolean);
  const exts =
    process.platform === "win32"
      ? [
          ...(process.env.PATHEXT || ".EXE;.CMD;.BAT;.COM")
            .split(";")
            .filter(Boolean),
          "",
        ]
      : [""];
  for (const dir of dirs) {
    for (const ext of exts) {
      const cand = join(
        dir,
        ext && !name.toLowerCase().endsWith(ext.toLowerCase())
          ? `${name}${ext}`
          : name,
      );
      if (isExecutable(cand)) return cand;
    }
  }
  return null;
}

function venvPythonIn(venvDir) {
  if (!venvDir) return null;
  const candidates =
    process.platform === "win32"
      ? [join(venvDir, "Scripts", "python.exe")]
      : [join(venvDir, "bin", "python3"), join(venvDir, "bin", "python")];
  return candidates.find((p) => existsSync(p)) || null;
}

function pythonWorks(cmd, pre = []) {
  const r = spawnSync(cmd, [...pre, "--version"], { encoding: "utf8" });
  return (
    r.status === 0 && /Python 3\./.test((r.stdout || "") + (r.stderr || ""))
  );
}

/**
 * Resolve a working Python 3 interpreter:
 *   REA_CTF_PYTHON -> $VIRTUAL_ENV -> <repo>/.venv -> <cwd>/.venv -> python3 -> python -> py -3.
 * Returns {cmd, args: string[]} or null.
 */
export function resolvePython(packageRoot = defaultRoot) {
  const candidates = [];
  const envPy = process.env.REA_CTF_PYTHON;
  if (envPy) candidates.push([envPy, []]);

  for (const v of [
    process.env.VIRTUAL_ENV,
    join(packageRoot, ".venv"),
    join(process.cwd(), ".venv"),
  ]) {
    const py = venvPythonIn(v);
    if (py) candidates.push([py, []]);
  }

  candidates.push(["python3", []], ["python", []], ["py", ["-3"]]);

  for (const [cmd, pre] of candidates) {
    if (pythonWorks(cmd, pre)) return { cmd, args: pre };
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

/**
 * Check whether pwndbg is configured for gdb on Linux/Kali.
 */
export function detectPwndbg() {
  if (findExecutable("pwndbg")) return { ok: true, detail: "pwndbg binary" };
  const home = process.env.HOME || "";
  const gdbinit = home ? join(home, ".gdbinit") : "";
  if (gdbinit && existsSync(gdbinit)) {
    const r = spawnSync("grep", ["-qi", "pwndbg", gdbinit], {
      encoding: "utf8",
    });
    if (r.status === 0) return { ok: true, detail: gdbinit };
  }
  for (const dir of ["/usr/share/pwndbg", "/opt/pwndbg"]) {
    if (existsSync(dir)) return { ok: true, detail: dir };
  }
  return { ok: false, detail: "not detected" };
}
