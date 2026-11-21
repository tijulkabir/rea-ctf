import { spawnSync } from "node:child_process";
import { resolvePython, pythonHasModule } from "./proc-env.mjs";

export function doctorCtf() {
  const py = resolvePython();
  const rows = [];
  const bin = (c, a = ["--version"]) => {
    const r = spawnSync(c, a, { encoding: "utf8" });
    const line = ((r.stdout || r.stderr || "").split("\n")[0] || "").trim();
    return { name: c, ok: r.status === 0, detail: line };
  };

  rows.push(bin("node"), bin("java"), bin("upx"));
  rows.push({
    name: "python3",
    ok: !!py,
    detail: py ? `${py.cmd} ${py.args.join(" ")}`.trim() : "MISSING",
  });

  for (const m of ["angr", "z3", "yara", "capstone", "pwn", "unicorn"]) {
    const ok = py ? pythonHasModule(py, m) : false;
    rows.push({ name: `py:${m}`, ok, detail: ok ? "available" : "MISSING" });
  }

  let allOk = true;
  console.log("\n==== CTF TOOLCHAIN DOCTOR ====");
  for (const r of rows) {
    if (!r.ok) allOk = false;
    const mark = r.ok ? "+" : "-";
    console.log(`  [${mark}] ${r.name.padEnd(14)} ${r.detail}`);
  }
  console.log(
    `==== ${allOk ? "ALL GREEN" : "DEGRADED — install missing components"} ====\n`,
  );
  return allOk;
}
