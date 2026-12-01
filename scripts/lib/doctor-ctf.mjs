import { spawnSync } from "node:child_process";
import {
  detectPwndbg,
  findExecutable,
  pythonHasModule,
  resolvePython,
} from "./proc-env.mjs";

const KALI_TOOLS = [
  { name: "gdb", hint: "sudo apt install gdb" },
  { name: "patchelf", hint: "sudo apt install patchelf" },
  { name: "pwninit", hint: "cargo install pwninit (or GitHub release)" },
  { name: "one_gadget", hint: "sudo gem install one_gadget" },
  { name: "seccomp-tools", hint: "sudo gem install seccomp-tools" },
  { name: "ROPgadget", hint: "pip install ropgadget" },
  { name: "ltrace", hint: "sudo apt install ltrace" },
  { name: "strace", hint: "sudo apt install strace" },
  { name: "jadx", hint: "sudo apt install jadx" },
  { name: "dot", hint: "sudo apt install graphviz" },
  { name: "qemu-x86_64", hint: "sudo apt install qemu-user" },
  { name: "frida", hint: "pip install frida-tools" },
];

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

  console.log("\n---- KALI / LINUX PWN & REV EXTRAS ----");
  const isLinux = process.platform === "linux";
  for (const t of KALI_TOOLS) {
    const loc = findExecutable(t.name);
    const mark = loc ? "+" : isLinux ? "!" : "i";
    const detail =
      loc || (isLinux ? `missing (${t.hint})` : "linux-only / optional");
    console.log(`  [${mark}] ${t.name.padEnd(14)} ${detail}`);
  }
  const pdb = detectPwndbg();
  const pdbMark = pdb.ok ? "+" : isLinux ? "!" : "i";
  console.log(
    `  [${pdbMark}] ${"pwndbg".padEnd(14)} ${pdb.ok ? pdb.detail : isLinux ? "missing (install pwndbg for heap/ctx)" : "linux-only / optional"}`,
  );

  console.log(
    `\n==== ${allOk ? "ALL GREEN" : "DEGRADED — install missing components"} ====\n`,
  );
  return allOk;
}
