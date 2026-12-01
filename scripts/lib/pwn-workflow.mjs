import { chmodSync, copyFileSync, readFileSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { basename, dirname, join, resolve } from "node:path";
import { findExecutable, resolvePython } from "./proc-env.mjs";
import { traceTaint } from "./taint-tracker.mjs";

function parsePwnFlags(list, valueFlags = []) {
  const pos = [];
  const opts = {};
  for (let i = 0; i < list.length; i++) {
    const a = list[i];
    if (a.startsWith("--")) {
      const k = a.slice(2);
      if (valueFlags.includes(k) && i + 1 < list.length) opts[k] = list[++i];
      else opts[k] = true;
    } else {
      pos.push(a);
    }
  }
  return { pos, opts };
}

function runKitSync(packageRoot, kitArgs) {
  const py = resolvePython(packageRoot);
  if (!py) return { ok: false, stdout: "", stderr: "Python 3 not found" };
  const kit = join(packageRoot, "scripts", "lib", "pwn-kit.py");
  const r = spawnSync(py.cmd, [...py.args, kit, ...kitArgs], {
    encoding: "utf8",
    env: process.env,
  });
  return {
    ok: r.status === 0,
    stdout: r.stdout || "",
    stderr: r.stderr || "",
    status: r.status,
  };
}

export function renderPwnHarness(
  template,
  {
    binaryName,
    libcName = null,
    remoteHost = "",
    remotePort = 0,
    checksec = {},
  },
) {
  const summary = Object.entries(checksec)
    .map(([k, v]) => `${k}=${v}`)
    .join(", ");
  return template
    .replace("{{CHECKSEC_SUMMARY}}", summary || "unknown")
    .replace("{{BINARY}}", `./${binaryName}`)
    .replace("{{LIBC_LITERAL}}", libcName ? `"./${libcName}"` : "None")
    .replace("{{REMOTE_HOST}}", remoteHost)
    .replace("{{REMOTE_PORT}}", String(remotePort || 0));
}

export function analyzeSeccompStatic(buffer) {
  const str = buffer.toString("latin1");
  const markers = [
    "seccomp_init",
    "seccomp_rule_add",
    "seccomp_load",
    "PR_SET_SECCOMP",
    "prctl",
  ].filter((m) => str.includes(m));
  return { detected: markers.length > 0, markers };
}

function cmdSeccomp(target) {
  const buf = readFileSync(target);
  const stat = analyzeSeccompStatic(buf);
  console.log(`\n==== SECCOMP POLICY AUDIT: ${basename(target)} ====`);
  const st = findExecutable("seccomp-tools");
  if (st && process.platform === "linux") {
    const r = spawnSync(st, ["dump", target], {
      encoding: "utf8",
      timeout: 10000,
    });
    if (r.stdout) {
      console.log(r.stdout.trim());
      return;
    }
  }
  if (stat.detected) {
    console.log(
      `[!] Seccomp markers detected in binary: ${stat.markers.join(", ")}`,
    );
    console.log(
      process.platform === "linux"
        ? "[*] Install seccomp-tools (`sudo gem install seccomp-tools`) for full BPF syscall dump."
        : "[*] Run on Kali (`seccomp-tools dump`) to list exact allowed/blocked syscalls (execve vs ORW).",
    );
  } else {
    console.log("[+] No obvious seccomp/prctl filter symbols detected.");
  }
}

function cmdInit(packageRoot, rest, resolveTarget) {
  const { pos, opts } = parsePwnFlags(rest, ["libc", "ld"]);
  const target = resolveTarget(pos[0]);
  if (!target) {
    console.error(
      "Usage: npm run ctf -- pwn init <binary> [--libc libc.so.6] [--ld ld.so]",
    );
    process.exit(1);
  }
  const libcPath = opts.libc ? resolveTarget(opts.libc) : null;
  const ldPath = opts.ld ? resolveTarget(opts.ld) : null;

  if (process.platform !== "linux") {
    console.log(
      "[!] pwn init patching targets Linux ELFs on Kali (`pwninit` / `patchelf`).",
    );
    if (libcPath) {
      const res = runKitSync(packageRoot, ["libc", libcPath]);
      console.log(res.stdout || res.stderr);
    }
    return;
  }

  const pwninit = findExecutable("pwninit");
  if (pwninit) {
    const args = ["--bin", target];
    if (libcPath) args.push("--libc", libcPath);
    if (ldPath) args.push("--ld", ldPath);
    const r = spawnSync(pwninit, args, {
      cwd: dirname(target),
      stdio: "inherit",
    });
    process.exitCode = r.status ?? 0;
    return;
  }

  const patchelf = findExecutable("patchelf");
  if (!patchelf) {
    console.error(
      "[-] Neither `pwninit` nor `patchelf` is installed (`sudo apt install patchelf`).",
    );
    process.exit(3);
  }
  const patched = `${target}_patched`;
  copyFileSync(target, patched);
  chmodSync(patched, 0o755);
  if (ldPath)
    spawnSync(patchelf, ["--set-interpreter", ldPath, patched], {
      stdio: "inherit",
    });
  if (libcPath)
    spawnSync(patchelf, ["--set-rpath", dirname(libcPath), patched], {
      stdio: "inherit",
    });
  console.log(`[+] Patched ELF -> ${patched}`);
}

function cmdTemplate(packageRoot, rest, resolveTarget) {
  const { pos, opts } = parsePwnFlags(rest, ["libc", "remote", "out"]);
  const target = resolveTarget(pos[0]);
  if (!target) {
    console.error(
      "Usage: npm run ctf -- pwn template <binary> [--libc libc.so.6] [--remote host:port] [--out solve_pwn.py]",
    );
    process.exit(1);
  }
  const cs = runKitSync(packageRoot, ["checksec", target, "--json"]);
  let props = {};
  try {
    props = JSON.parse(cs.stdout || "{}");
  } catch {
    /* fallback empty */
  }

  let remoteHost = "";
  let remotePort = 0;
  if (opts.remote && String(opts.remote).includes(":")) {
    const [h, p] = String(opts.remote).split(":");
    remoteHost = h;
    remotePort = parseInt(p, 10) || 0;
  }
  const tmpl = readFileSync(
    join(packageRoot, "templates", "solve-pwn-harness.py.tmpl"),
    "utf8",
  );
  const script = renderPwnHarness(tmpl, {
    binaryName: basename(target),
    libcName: opts.libc ? basename(opts.libc) : null,
    remoteHost,
    remotePort,
    checksec: props,
  });
  const callerCwd = process.env.INIT_CWD || process.cwd();
  const outPath = resolve(callerCwd, opts.out || "solve_pwn.py");
  writeFileSync(outPath, script, "utf8");
  console.log(`[+] Generated Pwn debugging harness -> ${outPath}`);
}

function cmdDbg(rest, resolveTarget) {
  const { pos, opts } = parsePwnFlags(rest, ["break", "stdin", "cmds"]);
  const target = resolveTarget(pos[0]);
  if (!target) {
    console.error(
      'Usage: npm run ctf -- pwn dbg <binary> [--break main] [--stdin test] [--cmds "vmmap;canary;got;bins"]',
    );
    process.exit(1);
  }
  const gdb = findExecutable("gdb");
  if (!gdb || process.platform !== "linux") {
    console.error(
      "[-] Live `pwn dbg` snapshot requires native Linux/Kali `gdb` + `pwndbg`.",
    );
    process.exit(3);
  }
  const bp = opts.break || "main";
  const cmds = (opts.cmds || "vmmap;canary;got;bins")
    .split(";")
    .map((c) => c.trim())
    .filter(Boolean);
  const gdbArgs = [
    "-batch",
    "-ex",
    `file ${target}`,
    "-ex",
    `b ${bp}`,
    "-ex",
    "run",
  ];
  for (const c of cmds) gdbArgs.push("-ex", c);
  const r = spawnSync(gdb, gdbArgs, {
    input: opts.stdin ? `${opts.stdin}\n` : undefined,
    encoding: "utf8",
    timeout: 15000,
  });
  console.log(r.stdout || "");
  if (r.stderr) console.error(r.stderr);
}

function cmdOffset(packageRoot, rest, resolveTarget) {
  const { pos, opts } = parsePwnFlags(rest, ["func", "max"]);
  const target = resolveTarget(pos[0]);
  if (!target) {
    console.error(
      "Usage: npm run ctf -- pwn offset <binary> [--func vuln] [--max 512]",
    );
    process.exit(1);
  }
  const maxLen = parseInt(opts.max || "512", 10) || 512;
  const gdb = findExecutable("gdb");
  if (gdb && process.platform === "linux") {
    const cyc = runKitSync(packageRoot, ["cyclic", "--length", String(maxLen)]);
    const payload = cyc.stdout.trim();
    const r = spawnSync(
      gdb,
      [
        "-batch",
        "-ex",
        `file ${target}`,
        "-ex",
        "run",
        "-ex",
        "x/wx $rsp",
        "-ex",
        "x/wx $esp",
        "-ex",
        "info reg rip eip",
      ],
      { input: `${payload}\n`, encoding: "utf8", timeout: 10000 },
    );
    const out = (r.stdout || "") + "\n" + (r.stderr || "");
    const m = out.match(/0x([0-9a-fA-F]{8,16})/);
    console.log(out.trim());
    if (m) {
      const f = runKitSync(packageRoot, [
        "cyclic",
        "--find",
        `0x${m[1].slice(-8)}`,
      ]);
      console.log(f.stdout.trim());
    }
    return;
  }
  console.log("[*] Live crash offset measurement requires Linux/Kali `gdb`.");
  console.log(
    "[*] Static stack-frame estimation: inspect target function via `npm run ctf -- decompile <binary> <func>`.",
  );
}

function cmdAudit(packageRoot, rest, resolveTarget) {
  const { pos } = parsePwnFlags(rest, ["libc"]);
  const target = resolveTarget(pos[0]);
  if (!target) {
    console.error(
      "Usage: npm run ctf -- pwn audit <binary> [--libc libc.so.6]",
    );
    process.exit(1);
  }
  console.log(`\n==== REA // CTF PWN AUDIT : ${basename(target)} ====`);
  const cs = runKitSync(packageRoot, ["checksec", target]);
  console.log(cs.stdout.trim());
  cmdSeccomp(target);

  console.log(
    "\n[*] Running Pwn-focused static taint & bounds audit (main, depth=2)...",
  );
  const findings = traceTaint(packageRoot, target, "main", 2);
  if (!findings.length) {
    console.log(
      "[+] No direct source->sink/fmtstr/size-mismatch patterns in `main` scope.",
    );
  } else {
    for (const r of findings) {
      for (const f of r.findings) {
        console.log(
          `  [!] ${r.fn} [${f.kind || "taint"}]: '${f.var}' -> ${f.sink}`,
        );
      }
    }
  }
  console.log("====\n");
}

export function dispatchPwnSubcommand(sub, rest, packageRoot, resolveTarget) {
  if (sub === "init") return cmdInit(packageRoot, rest, resolveTarget);
  if (sub === "template") return cmdTemplate(packageRoot, rest, resolveTarget);
  if (sub === "seccomp") {
    const t = resolveTarget(rest[0]);
    if (!t) {
      console.error("Usage: npm run ctf -- pwn seccomp <binary>");
      process.exit(1);
    }
    return cmdSeccomp(t);
  }
  if (sub === "dbg") return cmdDbg(rest, resolveTarget);
  if (sub === "offset") return cmdOffset(packageRoot, rest, resolveTarget);
  if (sub === "audit" || sub === "auto")
    return cmdAudit(packageRoot, rest, resolveTarget);
  return false;
}
