#!/usr/bin/env node

/**
 * Automated upstream synchronization guard for `rea-ctf`.
 *
 * Merges `morluto/rea` (`upstream/main`) while preserving every CTF arsenal
 * file byte-for-byte, mirroring upstream's README into `README_UPSTREAM.md`,
 * re-applying the minimal `scripts/rea.mjs` / `package.json` / `.gitignore`
 * integrations, and failing closed before commit/push on any conflict or
 * verification failure.
 */

import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const packageRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const STATE_DIR = join(packageRoot, ".git", "ctf-sync");
const STATE_FILE = join(STATE_DIR, "state.json");

const SHARED_UPSTREAM_FILES = new Set([
  "package.json",
  "scripts/rea.mjs",
  ".gitignore",
  "README.md",
  "README_UPSTREAM.md",
]);

const PROTECTED_EXACT_PATHS = [
  "README.md",
  "README_UPSTREAM.md",
  "CTF_GUIDE.md",
  "PHASE9_BLUEPRINT.md",
  "bootstrap.ps1",
  "bootstrap.sh",
  "config/ida-mcp.json",
  "scripts/ctf.mjs",
  "scripts/test-ctf-suite.mjs",
  "scripts/ctf-upstream-sync.mjs",
  "scripts/lib/ctf-env.mjs",
  "scripts/lib/angr-solve.py",
  "scripts/lib/anti-re-patterns.mjs",
  "scripts/lib/auto-solve-pipeline.mjs",
  "scripts/lib/binary-sections.mjs",
  "scripts/lib/callgraph-build.mjs",
  "scripts/lib/callgraph-render.mjs",
  "scripts/lib/candidate-ranker.mjs",
  "scripts/lib/concolic-solve.py",
  "scripts/lib/constraint-extractor.mjs",
  "scripts/lib/crypto-tables.mjs",
  "scripts/lib/deflatten.py",
  "scripts/lib/doctor-ctf.mjs",
  "scripts/lib/driver-analyzer.mjs",
  "scripts/lib/ebpf-disasm.py",
  "scripts/lib/ghidra-script-runner.mjs",
  "scripts/lib/hook-runner.mjs",
  "scripts/lib/microexec.py",
  "scripts/lib/packer-signatures.mjs",
  "scripts/lib/proc-env.mjs",
  "scripts/lib/pwn-kit.py",
  "scripts/lib/pwn-workflow.mjs",
  "scripts/lib/struct-recovery.mjs",
  "scripts/lib/taint-tracker.mjs",
  "scripts/lib/unpacker.mjs",
  "scripts/lib/yara-scan.py",
  ".github/workflows/upstream-sync.yml",
];

const PROTECTED_PREFIXES = [
  "decompilers/",
  "templates/",
  "scripts/lib/frida-recipes/",
  "scripts/lib/ghidra-scripts/",
];

const GITIGNORE_CTF_BLOCK = `# Local reversing targets and user binaries
/decompilers/**/*.exe
/decompilers/**/*.dll
/decompilers/**/*.sys
/decompilers/**/*.db
/decompilers/**/$*
/decompilers/**/platforms/
/decompilers/**/plugins/
/decompilers/**/copyrights/
/decompilers/**/driver/
/decompilers/**/iconengines/
/decompilers/**/imageformats/
/decompilers/**/lang/
/decompilers/**/glasswire/
/decompilers/**/glasswire_files/
/decompilers/**/glasswire-*.exe`;

function git(args, { allowFailure = false, encoding = "utf8" } = {}) {
  const res = spawnSync("git", args, {
    cwd: packageRoot,
    encoding,
    maxBuffer: 64 * 1024 * 1024,
  });
  if (res.status !== 0 && !allowFailure) {
    const msg = (res.stderr || res.stdout || "").toString().trim();
    throw new Error(`git ${args.join(" ")} failed (${res.status}): ${msg}`);
  }
  return res;
}

function gitText(args) {
  return git(args).stdout.trim();
}

function sha256File(relPath) {
  const abs = join(packageRoot, relPath);
  if (!existsSync(abs)) return null;
  return createHash("sha256").update(readFileSync(abs)).digest("hex");
}

function listTrackedFiles(ref = "HEAD") {
  const out = gitText(["ls-tree", "-r", "--name-only", ref]);
  return out ? out.split(/\r?\n/).filter(Boolean) : [];
}

function collectProtectedPaths(mergeBase) {
  const trackedHead = new Set(listTrackedFiles("HEAD"));
  const protectedSet = new Set();

  for (const p of PROTECTED_EXACT_PATHS) {
    if (trackedHead.has(p)) protectedSet.add(p);
  }
  for (const p of trackedHead) {
    if (PROTECTED_PREFIXES.some((prefix) => p.startsWith(prefix))) {
      protectedSet.add(p);
    }
  }

  // Also preserve any downstream-only files added in `rea-ctf` since mergeBase.
  if (mergeBase) {
    const diffOut = gitText(["diff", "--name-only", `${mergeBase}..HEAD`]);
    for (const p of diffOut.split(/\r?\n/).filter(Boolean)) {
      if (
        !SHARED_UPSTREAM_FILES.has(p) &&
        !p.startsWith(".github/workflows/")
      ) {
        if (trackedHead.has(p)) protectedSet.add(p);
      }
    }
  }

  return [...protectedSet].sort();
}

function patchUpstreamReaLauncher(upstreamSource) {
  if (upstreamSource.includes('from "./lib/ctf-env.mjs"')) {
    return upstreamSource;
  }

  const envAnchor =
    'import { prepareCliProcessEnvironment } from "./lib/cli-process-environment.mjs";';
  const argsAnchor = "const args = process.argv.slice(2);";
  const pkgRootLine =
    'const packageRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");';

  if (
    !upstreamSource.includes(envAnchor) ||
    !upstreamSource.includes(argsAnchor) ||
    !upstreamSource.includes(pkgRootLine)
  ) {
    throw new Error(
      "Upstream scripts/rea.mjs changed expected anchors; manual merge required.",
    );
  }

  let patched = upstreamSource.replace(
    envAnchor,
    `${envAnchor}\nimport { configureCtfEnvironment } from "./lib/ctf-env.mjs";`,
  );
  patched = patched.replace(
    new RegExp(
      `^${pkgRootLine.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\r?\\n`,
      "m",
    ),
    "",
  );
  patched = patched.replace(
    argsAnchor,
    `${argsAnchor}\n${pkgRootLine}\nconfigureCtfEnvironment(packageRoot);`,
  );
  return patched;
}

function ensureCtfPackageJson(pkg) {
  if (!pkg.bin || typeof pkg.bin !== "object") pkg.bin = {};
  if (!pkg.bin["rea-ctf"]) {
    pkg.bin["rea-ctf"] = "scripts/ctf.mjs";
  }

  if (
    Array.isArray(pkg.files) &&
    !pkg.files.includes("scripts/lib/ctf-env.mjs")
  ) {
    const idx = pkg.files.indexOf("scripts/lib/cli-process-environment.mjs");
    if (idx >= 0) {
      pkg.files.splice(idx + 1, 0, "scripts/lib/ctf-env.mjs");
    } else {
      pkg.files.push("scripts/lib/ctf-env.mjs");
    }
  }

  if (!pkg.scripts || typeof pkg.scripts !== "object") pkg.scripts = {};
  const orderedScripts = {
    ctf: "node scripts/ctf.mjs",
    "test:ctf": "node scripts/test-ctf-suite.mjs",
  };
  for (const [k, v] of Object.entries(pkg.scripts)) {
    if (k !== "ctf" && k !== "test:ctf") orderedScripts[k] = v;
  }
  pkg.scripts = orderedScripts;
  return pkg;
}

function verifyPackageJsonHasCtfFields(rawText) {
  const pkg = JSON.parse(rawText);
  return Boolean(
    pkg?.bin?.["rea-ctf"] === "scripts/ctf.mjs" &&
    pkg?.scripts?.ctf === "node scripts/ctf.mjs" &&
    pkg?.scripts?.["test:ctf"] === "node scripts/test-ctf-suite.mjs" &&
    Array.isArray(pkg?.files) &&
    pkg.files.includes("scripts/lib/ctf-env.mjs"),
  );
}

function ensureGitignoreCtfBlock(text) {
  if (
    text.includes("# Local reversing targets and user binaries") &&
    text.includes("/decompilers/**/*.exe")
  ) {
    return text;
  }
  const base = text.endsWith("\n") ? text : `${text}\n`;
  return `${base}\n${GITIGNORE_CTF_BLOCK}\n`;
}

function restoreWorkflowDirectoryFromHead() {
  const wfStatus = git(["status", "--porcelain", "--", ".github/workflows"], {
    allowFailure: true,
  }).stdout;
  if (!wfStatus.trim()) return false;

  const added = gitText([
    "diff",
    "--cached",
    "--name-only",
    "--diff-filter=A",
    "--",
    ".github/workflows",
  ]);
  for (const file of added.split(/\r?\n/).filter(Boolean)) {
    git(["rm", "-f", "--", file], { allowFailure: true });
    const abs = join(packageRoot, file);
    if (existsSync(abs)) rmSync(abs, { force: true });
  }
  git(["checkout", "HEAD", "--", ".github/workflows"], { allowFailure: true });
  return true;
}

function abortMerge() {
  git(["merge", "--abort"], { allowFailure: true });
  git(["reset", "--hard", "HEAD"], { allowFailure: true });
  rmSync(STATE_DIR, { recursive: true, force: true });
}

function parseArgs(argv) {
  const opts = {
    mode: "all",
    upstreamUrl: "https://github.com/morluto/rea.git",
    upstreamBranch: "main",
    allowWorkflowUpdates: false,
    dryRun: false,
    summaryFile: null,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--prepare-merge") opts.mode = "prepare";
    else if (a === "--verify-protected") opts.mode = "verify-protected";
    else if (a === "--finalize-merge") opts.mode = "finalize";
    else if (a === "--abort-merge") opts.mode = "abort";
    else if (a === "--allow-workflow-updates") opts.allowWorkflowUpdates = true;
    else if (a === "--dry-run") opts.dryRun = true;
    else if (a === "--upstream-url" && argv[i + 1])
      opts.upstreamUrl = argv[++i];
    else if (a === "--upstream-branch" && argv[i + 1]) {
      opts.upstreamBranch = argv[++i];
    } else if (a === "--summary-file" && argv[i + 1]) {
      opts.summaryFile = argv[++i];
    }
  }
  return opts;
}

function writeSummary(summaryFile, data) {
  if (!summaryFile) return;
  mkdirSync(dirname(resolve(summaryFile)), { recursive: true });
  writeFileSync(resolve(summaryFile), JSON.stringify(data, null, 2));
}

function prepareMerge(opts) {
  const dirty = gitText(["status", "--porcelain"]);
  if (dirty) {
    throw new Error(`Working tree is not clean before sync:\n${dirty}`);
  }

  git(["fetch", opts.upstreamUrl, opts.upstreamBranch, "--no-tags"]);
  const headSha = gitText(["rev-parse", "HEAD"]);
  const fetchHeadSha = gitText(["rev-parse", "FETCH_HEAD"]);
  const aheadCount = Number(
    gitText(["rev-list", "--count", `HEAD..${fetchHeadSha}`]),
  );

  if (aheadCount === 0) {
    const summary = {
      status: "up_to_date",
      headSha,
      upstreamSha: fetchHeadSha,
      aheadCount: 0,
    };
    writeSummary(opts.summaryFile, summary);
    console.log(
      `[+] Already up to date with upstream (${fetchHeadSha.slice(0, 9)}).`,
    );
    return summary;
  }

  const mergeBase = gitText(["merge-base", "HEAD", fetchHeadSha]);
  const protectedPaths = collectProtectedPaths(mergeBase);
  const preMergeHashes = {};
  for (const p of protectedPaths) {
    preMergeHashes[p] = sha256File(p);
  }

  // Run merge without committing so protected CTF files and hooks can be enforced.
  git(["merge", "--no-commit", "--no-ff", fetchHeadSha], {
    allowFailure: true,
  });

  // Always preserve CTF-owned files from HEAD, except README_UPSTREAM.md which mirrors upstream README.
  const restoreFromHead = protectedPaths.filter(
    (p) => p !== "README_UPSTREAM.md",
  );
  if (restoreFromHead.length > 0) {
    git(["checkout", "HEAD", "--", ...restoreFromHead]);
  }

  // Mirror upstream README.md into README_UPSTREAM.md while keeping ours as README.md.
  const upReadme = git(["show", `${fetchHeadSha}:README.md`], {
    allowFailure: true,
    encoding: null,
  });
  if (upReadme.status === 0 && upReadme.stdout) {
    writeFileSync(join(packageRoot, "README_UPSTREAM.md"), upReadme.stdout);
    git(["add", "README_UPSTREAM.md"]);
  }

  // Unless a workflow-scoped token is provided, keep `.github/workflows` at HEAD
  // so GITHUB_TOKEN can push engine/code upgrades cleanly.
  let workflowUpdatesSkipped = false;
  if (!opts.allowWorkflowUpdates) {
    workflowUpdatesSkipped = restoreWorkflowDirectoryFromHead();
  }

  // Deterministically apply the 2-line CTF environment hook onto upstream scripts/rea.mjs.
  const upRea = git(["show", `${fetchHeadSha}:scripts/rea.mjs`]).stdout;
  const patchedRea = patchUpstreamReaLauncher(upRea);
  writeFileSync(join(packageRoot, "scripts", "rea.mjs"), patchedRea, "utf8");
  git(["add", "scripts/rea.mjs"]);

  // Ensure package.json retains CTF bin/scripts/files cleanly.
  const unmerged = new Set(
    gitText(["diff", "--name-only", "--diff-filter=U"])
      .split(/\r?\n/)
      .filter(Boolean),
  );
  const pkgPath = join(packageRoot, "package.json");
  let currentPkgRaw = existsSync(pkgPath) ? readFileSync(pkgPath, "utf8") : "";
  if (
    unmerged.has("package.json") ||
    !verifyPackageJsonHasCtfFields(currentPkgRaw)
  ) {
    const upPkg = JSON.parse(
      git(["show", `${fetchHeadSha}:package.json`]).stdout,
    );
    const mergedPkg = ensureCtfPackageJson(upPkg);
    writeFileSync(pkgPath, `${JSON.stringify(mergedPkg, null, 2)}\n`, "utf8");
    git(["add", "package.json"]);
  }

  // Ensure .gitignore retains the CTF binary exclusions.
  const gitignorePath = join(packageRoot, ".gitignore");
  const currentIgnore = existsSync(gitignorePath)
    ? readFileSync(gitignorePath, "utf8")
    : "";
  if (
    unmerged.has(".gitignore") ||
    !currentIgnore.includes("/decompilers/**/*.exe")
  ) {
    const upIgnore = git(["show", `${fetchHeadSha}:.gitignore`]).stdout;
    writeFileSync(gitignorePath, ensureGitignoreCtfBlock(upIgnore), "utf8");
    git(["add", ".gitignore"]);
  }

  const remainingUnmerged = gitText(["diff", "--name-only", "--diff-filter=U"])
    .split(/\r?\n/)
    .filter(Boolean);
  if (remainingUnmerged.length > 0) {
    const summary = {
      status: "conflict",
      headSha,
      upstreamSha: fetchHeadSha,
      aheadCount,
      conflicts: remainingUnmerged,
    };
    writeSummary(opts.summaryFile, summary);
    abortMerge();
    throw new Error(
      `Unresolved merge conflicts in non-CTF files:\n${remainingUnmerged.join("\n")}`,
    );
  }

  mkdirSync(STATE_DIR, { recursive: true });
  const upPkgParsed = JSON.parse(readFileSync(pkgPath, "utf8"));
  const state = {
    headSha,
    upstreamSha: fetchHeadSha,
    upstreamVersion: upPkgParsed.version || "unknown",
    aheadCount,
    workflowUpdatesSkipped,
    protectedPaths,
    preMergeHashes,
  };
  writeFileSync(STATE_FILE, JSON.stringify(state, null, 2));

  const summary = { status: "prepared", ...state };
  writeSummary(opts.summaryFile, summary);
  console.log(
    `[+] Prepared merge of upstream ${fetchHeadSha.slice(0, 9)} (v${state.upstreamVersion}, ${aheadCount} commit(s); ${protectedPaths.length} CTF files protected).`,
  );
  return summary;
}

function verifyProtectedHashes() {
  if (!existsSync(STATE_FILE)) {
    throw new Error("Missing sync state; run --prepare-merge first.");
  }
  const state = JSON.parse(readFileSync(STATE_FILE, "utf8"));
  const changed = [];
  for (const [relPath, expectedHash] of Object.entries(state.preMergeHashes)) {
    if (relPath === "README_UPSTREAM.md") continue;
    const actualHash = sha256File(relPath);
    if (actualHash !== expectedHash) {
      changed.push({ relPath, expectedHash, actualHash });
    }
  }
  if (changed.length > 0) {
    throw new Error(
      `CTF arsenal integrity check failed:\n${changed.map((c) => `${c.relPath}: ${c.expectedHash} -> ${c.actualHash}`).join("\n")}`,
    );
  }
  console.log(
    `[+] Verified ${Object.keys(state.preMergeHashes).length} protected CTF arsenal file(s) unchanged.`,
  );
  return state;
}

function finalizeMerge(opts) {
  const state = verifyProtectedHashes();
  if (opts.dryRun) {
    abortMerge();
    const summary = { status: "dry_run_passed", ...state };
    writeSummary(opts.summaryFile, summary);
    console.log("[+] Dry run passed; working tree restored.");
    return summary;
  }

  const msg = `chore(upstream): sync morluto/rea (${state.upstreamSha.slice(0, 9)}, v${state.upstreamVersion})`;
  git(["commit", "--no-verify", "-m", msg]);
  const newHead = gitText(["rev-parse", "HEAD"]);
  rmSync(STATE_DIR, { recursive: true, force: true });

  const summary = { status: "committed", newHead, ...state };
  writeSummary(opts.summaryFile, summary);
  console.log(
    `[+] Committed upstream upgrade: ${newHead.slice(0, 9)} (${msg})`,
  );
  return summary;
}

function runVerificationSuite() {
  const isWin = process.platform === "win32";
  const npmCmd = isWin ? process.env.ComSpec || "cmd.exe" : "npm";
  for (const args of [
    ["run", "build:cached"],
    ["run", "test:ctf"],
  ]) {
    const npmArgs = isWin ? ["/d", "/s", "/c", "npm.cmd", ...args] : args;
    execFileSync(npmCmd, npmArgs, {
      cwd: packageRoot,
      stdio: "inherit",
    });
  }
  execFileSync(process.execPath, ["scripts/rea.mjs", "--version"], {
    cwd: packageRoot,
    stdio: "inherit",
  });
  execFileSync(process.execPath, ["scripts/ctf.mjs", "--help"], {
    cwd: packageRoot,
    stdio: "inherit",
  });
}

try {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.mode === "abort") {
    abortMerge();
    process.exit(0);
  }
  if (opts.mode === "prepare") {
    prepareMerge(opts);
    process.exit(0);
  }
  if (opts.mode === "verify-protected") {
    verifyProtectedHashes();
    process.exit(0);
  }
  if (opts.mode === "finalize") {
    finalizeMerge(opts);
    process.exit(0);
  }

  // All-in-one local mode
  const prep = prepareMerge(opts);
  if (prep.status === "up_to_date") process.exit(0);
  try {
    runVerificationSuite();
    finalizeMerge(opts);
  } catch (err) {
    abortMerge();
    throw err;
  }
} catch (err) {
  console.error(`[-] ctf-upstream-sync failed: ${err.message}`);
  process.exit(1);
}
