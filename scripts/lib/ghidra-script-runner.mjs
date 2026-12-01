import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";

/**
 * Quote one argument for a `cmd.exe /d /s /c "..."` command line. Batch files
 * cannot be spawned without a shell on Windows, and an unquoted shell line
 * splits every path containing spaces. Quotes and line breaks cannot be
 * represented safely inside a cmd quoted argument, so they are rejected.
 */
export function quoteCmdArg(arg) {
  const s = String(arg);
  if (/["\r\n]/.test(s)) {
    throw new Error(
      `argument cannot be passed to analyzeHeadless.bat safely: ${s}`,
    );
  }
  return `"${s}"`;
}

function buildHeadlessInvocation(target, scriptPath, scriptArgs = []) {
  const ghidra = process.env.GHIDRA_INSTALL_DIR;
  if (!ghidra) {
    throw new Error("GHIDRA_INSTALL_DIR not set (auto-discovery failed).");
  }
  const isWin = process.platform === "win32";
  const headless = join(
    ghidra,
    "support",
    isWin ? "analyzeHeadless.bat" : "analyzeHeadless",
  );
  if (!existsSync(headless)) {
    throw new Error(`analyzeHeadless not found at ${headless}`);
  }
  const projDir = mkdtempSync(join(tmpdir(), "rea-gscript-"));
  const argv = [
    projDir,
    "ctfscratch",
    "-import",
    target,
    "-scriptPath",
    dirname(scriptPath),
    "-postScript",
    basename(scriptPath),
    ...scriptArgs,
    "-deleteProject",
    "-analysisTimeoutPerFile",
    "300",
  ];
  return { isWin, headless, projDir, argv };
}

function cleanupProjDir(projDir) {
  try {
    rmSync(projDir, { recursive: true, force: true });
  } catch {
    /* project lock released late; leave scratch dir for OS temp cleaner */
  }
}

/**
 * Run an arbitrary Ghidra postScript (.java or .py) headless against a target.
 */
export function runGhidraScript(
  target,
  scriptPath,
  scriptArgs = [],
  options = {},
) {
  const { isWin, headless, projDir, argv } = buildHeadlessInvocation(
    target,
    scriptPath,
    scriptArgs,
  );
  const stdio = options.stdio ?? "inherit";
  const child = isWin
    ? spawn(
        process.env.ComSpec || "cmd.exe",
        [
          "/d",
          "/s",
          "/c",
          `"${[headless, ...argv].map(quoteCmdArg).join(" ")}"`,
        ],
        { stdio, env: process.env, windowsVerbatimArguments: true },
      )
    : spawn(headless, argv, { stdio, env: process.env });

  child.on("exit", () => cleanupProjDir(projDir));
  return child;
}

/**
 * Synchronous Ghidra postScript execution for short triage scripts.
 */
export function runGhidraScriptSync(
  target,
  scriptPath,
  scriptArgs = [],
  timeoutMs = 120000,
) {
  const { isWin, headless, projDir, argv } = buildHeadlessInvocation(
    target,
    scriptPath,
    scriptArgs,
  );
  try {
    if (isWin) {
      const line = [headless, ...argv].map(quoteCmdArg).join(" ");
      return spawnSync(
        process.env.ComSpec || "cmd.exe",
        ["/d", "/s", "/c", `"${line}"`],
        {
          encoding: "utf8",
          env: process.env,
          timeout: timeoutMs,
          windowsVerbatimArguments: true,
          maxBuffer: 32 * 1024 * 1024,
        },
      );
    }
    return spawnSync(headless, argv, {
      encoding: "utf8",
      env: process.env,
      timeout: timeoutMs,
      maxBuffer: 32 * 1024 * 1024,
    });
  } finally {
    cleanupProjDir(projDir);
  }
}
