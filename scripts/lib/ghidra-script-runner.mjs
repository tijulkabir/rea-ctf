import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname, basename } from "node:path";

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

/**
 * Run an arbitrary Ghidra postScript (.java or .py) headless against a target.
 * @param {string} target
 * @param {string} scriptPath
 * @param {string[]} [scriptArgs]
 * @param {{stdio?: import("node:child_process").StdioOptions}} [options]
 *   stdio defaults to "inherit"; pass "pipe" to capture analyzer logs (the
 *   caller must then drain stdout/stderr).
 * @returns child process (its scratch project directory is removed on exit)
 */
export function runGhidraScript(
  target,
  scriptPath,
  scriptArgs = [],
  options = {},
) {
  const ghidra = process.env.GHIDRA_INSTALL_DIR;
  if (!ghidra)
    throw new Error("GHIDRA_INSTALL_DIR not set (auto-discovery failed).");
  const isWin = process.platform === "win32";
  const headless = join(
    ghidra,
    "support",
    isWin ? "analyzeHeadless.bat" : "analyzeHeadless",
  );
  if (!existsSync(headless))
    throw new Error(`analyzeHeadless not found at ${headless}`);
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
  const stdio = options.stdio ?? "inherit";
  let child;
  if (isWin) {
    const line = [headless, ...argv].map(quoteCmdArg).join(" ");
    child = spawn(
      process.env.ComSpec || "cmd.exe",
      ["/d", "/s", "/c", `"${line}"`],
      {
        stdio,
        env: process.env,
        windowsVerbatimArguments: true,
      },
    );
  } else {
    child = spawn(headless, argv, { stdio, env: process.env });
  }
  child.on("exit", () => {
    try {
      rmSync(projDir, { recursive: true, force: true });
    } catch {
      /* project lock released late; leave the scratch dir for the OS temp cleaner */
    }
  });
  return child;
}
