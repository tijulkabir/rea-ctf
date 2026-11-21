import { spawn } from "node:child_process";
import { existsSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname, basename } from "node:path";

/**
 * Run an arbitrary Ghidra postScript (.java or .py) headless against a target.
 * @returns child process (stdio inherited)
 */
export function runGhidraScript(target, scriptPath, scriptArgs = []) {
  const ghidra = process.env.GHIDRA_INSTALL_DIR;
  if (!ghidra)
    throw new Error("GHIDRA_INSTALL_DIR not set (auto-discovery failed).");
  const headless = join(
    ghidra,
    "support",
    process.platform === "win32" ? "analyzeHeadless.bat" : "analyzeHeadless",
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
  return spawn(headless, argv, {
    stdio: "inherit",
    env: process.env,
    shell: process.platform === "win32",
  });
}
