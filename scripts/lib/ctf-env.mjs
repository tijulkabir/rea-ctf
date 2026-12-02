import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

/** Check whether a candidate directory is a valid Ghidra installation root. */
function isGhidraValid(dir) {
  try {
    return Boolean(
      dir &&
      existsSync(dir) &&
      existsSync(join(dir, "Ghidra", "application.properties")),
    );
  } catch {
    return false;
  }
}

/** Parse key/value pairs from `.env` files without overwriting existing env vars. */
function loadDotEnvFiles(dirs) {
  for (const envDir of dirs) {
    const envFile = join(envDir, ".env");
    if (!existsSync(envFile)) continue;
    try {
      for (const line of readFileSync(envFile, "utf8").split(/\r?\n/)) {
        const match = line.match(/^\s*([A-Za-z0-9_]+)\s*=\s*(.*)?\s*$/);
        if (!match) continue;
        const val = (match[2] || "").trim().replace(/^(['"])(.*)\1$/, "$2");
        if (process.env[match[1]] === undefined && val.length > 0) {
          process.env[match[1]] = val;
        }
      }
    } catch {
      /* ignore unreadable .env */
    }
  }
}

/** Return the first candidate path passing `predicate`, or `undefined`. */
function findFirstValid(candidates, predicate = existsSync) {
  return candidates.find((candidate) => predicate(candidate));
}

/**
 * Load `.env` overrides (without clobbering existing environment variables) and
 * auto-discover local Ghidra, JADX MCP, and IDA MCP configurations.
 */
export function configureCtfEnvironment(
  packageRoot,
  { forceGhidraProvider = false } = {},
) {
  loadDotEnvFiles([packageRoot, process.cwd()]);

  if (!isGhidraValid(process.env.GHIDRA_INSTALL_DIR)) {
    const ghidraDir = findFirstValid(
      [
        resolve(packageRoot, "..", "ghidra"),
        resolve(packageRoot, "ghidra"),
        resolve(process.cwd(), "..", "ghidra"),
        resolve(process.cwd(), "ghidra"),
        "/usr/share/ghidra",
        "/usr/lib/ghidra",
        "/opt/ghidra",
        "/usr/local/ghidra",
        "C:\\tools\\ghidra",
        "C:\\Program Files\\ghidra",
      ],
      isGhidraValid,
    );
    if (ghidraDir) process.env.GHIDRA_INSTALL_DIR = ghidraDir;
  }

  if (!process.env.REA_JADX_MCP_JAR) {
    const jar = findFirstValid([
      resolve(packageRoot, "..", "jadx", "jadx-headless-mcp-0.8.0-all.jar"),
      resolve(packageRoot, "jadx", "jadx-headless-mcp-0.8.0-all.jar"),
      resolve(packageRoot, "..", "jadx", "jadx-headless-mcp-0.7.1-all.jar"),
      resolve(packageRoot, "jadx", "jadx-headless-mcp-0.7.1-all.jar"),
    ]);
    if (jar) process.env.REA_JADX_MCP_JAR = jar;
  }

  if (!process.env.REA_IDA_MCP_CONFIG) {
    const idaCandidate = resolve(packageRoot, "config", "ida-mcp.json");
    if (existsSync(idaCandidate)) process.env.REA_IDA_MCP_CONFIG = idaCandidate;
  }

  if (
    !process.env.REA_ANALYSIS_PROVIDER &&
    (forceGhidraProvider || process.env.GHIDRA_INSTALL_DIR)
  ) {
    process.env.REA_ANALYSIS_PROVIDER = "ghidra";
  }
}
