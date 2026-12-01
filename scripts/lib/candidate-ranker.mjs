import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runGhidraScriptSync } from "./ghidra-script-runner.mjs";

const HIGH_VALUE_KEYWORDS = [
  {
    re: /\b\w*(validate|check_?flag|verify_?flag|check_?key|check_?pass)\w*\b/i,
    score: 90,
    reason: "keyword:validation",
  },
  {
    re: /\b\w*(flag|license|serial|keygen|unlock|solve)\w*\b/i,
    score: 75,
    reason: "keyword:flag_or_license",
  },
  {
    re: /\b\w*(check|verify|auth|login|decode|decrypt|cipher)\w*\b/i,
    score: 65,
    reason: "keyword:auth_or_crypto",
  },
  {
    re: /\b\w*(win|secret|admin|backdoor|shell)\w*\b/i,
    score: 50,
    reason: "keyword:win",
  },
];

const IGNORE_NAMES =
  /^(main|_start|__libc_csu_init|__libc_csu_fini|deregister_tm_clones|register_tm_clones|__do_global_dtors_aux|frame_dummy|DllMainCRTStartup|_DllMainCRTStartup|__security_check_cookie)$/i;

/**
 * Score function/symbol names extracted from `rea search` output.
 */
export function rankCandidatesFromSearch(searchText) {
  if (!searchText) return [];
  const candidates = new Map();
  const addScore = (name, score, reason) => {
    if (!name || IGNORE_NAMES.test(name)) return;
    const prev = candidates.get(name) || { name, score: 0, reasons: [] };
    prev.score += score;
    if (!prev.reasons.includes(reason)) prev.reasons.push(reason);
    candidates.set(name, prev);
  };

  for (const line of String(searchText).split(/\r?\n/)) {
    for (const kw of HIGH_VALUE_KEYWORDS) {
      const m = line.match(kw.re);
      if (m && m[0]) addScore(m[0], kw.score, kw.reason);
    }
    const funMatch = line.match(/\b((?:FUN|sub)_[0-9a-fA-F]{4,})\b/);
    if (funMatch) addScore(funMatch[1], 10, "unnamed_subroutine");
  }

  return [...candidates.values()].sort((a, b) => b.score - a.score);
}

export function parseRankedJsonl(jsonlText) {
  const out = [];
  for (const line of String(jsonlText).split(/\r?\n/)) {
    const t = line.trim();
    if (!t.startsWith("{")) continue;
    try {
      const obj = JSON.parse(t);
      if (obj && obj.name) out.push(obj);
    } catch {
      /* ignore malformed lines */
    }
  }
  return out.sort((a, b) => (b.score || 0) - (a.score || 0));
}

/**
 * Run Ghidra headless RankCandidates.java for stripped ELFs and DLLs.
 */
export function rankCandidatesWithGhidra(
  packageRoot,
  binaryPath,
  maxCount = 8,
) {
  const scriptPath = join(
    packageRoot,
    "scripts",
    "lib",
    "ghidra-scripts",
    "RankCandidates.java",
  );
  if (!existsSync(scriptPath)) return [];
  const work = mkdtempSync(join(tmpdir(), "rea-rank-"));
  const outFile = join(work, "candidates.jsonl");
  try {
    runGhidraScriptSync(binaryPath, scriptPath, [outFile, String(maxCount)]);
    if (!existsSync(outFile)) return [];
    return parseRankedJsonl(readFileSync(outFile, "utf8"));
  } catch {
    return [];
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

/**
 * Pick top validation candidates from `rea search`, optionally invoking Ghidra deep
 * ranking when no keyword symbol hits on stripped binaries or DLLs.
 */
export function selectTopCandidates(
  searchText,
  { isDll = false, packageRoot = null, binaryPath = null, deep = false } = {},
) {
  const ranked = rankCandidatesFromSearch(searchText);
  const hasKeywordHit = ranked.some((c) => c.score >= 50);
  if (hasKeywordHit) return ranked;

  if (deep && packageRoot && binaryPath) {
    const deepRanked = rankCandidatesWithGhidra(packageRoot, binaryPath, 8);
    if (deepRanked.length > 0) return deepRanked;
  }

  if (ranked.length > 0) return ranked;
  if (isDll) return [{ name: "DllMain", score: 5, reasons: ["dll_fallback"] }];
  return [{ name: "main", score: 5, reasons: ["default_fallback"] }];
}
