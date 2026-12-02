import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { parseCallees } from "./callgraph-build.mjs";

export const TAINT_SOURCES = [
  "argv",
  "getenv",
  "scanf",
  "__isoc99_scanf",
  "read",
  "recv",
  "fgets",
  "gets",
  "fread",
  "main",
];

export const TAINT_SINKS = [
  "system",
  "popen",
  "execl",
  "execve",
  "execvp",
  "strcpy",
  "strcat",
  "sprintf",
  "vsprintf",
  "memcpy",
  "gets",
  "wcscpy",
];

function decompile(packageRoot, binary, fn) {
  const rea = join(packageRoot, "scripts", "rea.mjs");
  const r = spawnSync(
    process.execPath,
    [
      rea,
      "decompile",
      binary,
      fn,
      "--detail",
      "complete",
      "--filter-output",
      "normalized_result",
    ],
    { encoding: "utf8", env: process.env, maxBuffer: 32 * 1024 * 1024 },
  );
  return r.stdout || "";
}

function parseIntLit(tok) {
  if (!tok) return null;
  const s = tok.trim();
  if (/^0x[0-9a-f]+$/i.test(s)) return parseInt(s, 16);
  if (/^\d+$/.test(s)) return parseInt(s, 10);
  return null;
}

function collectLocalBuffers(lines) {
  const buffers = new Map();
  const declRe =
    /\b(?:unsigned\s+)?(?:char|byte|uint8_t|int8_t)\s+([a-zA-Z_]\w*)\s*\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]/;
  for (const raw of lines) {
    const m = raw.match(declRe);
    if (!m) continue;
    const size = parseIntLit(m[2]);
    if (size !== null) buffers.set(m[1], size);
  }
  return buffers;
}

function scanFormatStringLine(line, tainted, findings) {
  const checks = [
    { fn: "printf", re: /\bprintf\s*\(\s*([^,;)]+)\s*(?:,|\))/, idx: 1 },
    {
      fn: "fprintf",
      re: /\bfprintf\s*\(\s*[^,]+\s*,\s*([^,;)]+)\s*(?:,|\))/,
      idx: 1,
    },
    {
      fn: "dprintf",
      re: /\bdprintf\s*\(\s*[^,]+\s*,\s*([^,;)]+)\s*(?:,|\))/,
      idx: 1,
    },
    {
      fn: "snprintf",
      re: /\bsnprintf\s*\(\s*[^,]+\s*,\s*[^,]+\s*,\s*([^,;)]+)\s*(?:,|\))/,
      idx: 1,
    },
  ];
  for (const c of checks) {
    const m = line.match(c.re);
    if (!m) continue;
    const fmtArg = m[c.idx].trim().replace(/^\([^)]+\)\s*/, "");
    if (fmtArg.startsWith('"')) continue;
    const ident = fmtArg.replace(/[&*()\s]/g, "");
    if (/^\w+$/.test(ident)) {
      findings.push({
        sink: `${c.fn}(fmt)`,
        kind: "format_string",
        line,
        var: tainted.has(ident) ? ident : `${ident} (non-literal)`,
      });
    }
  }
}

function scanBoundedOverflowLine(line, buffers, tainted, findings) {
  const calls = [
    { fn: "read", re: /\bread\s*\(\s*[^,]+\s*,\s*([^,]+)\s*,\s*([^)]+)\)/ },
    { fn: "fgets", re: /\bfgets\s*\(\s*([^,]+)\s*,\s*([^,]+)\s*,\s*[^)]+\)/ },
    { fn: "memcpy", re: /\bmemcpy\s*\(\s*([^,]+)\s*,\s*[^,]+\s*,\s*([^)]+)\)/ },
    { fn: "fread", re: /\bfread\s*\(\s*([^,]+)\s*,\s*1\s*,\s*([^,]+)\s*,/ },
  ];
  for (const c of calls) {
    const m = line.match(c.re);
    if (!m) continue;
    const dst = m[1].replace(/[&*()\s]/g, "");
    const lenExpr = m[2].trim();
    const bufSize = buffers.get(dst);
    if (bufSize === undefined) continue;
    const litLen = parseIntLit(lenExpr);
    if (litLen !== null && litLen > bufSize) {
      findings.push({
        sink: `${c.fn}(size=${litLen}>${bufSize})`,
        kind: "buffer_overflow",
        line,
        var: dst,
      });
    } else if (litLen === null && tainted.has(lenExpr.replace(/[()\s]/g, ""))) {
      findings.push({
        sink: `${c.fn}(tainted_len)`,
        kind: "buffer_overflow",
        line,
        var: dst,
      });
    }
  }
}

function scanSignedAndHeap(lines, tainted, findings) {
  const freeLines = [];
  const nulled = new Set();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    const nullMatch = line.match(/\b([a-zA-Z_]\w*)\s*=\s*(?:NULL|0x0|0)\s*;/);
    if (nullMatch) nulled.add(nullMatch[1]);

    const freeMatch = line.match(/\bfree\s*\(\s*([^)]+)\s*\)/);
    if (freeMatch) {
      const ptr = freeMatch[1].replace(/[&*()\s]/g, "");
      if (/^\w+$/.test(ptr)) freeLines.push({ idx: i, ptr, line });
    }

    const mallocMatch = line.match(/\bmalloc\s*\(([^;]+)\)/);
    if (mallocMatch && /[*+]/.test(mallocMatch[1])) {
      findings.push({
        sink: "malloc(arith)",
        kind: "integer_overflow",
        line,
        var: mallocMatch[1].trim(),
      });
    }

    const signedCmp = line.match(
      /\bif\s*\(\s*([a-zA-Z_]\w*)\s*<=?\s*(0x[0-9a-fA-F]+|\d+)\s*\)/,
    );
    if (signedCmp && tainted.has(signedCmp[1])) {
      findings.push({
        sink: "signed_upper_bound",
        kind: "signedness",
        line,
        var: signedCmp[1],
      });
    }
  }

  for (const f of freeLines) {
    let wasNulledAfter = false;
    for (let j = f.idx + 1; j < Math.min(lines.length, f.idx + 6); j++) {
      if (
        new RegExp(`\\b${f.ptr}\\s*=\\s*(?:NULL|0x0|0)\\s*;`).test(lines[j])
      ) {
        wasNulledAfter = true;
        break;
      }
    }
    if (!wasNulledAfter && !nulled.has(f.ptr)) {
      findings.push({
        sink: "free(no_null)",
        kind: "dangling_pointer",
        line: f.line,
        var: f.ptr,
      });
    }
  }
}

/**
 * Intra-procedural security taint & vulnerability audit over decompiled C.
 * Tracks source->sink flows plus format strings, bounded buffer size mismatches,
 * signedness bounds checks, and un-nullified heap frees.
 */
export function taintFunction(code) {
  const tainted = new Set();
  const findings = [];
  const lines = String(code).split(/\r?\n/);
  const buffers = collectLocalBuffers(lines);

  const assignFromSource = new RegExp(
    `(\\w+)\\s*=\\s*[^;]*\\b(${TAINT_SOURCES.join("|")})\\b`,
  );
  const sourceArgRef = new RegExp(
    `\\b(${TAINT_SOURCES.join("|")})\\s*\\(([^;]*)\\)`,
  );
  const sinkCall = new RegExp(`\\b(${TAINT_SINKS.join("|")})\\s*\\(([^;]*)\\)`);

  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith("//")) continue;

    const asg = line.match(assignFromSource);
    if (asg) tainted.add(asg[1]);

    const src = line.match(sourceArgRef);
    if (src && src[2]) {
      for (const v of src[2].split(",")) {
        const name = v.replace(/[&*()\s]/g, "");
        if (/^\w+$/.test(name)) tainted.add(name);
      }
    }

    const sink = line.match(sinkCall);
    if (sink && sink[2]) {
      for (const v of sink[2].split(",")) {
        const name = v.replace(/[&*()\s]/g, "");
        if (tainted.has(name)) {
          findings.push({ sink: sink[1], kind: "taint_sink", line, var: name });
        }
      }
    }

    scanFormatStringLine(line, tainted, findings);
    scanBoundedOverflowLine(line, buffers, tainted, findings);
  }

  scanSignedAndHeap(lines, tainted, findings);
  return { tainted, findings };
}

function runFn(packageRoot, binary, fn) {
  const rea = join(packageRoot, "scripts", "rea.mjs");
  return (
    spawnSync(
      process.execPath,
      [rea, "function", binary, fn, "--format", "json"],
      { encoding: "utf8", env: process.env, maxBuffer: 32 * 1024 * 1024 },
    ).stdout || ""
  );
}

/** Inter-procedural: walk callees up to depth, taint-analyzing each. */
export function traceTaint(packageRoot, binary, rootFn, maxDepth = 2) {
  const seen = new Set();
  const results = [];
  const queue = [{ fn: rootFn, depth: 0 }];

  while (queue.length) {
    const { fn, depth } = queue.shift();
    if (seen.has(fn) || depth > maxDepth) continue;
    seen.add(fn);

    const code = decompile(packageRoot, binary, fn);
    if (!code || code.length < 10) continue;

    const { findings } = taintFunction(code);
    if (findings.length) results.push({ fn, findings });

    if (depth + 1 <= maxDepth) {
      for (const callee of parseCallees(runFn(packageRoot, binary, fn))) {
        if (!seen.has(callee)) queue.push({ fn: callee, depth: depth + 1 });
      }
    }
  }
  return results;
}
