/**
 * REA // CTF Struct & Memory Layout Recovery (Phase 9.1)
 *
 * One layout model, two producers:
 *   - recoverStructsFromPcode(jsonl)      authoritative: records emitted by
 *       ghidra-scripts/StructRecover.java, which walks high P-code
 *       LOAD/STORE address varnodes through PTRSUB / PTRADD / INT_ADD /
 *       INT_MULT / CAST chains (pointer-arithmetic scaling already resolved).
 *   - recoverStructsFromPseudocode(code)  fallback: parses Ghidra C output
 *       (`*(T *)((long)p + 0x10)`, `p[3]`, `*p`, `p->field_0x10`, nested
 *       derefs, aliases `v = *(long *)(p + 0x18)`), resolving C pointer
 *       scaling from declared types and the data model (LP64 / LLP64 / ILP32).
 *
 * Output: per base pointer a struct with fields {offset, size, type, array
 * stride, read/write counts, pointsTo}, nested child structs for pointer
 * fields, padding/overlap analysis, and a renderable C definition.
 */

export const DATA_MODELS = {
  lp64: { long: 8, ptr: 8 },
  llp64: { long: 4, ptr: 8 },
  ilp32: { long: 4, ptr: 4 },
};

const FIXED_SIZES = {
  char: 1,
  uchar: 1,
  byte: 1,
  sbyte: 1,
  bool: 1,
  undefined: 1,
  undefined1: 1,
  int8_t: 1,
  uint8_t: 1,
  short: 2,
  ushort: 2,
  word: 2,
  undefined2: 2,
  wchar_t: 2,
  wchar16: 2,
  int16_t: 2,
  uint16_t: 2,
  undefined3: 3,
  int: 4,
  uint: 4,
  dword: 4,
  undefined4: 4,
  float: 4,
  int32_t: 4,
  uint32_t: 4,
  wchar32: 4,
  undefined5: 5,
  undefined6: 6,
  undefined7: 7,
  longlong: 8,
  ulonglong: 8,
  qword: 8,
  undefined8: 8,
  double: 8,
  int64_t: 8,
  uint64_t: 8,
  float10: 10,
  undefined16: 16,
};
const PTR_SIZED = new Set([
  "size_t",
  "ssize_t",
  "intptr_t",
  "uintptr_t",
  "ptrdiff_t",
  "pointer",
  "addr",
]);
const KEYWORDS = new Set([
  "return",
  "goto",
  "break",
  "continue",
  "else",
  "case",
  "do",
  "if",
  "while",
  "for",
  "switch",
  "sizeof",
]);

export function normalizeType(t) {
  return String(t)
    .replace(/\b(const|volatile|struct|union|enum)\b/g, " ")
    .replace(/\bunsigned\s+long\s+long\b/g, "ulonglong")
    .replace(/\blong\s+long\b/g, "longlong")
    .replace(/\bunsigned\s+int\b/g, "uint")
    .replace(/\bunsigned\s+char\b/g, "uchar")
    .replace(/\bunsigned\s+short\b/g, "ushort")
    .replace(/\bunsigned\s+long\b/g, "ulong")
    .replace(/\bsigned\s+/g, "")
    .replace(/\bunsigned\b/g, "uint")
    .replace(/\s*\*\s*/g, "*")
    .replace(/\s+/g, " ")
    .trim();
}

/** {size, isPtr, pointee} for a C type string under a data model. */
export function typeInfo(t, model = DATA_MODELS.lp64) {
  const n = normalizeType(t);
  const stars = (n.match(/\*/g) || []).length;
  const base = n.replace(/\*/g, "").trim();
  const baseSize = (name) => {
    if (name in FIXED_SIZES) return FIXED_SIZES[name];
    if (name === "long" || name === "ulong") return model.long;
    if (PTR_SIZED.has(name)) return model.ptr;
    if (name === "void" || name === "code") return 1; // void* arithmetic is byte-wise (GNU)
    return null;
  };
  if (stars > 0) {
    return {
      size: model.ptr,
      isPtr: true,
      pointee: stars > 1 ? model.ptr : baseSize(base),
    };
  }
  return { size: baseSize(base), isPtr: false, pointee: null };
}

function parseNum(s) {
  const t = String(s)
    .trim()
    .replace(/[uUlL]+$/, "");
  if (/^-?0x[0-9a-fA-F]+$/.test(t))
    return t.startsWith("-") ? -parseInt(t.slice(1), 16) : parseInt(t, 16);
  if (/^-?\d+$/.test(t)) return parseInt(t, 10);
  return null;
}

function matchClose(s, open) {
  let depth = 0;
  for (let i = open; i < s.length; i++) {
    if (s[i] === "(" || s[i] === "[") depth++;
    else if (s[i] === ")" || s[i] === "]") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function stripParens(t) {
  let s = t.trim();
  while (s.startsWith("(") && matchClose(s, 0) === s.length - 1)
    s = s.slice(1, -1).trim();
  return s;
}

/** Split at top-level binary + / - (not '->', not unary). */
function splitAdditive(expr) {
  const terms = [];
  let depth = 0;
  let start = 0;
  let sign = 1;
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (ch === "(" || ch === "[") depth++;
    else if (ch === ")" || ch === "]") depth--;
    else if (
      depth === 0 &&
      (ch === "+" || (ch === "-" && expr[i + 1] !== ">"))
    ) {
      const prev = expr.slice(start, i).trim();
      if (prev === "") {
        if (ch === "-") sign = -sign;
        start = i + 1;
        continue;
      }
      terms.push({ sign, text: prev });
      sign = ch === "-" ? -1 : 1;
      start = i + 1;
    }
  }
  const last = expr.slice(start).trim();
  if (last) terms.push({ sign, text: last });
  return terms;
}

function splitTopMul(t) {
  let depth = 0;
  for (let i = 1; i < t.length; i++) {
    const ch = t[i];
    if (ch === "(" || ch === "[") depth++;
    else if (ch === ")" || ch === "]") depth--;
    else if (depth === 0 && ch === "*")
      return [t.slice(0, i).trim(), t.slice(i + 1).trim()];
    else if (depth === 0 && ch === "<" && t[i + 1] === "<")
      return [t.slice(0, i).trim(), t.slice(i + 2).trim(), "shl"];
  }
  return null;
}

/** Key of the struct reached by dereferencing the pointer field at `offset` of `parent`. */
export function childKey(parent, offset) {
  return `${parent}${offset < 0 ? `-0x${(-offset).toString(16)}` : `+0x${offset.toString(16)}`}`;
}

const DEREF_HEAD = /^\*\s*\(\s*([A-Za-z_][\w\s]*?)\s*(\*+)\s*\)\s*/;

export class LayoutModel {
  constructor(dataModel = DATA_MODELS.lp64) {
    this.dm = dataModel;
    this.structs = new Map();
    this.globals = [];
  }

  ensure(key) {
    if (!this.structs.has(key))
      this.structs.set(key, { key, fields: new Map() });
    return this.structs.get(key);
  }

  field(key, offset) {
    const st = this.ensure(key);
    if (!st.fields.has(offset)) {
      st.fields.set(offset, {
        offset,
        sizes: new Set(),
        types: new Set(),
        reads: 0,
        writes: 0,
        stride: 0,
        pointsTo: null,
        lowConfidence: false,
      });
    }
    return st.fields.get(offset);
  }

  addAccess(
    key,
    {
      offset,
      size,
      stride = 0,
      valueType = "",
      kind = "read",
      lowConfidence = false,
    },
  ) {
    const f = this.field(key, offset);
    if (size) f.sizes.add(size);
    if (valueType) f.types.add(normalizeType(valueType));
    if (kind === "read" || kind === "readwrite") f.reads++;
    if (kind === "write" || kind === "readwrite") f.writes++;
    if (stride > f.stride) f.stride = stride;
    if (lowConfidence) f.lowConfidence = true;
    return f;
  }

  link(parentKey, offset, childKey) {
    const f = this.field(parentKey, offset);
    f.pointsTo = childKey;
    f.sizes.add(this.dm.ptr);
    this.ensure(childKey);
  }

  /** Finalised, renderable view. */
  result(prefix = "") {
    const nameOf = (key) =>
      `${prefix ? `${prefix}_` : ""}${key.replace(/::/g, "_").replace(/-0x/g, "_m0x").replace(/\+0x/g, "_0x").replace(/[^\w]/g, "_")}_t`;
    const structs = [];
    for (const st of this.structs.values()) {
      const offs = [...st.fields.keys()].sort((a, b) => a - b);
      const fields = [];
      for (let i = 0; i < offs.length; i++) {
        const raw = st.fields.get(offs[i]);
        const size = raw.sizes.size ? Math.max(...raw.sizes) : null;
        const next = i + 1 < offs.length ? offs[i + 1] : null;
        let count = null;
        if (raw.stride > 0)
          count =
            next !== null
              ? Math.max(1, Math.floor((next - raw.offset) / raw.stride))
              : null;
        const extent = raw.stride > 0 ? (count ?? 1) * raw.stride : (size ?? 1);
        fields.push({
          offset: raw.offset,
          size,
          type: pickType(raw, size, raw.pointsTo ? nameOf(raw.pointsTo) : null),
          types: [...raw.types],
          array: raw.stride > 0 ? { stride: raw.stride, count } : null,
          reads: raw.reads,
          writes: raw.writes,
          pointsTo: raw.pointsTo ? nameOf(raw.pointsTo) : null,
          overlapsNext: next !== null && raw.offset + extent > next,
          lowConfidence: raw.lowConfidence,
          extent,
        });
      }
      const size = fields.reduce((m, f) => Math.max(m, f.offset + f.extent), 0);
      structs.push({ key: st.key, name: nameOf(st.key), size, fields });
    }
    structs.sort(
      (a, b) => a.key.length - b.key.length || a.key.localeCompare(b.key),
    );
    return { structs, globals: this.globals };
  }
}

function pickType(raw, size, pointsToName) {
  if (pointsToName) return `struct ${pointsToName} *`;
  const ts = [...raw.types];
  if (size === 4 && ts.includes("float")) return "float";
  if (size === 8 && ts.includes("double")) return "double";
  if (ts.some((t) => t.includes("*")) && size >= 4) return "void *";
  return (
    { 1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t" }[size] ??
    "uint8_t"
  );
}

// ---------------------------------------------------------------- P-code path

/**
 * Consume StructRecover.java JSON-lines:
 * {"fn","entry","at","root","path":[..],"offset","size","stride","access","dtype"}
 */
export function recoverStructsFromPcode(
  jsonl,
  { dataModel = "lp64", prefix = "" } = {},
) {
  const model = new LayoutModel(DATA_MODELS[dataModel] ?? DATA_MODELS.lp64);
  let records = 0;
  for (const line of String(jsonl).split(/\r?\n/)) {
    const t = line.trim();
    if (!t.startsWith("{")) continue;
    let r;
    try {
      r = JSON.parse(t);
    } catch {
      continue;
    }
    records++;
    if (r.root === "global") {
      model.globals.push({
        address: r.offset,
        size: r.size,
        access: r.access,
        fn: r.fn,
      });
      continue;
    }
    // HighVariable names (param_1, lVar1, ...) are only unique within one function.
    let key = `${r.fn || "fn"}::${r.root}`;
    for (const p of r.path || []) {
      const child = childKey(key, Number(p));
      model.link(key, Number(p), child);
      model.addAccess(key, {
        offset: Number(p),
        size: model.dm.ptr,
        kind: "read",
      });
      key = child;
    }
    model.addAccess(key, {
      offset: Number(r.offset),
      size: Number(r.size) || null,
      stride: Number(r.stride) || 0,
      valueType: r.dtype || "",
      kind: r.access === "write" ? "write" : "read",
    });
  }
  const out = model.result(prefix);
  out.source = "pcode";
  out.records = records;
  return out;
}

// ---------------------------------------------------------- Pseudocode path

function parseDeclarations(code) {
  const decls = new Map();
  const sig = code.match(
    /^[ \t]*[A-Za-z_][\w \t*]*?\b([A-Za-z_]\w*)\s*\(([^()]*)\)\s*(?:\{|$)/m,
  );
  let functionName = null;
  if (sig && !KEYWORDS.has(sig[1])) {
    functionName = sig[1];
    for (const p of sig[2].split(",")) {
      const m = p.trim().match(/^(.*?[\s*])([A-Za-z_]\w*)$/);
      if (m && m[1].trim() && m[1].trim() !== "void")
        decls.set(m[2], m[1].trim());
    }
  }
  const local =
    /^[ \t]*((?:(?:const|unsigned|signed|struct|volatile)\s+)*[A-Za-z_]\w*(?:\s+(?:long|int|char|short))*)\s*(\*+)?\s*([A-Za-z_]\w*)\s*(\[[^\]]*\])?\s*;/gm;
  let m;
  while ((m = local.exec(code)) !== null) {
    if (KEYWORDS.has(m[1].trim().split(/\s+/)[0])) continue;
    if (m[4]) continue; // local arrays are not pointer bases
    decls.set(m[3], `${m[1]}${m[2] ? " " + m[2] : ""}`);
  }
  return { decls, functionName };
}

function isDeclLine(line) {
  return (
    /^\s*(?:(?:const|unsigned|signed|struct|volatile)\s+)*[A-Za-z_]\w*(?:\s+(?:long|int|char|short))*\s*\**\s*[A-Za-z_]\w*\s*(\[[^\]]*\])?\s*;\s*$/.test(
      line,
    ) && !KEYWORDS.has(line.trim().split(/\s+/)[0])
  );
}

function accessKindAfter(s, end) {
  const rest = s.slice(end).trimStart();
  if (/^(\+|-|\*|\/|%|&|\||\^|<<|>>)=/.test(rest)) return "readwrite";
  if (/^=(?!=)/.test(rest)) return "write";
  if (/^(\+\+|--)/.test(rest)) return "readwrite";
  return "read";
}

function precededByOperand(s, idx) {
  let j = idx - 1;
  while (j >= 0 && /\s/.test(s[j])) j--;
  return j >= 0 && /[\w)\]]/.test(s[j]);
}

class PseudoParser {
  constructor(code, model) {
    this.model = model;
    const { decls, functionName } = parseDeclarations(code);
    this.decls = decls;
    this.functionName = functionName;
    this.alias = new Map(); // var -> { key, valueType }
  }

  declType(name) {
    return this.decls.get(name) ?? null;
  }

  isPointerish(name) {
    if (this.alias.has(name)) return true;
    const t = this.declType(name);
    if (t) return typeInfo(t, this.model.dm).isPtr;
    return /^(param_\d+|p\w*Var\d+|this|in_\w+)$/.test(name);
  }

  /** Base key + pointer-arithmetic scale for an identifier term. */
  baseOf(name, cast) {
    const dm = this.model.dm;
    const a = this.alias.get(name);
    const key = a ? a.key : name;
    if (cast) {
      const ci = typeInfo(cast, dm);
      return {
        key,
        scale: ci.isPtr ? (ci.pointee ?? 1) : 1,
        low: ci.isPtr && ci.pointee === null,
      };
    }
    if (a) {
      const vi = typeInfo(a.valueType, dm);
      return { key, scale: vi.isPtr ? (vi.pointee ?? 1) : 1, low: false };
    }
    const t = this.declType(name);
    if (t) {
      const ti = typeInfo(t, dm);
      return {
        key,
        scale: ti.isPtr ? (ti.pointee ?? 1) : 1,
        low: ti.isPtr && ti.pointee === null,
      };
    }
    return { key, scale: 1, low: true };
  }

  parseTerm(text) {
    let t = stripParens(text);
    let cast = null;
    for (;;) {
      if (t.startsWith("*") && DEREF_HEAD.test(t)) {
        const d = this.parseDerefAt(t, 0);
        if (d && d.end === t.length) return { kind: "deref", ref: d, cast };
        return { kind: "opaque" };
      }
      const cm = t.match(/^\(\s*([A-Za-z_][\w\s]*?\s*\**)\s*\)\s*/);
      if (cm && cm[0].length < t.length) {
        cast = cast ?? cm[1];
        t = stripParens(t.slice(cm[0].length));
        continue;
      }
      break;
    }
    const mul = splitTopMul(t);
    if (mul) {
      const [l, r, op] = mul;
      const ln = parseNum(l);
      const rn = parseNum(r);
      if (op === "shl" && rn !== null)
        return { kind: "scaled", mult: 2 ** rn, inner: this.parseTerm(l) };
      if (rn !== null)
        return { kind: "scaled", mult: rn, inner: this.parseTerm(l) };
      if (ln !== null)
        return { kind: "scaled", mult: ln, inner: this.parseTerm(r) };
      return { kind: "opaque" };
    }
    const n = parseNum(t);
    if (n !== null) return { kind: "const", value: n };
    if (/^[A-Za-z_]\w*$/.test(t)) return { kind: "ident", name: t, cast };
    return { kind: "opaque" };
  }

  /** Resolve an address expression to {key, offset, stride, low}. */
  parseAddress(expr) {
    const terms = splitAdditive(stripParens(expr)).map((x) => ({
      ...x,
      term: this.parseTerm(x.text),
    }));
    let baseIdx = terms.findIndex((x) => x.sign > 0 && x.term.kind === "deref");
    if (baseIdx < 0)
      baseIdx = terms.findIndex(
        (x) =>
          x.sign > 0 &&
          x.term.kind === "ident" &&
          this.isPointerish(x.term.name),
      );
    if (baseIdx < 0)
      baseIdx = terms.findIndex((x) => x.sign > 0 && x.term.kind === "ident");
    if (baseIdx < 0) return null;

    const bt = terms[baseIdx].term;
    let base;
    if (bt.kind === "deref") {
      const childKey = this.childKeyOf(bt.ref);
      const vt = bt.cast ?? bt.ref.valueType;
      const vi = typeInfo(vt, this.model.dm);
      base = {
        key: childKey,
        scale: vi.isPtr ? (vi.pointee ?? 1) : 1,
        low: false,
      };
    } else {
      base = this.baseOf(bt.name, bt.cast);
    }

    let constSum = 0;
    let stride = 0;
    let opaque = false;
    terms.forEach((x, i) => {
      if (i === baseIdx) return;
      const tm = x.term;
      if (tm.kind === "const") constSum += x.sign * tm.value;
      else if (tm.kind === "scaled") stride = stride || Math.abs(tm.mult);
      else if (tm.kind === "ident") stride = stride || 1;
      else opaque = true;
    });
    if (opaque) return null;
    return {
      key: base.key,
      offset: constSum * base.scale,
      stride: stride * base.scale,
      low: base.low,
    };
  }

  childKeyOf(ref) {
    const child = childKey(ref.key, ref.offset);
    this.model.link(ref.key, ref.offset, child);
    return child;
  }

  /** Parse `*(T *)EXPR` starting at idx; records the access. */
  parseDerefAt(s, idx) {
    const head = s.slice(idx).match(DEREF_HEAD);
    if (!head) return null;
    const castBase = head[1];
    const stars = head[2];
    const valueType = `${castBase} ${stars.slice(1)}`.trim();
    let p = idx + head[0].length;
    let inner;
    let end;
    if (s[p] === "(") {
      const close = matchClose(s, p);
      if (close < 0) return null;
      inner = s.slice(p + 1, close);
      end = close + 1;
    } else {
      const id = s.slice(p).match(/^[A-Za-z_]\w*/);
      if (!id) return null;
      inner = id[0];
      end = p + id[0].length;
    }
    const addr = this.parseAddress(inner);
    if (!addr) return { end, valueType, key: null };
    const size = typeInfo(valueType, this.model.dm).size;
    const ref = {
      end,
      valueType,
      key: addr.key,
      offset: addr.offset,
      stride: addr.stride,
      size,
    };
    this.model.addAccess(addr.key, {
      offset: addr.offset,
      size,
      stride: addr.stride,
      valueType,
      kind: accessKindAfter(s, end),
      lowConfidence: addr.low,
    });
    return ref;
  }

  scanLine(line) {
    const consumed = [];
    const covered = (i) => consumed.some(([a, b]) => i >= a && i < b);
    const derefs = [];

    // 1. explicit cast derefs (outermost first; nested ones are recorded by recursion)
    for (let i = 0; i < line.length; i++) {
      if (line[i] !== "*" || covered(i) || precededByOperand(line, i)) continue;
      if (!DEREF_HEAD.test(line.slice(i))) continue;
      const d = this.parseDerefAt(line, i);
      if (d) {
        consumed.push([i, d.end]);
        derefs.push({ start: i, ...d });
        i = d.end - 1;
      }
    }

    // 2. member access p->field_0xNN (Ghidra auto-structs)
    for (const m of line.matchAll(
      /\b([A-Za-z_]\w*)->field\w*?_0x([0-9a-fA-F]+)\b/g,
    )) {
      if (covered(m.index)) continue;
      const a = this.alias.get(m[1]);
      this.model.addAccess(a ? a.key : m[1], {
        offset: parseInt(m[2], 16),
        size: null,
        kind: accessKindAfter(line, m.index + m[0].length),
      });
    }

    // 3. indexing p[N] / p[i] on declared pointers and pointer aliases
    for (const m of line.matchAll(/\b([A-Za-z_]\w*)\s*\[([^[\]]+)\]/g)) {
      if (covered(m.index) || !this.isPointerish(m[1])) continue;
      const declared = this.declType(m[1]);
      const a = this.alias.get(m[1]);
      const ptrType = a ? a.valueType : declared;
      if (!ptrType) continue;
      const ti = typeInfo(ptrType, this.model.dm);
      if (!ti.isPtr || !ti.pointee) continue;
      const idx = parseNum(m[2]);
      const elemType = normalizeType(ptrType).replace(/\*$/, "");
      this.model.addAccess(a ? a.key : m[1], {
        offset: idx !== null ? idx * ti.pointee : 0,
        size: ti.pointee,
        stride: idx !== null ? 0 : ti.pointee,
        valueType: elemType,
        kind: accessKindAfter(line, m.index + m[0].length),
      });
    }

    // 4. plain *p on declared pointers
    for (const m of line.matchAll(/\*\s*([A-Za-z_]\w*)\b(?!\s*[[(])/g)) {
      if (covered(m.index) || precededByOperand(line, m.index)) continue;
      const declared = this.declType(m[1]);
      if (!declared) continue;
      const ti = typeInfo(declared, this.model.dm);
      if (!ti.isPtr || !ti.pointee) continue;
      const a = this.alias.get(m[1]);
      this.model.addAccess(a ? a.key : m[1], {
        offset: 0,
        size: ti.pointee,
        valueType: normalizeType(declared).replace(/\*$/, ""),
        kind: accessKindAfter(line, m.index + m[0].length),
      });
    }

    // 5. aliases: v = *(T *)(...);   v = (T *)w;   v = w;
    const asg = line.match(/^\s*([A-Za-z_]\w*)\s*=\s*(.+?);\s*$/);
    if (asg) {
      const lhs = asg[1];
      const rhs = asg[2].trim();
      const d = derefs.find(
        (x) =>
          x.start === line.indexOf(rhs) &&
          x.end === line.indexOf(rhs) + rhs.length,
      );
      if (d && d.key) {
        const childKey = this.childKeyOf(d);
        this.alias.set(lhs, {
          key: childKey,
          valueType: this.declType(lhs) ?? d.valueType,
        });
      } else {
        const cp = rhs.match(
          /^(?:\(\s*([A-Za-z_][\w\s]*?\s*\**)\s*\))?\s*([A-Za-z_]\w*)$/,
        );
        if (
          cp &&
          (this.alias.has(cp[2]) || this.isPointerish(cp[2])) &&
          cp[2] !== lhs
        ) {
          const src = this.alias.get(cp[2]);
          this.alias.set(lhs, {
            key: src ? src.key : cp[2],
            valueType:
              this.declType(lhs) ?? cp[1] ?? this.declType(cp[2]) ?? "void *",
          });
        }
      }
    }
  }
}

export function recoverStructsFromPseudocode(
  code,
  { dataModel = "lp64", prefix } = {},
) {
  const model = new LayoutModel(DATA_MODELS[dataModel] ?? DATA_MODELS.lp64);
  const parser = new PseudoParser(String(code), model);
  for (const raw of String(code).split(/\r?\n/)) {
    const line = raw.replace(/\/\/.*$/, "").replace(/\/\*.*?\*\//g, "");
    if (!line.trim() || isDeclLine(line)) continue;
    if (
      /^\s*[A-Za-z_][\w \t*]*?\b[A-Za-z_]\w*\s*\([^()]*\)\s*\{?\s*$/.test(
        line,
      ) &&
      !line.includes("=") &&
      !line.trim().endsWith(";")
    )
      continue;
    parser.scanLine(line);
  }
  const out = model.result(prefix ?? parser.functionName ?? "");
  out.source = "pseudocode";
  out.functionName = parser.functionName;
  out.dataModel = dataModel;
  return out;
}

const hex = (n) => (n < 0 ? `-0x${(-n).toString(16)}` : `0x${n.toString(16)}`);

export function renderStructsC(result) {
  const lines = ["#include <stdint.h>", ""];
  for (const s of result.structs) lines.push(`struct ${s.name};`);
  if (result.structs.length) lines.push("");
  for (const s of result.structs) {
    lines.push(
      `struct ${s.name} { /* size >= ${hex(s.size)}, ${s.fields.length} field(s), source: ${result.source} */`,
    );
    const before = s.fields.filter((f) => f.offset < 0);
    if (before.length) {
      lines.push(
        `    /* interior pointer: ${before.length} access(es) before the base address */`,
      );
      for (const f of before) {
        lines.push(
          `    /*   [base${hex(f.offset)}] ${f.type}${f.size ? ` (${f.size} bytes)` : ""}, r${f.reads}/w${f.writes} */`,
        );
      }
    }
    let cursor = 0;
    for (const f of s.fields.filter((x) => x.offset >= 0)) {
      if (f.offset > cursor) {
        lines.push(
          `    uint8_t _pad_${hex(cursor)}[${hex(f.offset - cursor)}];`,
        );
      } else if (f.offset < cursor) {
        lines.push(
          `    /* ${hex(f.offset)}: overlaps previous field (union/aliased access) — ${f.type} */`,
        );
        continue;
      }
      const notes = [`${hex(f.offset)}`, `r${f.reads}/w${f.writes}`];
      if (f.size === null && !f.pointsTo) notes.push("size unobserved");
      if (f.lowConfidence) notes.push("scale inferred");
      if (f.types.length > 1) notes.push(`seen as: ${f.types.join(", ")}`);
      const elem = f.type.endsWith("*") ? f.type : f.type;
      if (f.array) {
        const elemType =
          { 1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t" }[
            f.array.stride
          ] ?? "uint8_t";
        if (f.array.count !== null) {
          lines.push(
            `    ${elemType} arr_${hex(f.offset)}[${f.array.count}]; /* ${notes.join(", ")}, stride ${f.array.stride} */`,
          );
          cursor = f.offset + f.array.count * f.array.stride;
        } else {
          lines.push(
            `    ${elemType} arr_${hex(f.offset)}[1]; /* ${notes.join(", ")}, stride ${f.array.stride}; trailing array, length not bounded by observed accesses */`,
          );
          cursor = f.offset + f.array.stride;
        }
        continue;
      }
      const sz = f.size ?? 1;
      if (sz > 8 || ![1, 2, 4, 8].includes(sz)) {
        lines.push(
          `    uint8_t field_${hex(f.offset)}[${sz}]; /* ${notes.join(", ")} */`,
        );
      } else {
        lines.push(
          `    ${elem} field_${hex(f.offset)}; /* ${notes.join(", ")} */`,
        );
      }
      cursor = f.offset + sz;
    }
    lines.push("};", "");
  }
  if (result.globals?.length) {
    lines.push(
      `/* ${result.globals.length} absolute (global) access(es) excluded from struct layouts */`,
    );
  }
  return lines.join("\n");
}
