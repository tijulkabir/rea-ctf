/**
 * REA // CTF Cryptographic Table, S-Box & Matrix Identifier (Phase 9.3)
 *
 * Pure Node.js, zero dependencies. Known tables are *generated from their
 * defining mathematics* (GF(2^8) inversion, cube roots of primes, sin(), CRC
 * polynomial) instead of transcribed, so no 256-entry blob can silently drift.
 *
 * Detection layers:
 *   1. Known signatures   — exact/partial matches in u8, u32le, u32be and
 *                           u8-widened-to-u32 encodings.
 *   2. Generic bijections — any 256-entry window that is a permutation of
 *                           0..255 (u8 or aligned u32), then classified:
 *                           exact known / rolling (rotated) / masked /
 *                           affine / unknown, with differential uniformity,
 *                           nonlinearity and fixed points.
 *   3. Matrices           — AES MixColumns (fwd/inv) plus any 4x4 circulant
 *                           byte matrix that is MDS over GF(2^8)/0x11b.
 */

const AES_POLY = 0x11b;

export function gfMul(a, b) {
  let p = 0;
  a &= 0xff;
  b &= 0xff;
  while (b) {
    if (b & 1) p ^= a;
    a <<= 1;
    if (a & 0x100) a ^= AES_POLY;
    b >>= 1;
  }
  return p & 0xff;
}

export function gfInv(a) {
  if ((a & 0xff) === 0) return 0;
  let r = 1;
  let base = a & 0xff;
  let e = 254; // a^(2^8 - 2) = a^-1
  while (e) {
    if (e & 1) r = gfMul(r, base);
    base = gfMul(base, base);
    e >>= 1;
  }
  return r;
}

const rotl8 = (x, n) => ((x << n) | (x >> (8 - n))) & 0xff;

export function aesSbox() {
  const s = new Array(256);
  for (let i = 0; i < 256; i++) {
    const b = gfInv(i);
    s[i] = b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63;
  }
  return s;
}

export function invertPermutation(p) {
  const inv = new Array(p.length);
  for (let i = 0; i < p.length; i++) inv[p[i]] = i;
  return inv;
}

function firstPrimes(n) {
  const out = [];
  for (let c = 2; out.length < n; c++) {
    if (out.every((p) => c % p !== 0)) out.push(c);
  }
  return out;
}

const frac32 = (x) => Math.floor((x - Math.floor(x)) * 2 ** 32) >>> 0;

export const AES_SBOX = aesSbox();
export const AES_INV_SBOX = invertPermutation(AES_SBOX);
export const IDENTITY_256 = Array.from({ length: 256 }, (_, i) => i);

export const AES_TE0 = AES_SBOX.map(
  (s) => ((gfMul(s, 2) << 24) | (s << 16) | (s << 8) | gfMul(s, 3)) >>> 0,
);
export const AES_TD0 = AES_INV_SBOX.map(
  (s) =>
    ((gfMul(s, 14) << 24) |
      (gfMul(s, 9) << 16) |
      (gfMul(s, 13) << 8) |
      gfMul(s, 11)) >>>
    0,
);
export const AES_RCON = (() => {
  const r = [];
  let x = 1;
  for (let i = 0; i < 10; i++) {
    r.push(x);
    x = gfMul(x, 2);
  }
  return r;
})();
export const AES_MIXCOL = [2, 3, 1, 1, 1, 2, 3, 1, 1, 1, 2, 3, 3, 1, 1, 2];
export const AES_INV_MIXCOL = [
  14, 11, 13, 9, 9, 14, 11, 13, 13, 9, 14, 11, 11, 13, 9, 14,
];

export const SHA256_K = firstPrimes(64).map((p) => frac32(Math.cbrt(p)));
export const SHA256_H = firstPrimes(8).map((p) => frac32(Math.sqrt(p)));
export const MD5_T = Array.from(
  { length: 64 },
  (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32) >>> 0,
);
export const MD5_SHA1_IV = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
export const SHA1_IV = [...MD5_SHA1_IV, 0xc3d2e1f0];

export const CRC32_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});

// Fractional hex digits of pi — Blowfish initial P-array (18 words).
export const BLOWFISH_P = [
  0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344, 0xa4093822, 0x299f31d0,
  0x082efa98, 0xec4e6c89, 0x452821e6, 0x38d01377, 0xbe5466cf, 0x34e90c6c,
  0xc0ac29b7, 0xc97c50dd, 0x3f84d5b5, 0xb5470917, 0x9216d5d9, 0x8979fb1b,
];

// DES initial permutation: rows start 58,60,62,64,57,59,61,63, step -8.
export const DES_IP = [58, 60, 62, 64, 57, 59, 61, 63].flatMap((s) =>
  Array.from({ length: 8 }, (_, j) => s - 8 * j),
);
export const DES_S1 = [
  14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13,
  1, 10, 6, 12, 11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10,
  5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
];
export const PRESENT_SBOX = [
  0xc, 0x5, 0x6, 0xb, 0x9, 0x0, 0xa, 0xd, 0x3, 0xe, 0xf, 0x8, 0x4, 0x7, 0x1,
  0x2,
];

const strBytes = (s) => [...Buffer.from(s, "latin1")];

/**
 * Signature catalogue. `encodings` lists the in-memory layouts searched:
 *   u8      one byte per entry
 *   u8w32   byte-valued entries widened to little-endian u32 (int sbox[256])
 *   u32le / u32be  32-bit word tables
 */
export const CRYPTO_SIGNATURES = [
  {
    id: "aes_sbox",
    name: "AES S-box (forward)",
    family: "AES",
    kind: "sbox",
    values: AES_SBOX,
    encodings: ["u8", "u8w32"],
  },
  {
    id: "aes_inv_sbox",
    name: "AES S-box (inverse)",
    family: "AES",
    kind: "sbox",
    values: AES_INV_SBOX,
    encodings: ["u8", "u8w32"],
  },
  {
    id: "aes_te0",
    name: "AES T-table Te0",
    family: "AES",
    kind: "table",
    values: AES_TE0,
    encodings: ["u32le", "u32be"],
  },
  {
    id: "aes_td0",
    name: "AES T-table Td0",
    family: "AES",
    kind: "table",
    values: AES_TD0,
    encodings: ["u32le", "u32be"],
  },
  {
    id: "aes_rcon",
    name: "AES key-schedule Rcon",
    family: "AES",
    kind: "table",
    values: AES_RCON,
    encodings: ["u8", "u8w32"],
  },
  {
    id: "aes_mixcol",
    name: "AES MixColumns matrix",
    family: "AES",
    kind: "matrix",
    values: AES_MIXCOL,
    encodings: ["u8", "u8w32"],
  },
  {
    id: "aes_inv_mixcol",
    name: "AES InvMixColumns matrix",
    family: "AES",
    kind: "matrix",
    values: AES_INV_MIXCOL,
    encodings: ["u8", "u8w32"],
  },
  {
    id: "sha256_k",
    name: "SHA-256 round constants K",
    family: "SHA-2",
    kind: "table",
    values: SHA256_K,
    encodings: ["u32le", "u32be"],
  },
  {
    id: "sha256_iv",
    name: "SHA-256 initial hash H0..H7",
    family: "SHA-2",
    kind: "table",
    values: SHA256_H,
    encodings: ["u32le", "u32be"],
  },
  {
    id: "sha1_iv",
    name: "SHA-1 initial hash",
    family: "SHA-1",
    kind: "table",
    values: SHA1_IV,
    encodings: ["u32le", "u32be"],
  },
  {
    id: "md5_iv",
    name: "MD5 / SHA-1 chaining IV",
    family: "MD5",
    kind: "table",
    values: MD5_SHA1_IV,
    encodings: ["u32le", "u32be"],
  },
  {
    id: "md5_t",
    name: "MD5 sine table T[64]",
    family: "MD5",
    kind: "table",
    values: MD5_T,
    encodings: ["u32le", "u32be"],
  },
  {
    id: "crc32",
    name: "CRC-32 (0xEDB88320) table",
    family: "CRC",
    kind: "table",
    values: CRC32_TABLE,
    encodings: ["u32le", "u32be"],
  },
  {
    id: "blowfish_p",
    name: "Blowfish P-array (pi)",
    family: "Blowfish",
    kind: "table",
    values: BLOWFISH_P,
    encodings: ["u32le", "u32be"],
  },
  {
    id: "des_ip",
    name: "DES initial permutation IP",
    family: "DES",
    kind: "permutation",
    values: DES_IP,
    encodings: ["u8", "u8w32"],
  },
  {
    id: "des_ip0",
    name: "DES initial permutation IP (0-based)",
    family: "DES",
    kind: "permutation",
    values: DES_IP.map((v) => v - 1),
    encodings: ["u8", "u8w32"],
  },
  {
    id: "des_s1",
    name: "DES S-box S1",
    family: "DES",
    kind: "sbox",
    values: DES_S1,
    encodings: ["u8", "u8w32"],
  },
  {
    id: "present_sbox",
    name: "PRESENT 4-bit S-box",
    family: "PRESENT",
    kind: "sbox",
    values: PRESENT_SBOX,
    encodings: ["u8"],
  },
  {
    id: "tea_delta",
    name: "TEA/XTEA delta 0x9E3779B9",
    family: "TEA",
    kind: "constant",
    values: [0x9e3779b9],
    encodings: ["u32le", "u32be"],
  },
  {
    id: "tea_delta_neg",
    name: "TEA/XTEA -delta 0x61C88647",
    family: "TEA",
    kind: "constant",
    values: [0x61c88647],
    encodings: ["u32le", "u32be"],
  },
  {
    id: "chacha_sigma",
    name: "ChaCha/Salsa20 sigma 'expand 32-byte k'",
    family: "ChaCha",
    kind: "string",
    values: strBytes("expand 32-byte k"),
    encodings: ["u8"],
  },
  {
    id: "chacha_tau",
    name: "ChaCha/Salsa20 tau 'expand 16-byte k'",
    family: "ChaCha",
    kind: "string",
    values: strBytes("expand 16-byte k"),
    encodings: ["u8"],
  },
  {
    id: "base64",
    name: "Base64 alphabet",
    family: "Encoding",
    kind: "string",
    values: strBytes(
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    ),
    encodings: ["u8"],
  },
];

const ENTRY_WIDTH = { u8: 1, u8w32: 4, u32le: 4, u32be: 4 };

function encodeValues(values, enc) {
  const w = ENTRY_WIDTH[enc];
  const b = Buffer.alloc(values.length * w);
  values.forEach((v, i) => {
    if (enc === "u8") b[i] = v & 0xff;
    else if (enc === "u8w32") b.writeUInt32LE(v & 0xff, i * 4);
    else if (enc === "u32le") b.writeUInt32LE(v >>> 0, i * 4);
    else b.writeUInt32BE(v >>> 0, i * 4);
  });
  return b;
}

function readEntry(buf, off, enc) {
  if (enc === "u8") return buf[off];
  if (enc === "u8w32" || enc === "u32le") return buf.readUInt32LE(off);
  return buf.readUInt32BE(off);
}

/** Map a file offset to {section, va} using parsed section metadata. */
export function locateOffset(offset, sections = []) {
  for (const s of sections) {
    if (offset >= s.fileOffset && offset < s.fileOffset + s.fileSize) {
      const va =
        typeof s.virtualAddress === "number"
          ? s.virtualAddress + (offset - s.fileOffset)
          : null;
      return { section: s.name, va };
    }
  }
  return { section: null, va: null };
}

function scanKnown(buf, maxHitsPerSig) {
  const findings = [];
  for (const sig of CRYPTO_SIGNATURES) {
    for (const enc of sig.encodings) {
      const w = ENTRY_WIDTH[enc];
      const prefixEntries =
        sig.kind === "string"
          ? sig.values.length
          : Math.min(sig.values.length, 16);
      const needle = encodeValues(sig.values.slice(0, prefixEntries), enc);
      let hits = 0;
      let at = buf.indexOf(needle);
      while (at !== -1 && hits < maxHitsPerSig) {
        let matched = prefixEntries;
        while (
          matched < sig.values.length &&
          at + (matched + 1) * w <= buf.length &&
          readEntry(buf, at + matched * w, enc) === sig.values[matched] >>> 0
        ) {
          matched++;
        }
        findings.push({
          offset: at,
          id: sig.id,
          name: sig.name,
          family: sig.family,
          kind: sig.kind,
          encoding: enc,
          entries: sig.values.length,
          matched,
          full: matched === sig.values.length,
        });
        hits++;
        at = buf.indexOf(needle, at + 1);
      }
    }
  }
  return findings;
}

/** Offsets of 256-byte windows that are permutations of 0..255. */
export function scanBytePermutations(buf, maxHits = 64) {
  const hits = [];
  if (!buf || buf.length < 256) return hits;
  const cnt = new Uint16Array(256);
  let distinct = 0;
  const load = (o) => {
    cnt.fill(0);
    distinct = 0;
    for (let i = o; i < o + 256; i++) if (cnt[buf[i]]++ === 0) distinct++;
  };
  let o = 0;
  load(0);
  for (;;) {
    if (distinct === 256) {
      hits.push(o);
      if (hits.length >= maxHits) break;
      o += 256; // a bijection's successor windows cannot also be disjoint hits
      if (o + 256 > buf.length) break;
      load(o);
      continue;
    }
    if (o + 256 >= buf.length) break;
    if (--cnt[buf[o]] === 0) distinct--;
    if (cnt[buf[o + 256]]++ === 0) distinct++;
    o++;
  }
  return hits;
}

/** Offsets of 256 aligned little-endian u32 entries forming a permutation of 0..255. */
export function scanWidenedPermutations(buf, maxHits = 64) {
  const hits = [];
  if (!buf || buf.length < 1024) return hits;
  const n = Math.floor(buf.length / 4);
  const val = (k) => buf.readUInt32LE(k * 4);
  const cnt = new Uint16Array(256);
  let distinct = 0;
  let bad = 0;
  const add = (v) => {
    if (v > 255) bad++;
    else if (cnt[v]++ === 0) distinct++;
  };
  const del = (v) => {
    if (v > 255) bad--;
    else if (--cnt[v] === 0) distinct--;
  };
  const load = (k0) => {
    cnt.fill(0);
    distinct = 0;
    bad = 0;
    for (let k = k0; k < k0 + 256; k++) add(val(k));
  };
  let k = 0;
  load(0);
  for (;;) {
    if (bad === 0 && distinct === 256) {
      hits.push(k * 4);
      if (hits.length >= maxHits) break;
      k += 256;
      if (k + 256 > n) break;
      load(k);
      continue;
    }
    if (k + 256 >= n) break;
    del(val(k));
    add(val(k + 256));
    k++;
  }
  return hits;
}

const POPCNT = Uint8Array.from({ length: 256 }, (_, i) => {
  let c = 0;
  for (let x = i; x; x &= x - 1) c++;
  return c;
});

/** Differential uniformity: max_{dx!=0, dy} #{x : S(x)^S(x^dx) = dy}. */
export function differentialUniformity(s) {
  let du = 0;
  const row = new Uint16Array(256);
  for (let dx = 1; dx < 256; dx++) {
    row.fill(0);
    for (let x = 0; x < 256; x++) row[s[x] ^ s[x ^ dx]]++;
    for (let y = 0; y < 256; y++) if (row[y] > du) du = row[y];
  }
  return du;
}

/** Nonlinearity: 128 - max_{a, b!=0} |W(a,b)| / 2 via Walsh spectrum. */
export function nonlinearity(s) {
  let maxW = 0;
  for (let b = 1; b < 256; b++) {
    for (let a = 0; a < 256; a++) {
      let w = 0;
      for (let x = 0; x < 256; x++) {
        w += POPCNT[(b & s[x]) ^ (a & x)] & 1 ? -1 : 1;
      }
      const aw = Math.abs(w);
      if (aw > maxW) maxW = aw;
    }
  }
  return 128 - maxW / 2;
}

export function bitReverse8(x) {
  let r = 0;
  for (let i = 0; i < 8; i++) r |= ((x >> i) & 1) << (7 - i);
  return r;
}

/** S is affine over GF(2)^8 iff L(x) = S(x)^S(0) satisfies L(a^b) = L(a)^L(b); basis check suffices. */
export function isGf2Affine(s) {
  const c = s[0];
  for (let x = 0; x < 256; x++) {
    let expect = 0;
    for (let bit = 0; bit < 8; bit++)
      if ((x >> bit) & 1) expect ^= s[1 << bit] ^ c;
    if ((s[x] ^ c) !== expect) return false;
  }
  return true;
}

const KNOWN_PERMS = [
  { id: "aes_sbox", name: "AES S-box", table: AES_SBOX },
  { id: "aes_inv_sbox", name: "AES inverse S-box", table: AES_INV_SBOX },
];

/**
 * Classify a 256-entry bijection. Relations tried, in order:
 *   exact known table; affine/identity-derived S[i]=(a*i+b) mod 256;
 *   rolling (rotated) K[(i+r) mod 256]; output-masked K[i]^c; input-masked K[i^c].
 */
export function classifyPermutation(s, { metrics = true } = {}) {
  const eq = (f) => {
    for (let i = 0; i < 256; i++) if (s[i] !== f(i)) return false;
    return true;
  };
  let relation = null;

  for (const k of KNOWN_PERMS) {
    if (eq((i) => k.table[i])) {
      relation = { type: "exact", base: k.id, label: k.name };
      break;
    }
  }
  if (!relation) {
    const b = s[0];
    const a = (s[1] - b) & 0xff;
    if (a & 1 && eq((i) => (a * i + b) & 0xff)) {
      relation =
        a === 1 && b === 0
          ? {
              type: "identity",
              label: "identity permutation (RC4 KSA initial state / generic)",
            }
          : {
              type: "affine",
              a,
              b,
              label: `affine S[i] = (${a}*i + 0x${b.toString(16)}) mod 256`,
            };
    }
  }
  if (!relation) {
    for (let c = 1; c < 256 && !relation; c++) {
      if (eq((i) => i ^ c))
        relation = {
          type: "xor_mask",
          base: "identity",
          c,
          label: `S[i] = i ^ 0x${c.toString(16)}`,
        };
    }
  }
  if (!relation && isGf2Affine(s)) {
    relation = eq(bitReverse8)
      ? {
          type: "bit_reverse",
          label: "bit-reversal table (CRC reflection / FFT index)",
        }
      : {
          type: "gf2_affine",
          c: s[0],
          label: `GF(2)-affine bit-mixing permutation (S[x]^S[0] linear, S[0]=0x${s[0].toString(16)})`,
        };
  }
  if (!relation) {
    for (const k of KNOWN_PERMS) {
      const kinv = invertPermutation(k.table);
      const r = (kinv[s[0]] - 0) & 0xff;
      if (r !== 0 && eq((i) => k.table[(i + r) & 0xff])) {
        relation = {
          type: "rolling",
          base: k.id,
          r,
          label: `${k.name} rolled by ${r} (S[i] = K[(i + ${r}) mod 256])`,
        };
        break;
      }
      const c = s[0] ^ k.table[0];
      if (c !== 0 && eq((i) => k.table[i] ^ c)) {
        relation = {
          type: "output_mask",
          base: k.id,
          c,
          label: `${k.name} output-masked (S[i] = K[i] ^ 0x${c.toString(16)})`,
        };
        break;
      }
      const ci = kinv[s[0]];
      if (ci !== 0 && eq((i) => k.table[i ^ ci])) {
        relation = {
          type: "input_mask",
          base: k.id,
          c: ci,
          label: `${k.name} input-masked (S[i] = K[i ^ 0x${ci.toString(16)}])`,
        };
        break;
      }
    }
  }
  if (!relation)
    relation = { type: "unknown", label: "unrecognised bijective S-box" };

  const out = { relation };
  if (metrics) {
    let fixedPoints = 0;
    for (let i = 0; i < 256; i++) if (s[i] === i) fixedPoints++;
    out.fixedPoints = fixedPoints;
    out.differentialUniformity = differentialUniformity(s);
    out.nonlinearity = nonlinearity(s);
    out.strength =
      out.differentialUniformity <= 4 && out.nonlinearity >= 100
        ? "strong (AES-class)"
        : out.differentialUniformity >= 64
          ? "weak (near-linear)"
          : "moderate";
    out.cipherProfile =
      out.differentialUniformity <= 4 && out.nonlinearity === 112
        ? "Nyberg GF(2^8)-inv class (AES/SM4/Camellia/Kuznyechik candidate)"
        : out.differentialUniformity <= 8 && out.nonlinearity >= 96
          ? "Strong Feistel/ARX S-box (Skipjack/Whirlpool-class)"
          : out.differentialUniformity >= 256
            ? "Affine/GF(2)-linear permutation (no algebraic resistance)"
            : "Generic/custom permutation";
  }
  return out;
}

export function gfDeterminant(rows) {
  const n = rows.length;
  const a = rows.map((r) => r.slice());
  let det = 1;
  for (let c = 0; c < n; c++) {
    let p = c;
    while (p < n && a[p][c] === 0) p++;
    if (p === n) return 0;
    if (p !== c) [a[p], a[c]] = [a[c], a[p]]; // sign is irrelevant in characteristic 2
    det = gfMul(det, a[c][c]);
    const inv = gfInv(a[c][c]);
    for (let r = c + 1; r < n; r++) {
      if (a[r][c]) {
        const f = gfMul(a[r][c], inv);
        for (let k = c; k < n; k++) a[r][k] ^= gfMul(f, a[c][k]);
      }
    }
  }
  return det;
}

function subsets(n, k, start = 0, acc = [], out = []) {
  if (acc.length === k) {
    out.push(acc.slice());
    return out;
  }
  for (let i = start; i < n; i++) {
    acc.push(i);
    subsets(n, k, i + 1, acc, out);
    acc.pop();
  }
  return out;
}

/** True when every square sub-matrix is non-singular (MDS / maximum branch number). */
export function isMds(rows) {
  const n = rows.length;
  for (let k = 1; k <= n; k++) {
    const sets = subsets(n, k);
    for (const rs of sets) {
      for (const cs of sets) {
        const minor = rs.map((r) => cs.map((c) => rows[r][c]));
        if (gfDeterminant(minor) === 0) return false;
      }
    }
  }
  return true;
}

/** Offsets of 16-byte 4x4 circulant MDS matrices (row k = row0 rotated right by k). */
export function scanCirculantMatrices(buf, maxHits = 32) {
  const hits = [];
  for (let o = 0; o + 16 <= buf.length && hits.length < maxHits; o++) {
    if (
      buf[o + 4] !== buf[o + 3] ||
      buf[o + 5] !== buf[o] ||
      buf[o + 6] !== buf[o + 1] ||
      buf[o + 7] !== buf[o + 2]
    )
      continue;
    const r0 = [buf[o], buf[o + 1], buf[o + 2], buf[o + 3]];
    if (r0.some((v) => v === 0) || new Set(r0).size < 2) continue;
    const rows = [0, 1, 2, 3].map((k) =>
      [0, 1, 2, 3].map((j) => r0[(j - k + 4) & 3]),
    );
    let circulant = true;
    for (let k = 2; k < 4 && circulant; k++) {
      for (let j = 0; j < 4; j++)
        if (buf[o + 4 * k + j] !== rows[k][j]) circulant = false;
    }
    if (!circulant) continue;
    if (isMds(rows)) hits.push({ offset: o, rows });
  }
  return hits;
}

/**
 * Full scan. Returns findings sorted by file offset, each annotated with
 * section + virtual address when section metadata is supplied.
 */
export function scanCryptoTables(
  buf,
  { sections = [], maxHitsPerSig = 32, generic = true, metrics = true } = {},
) {
  const findings = scanKnown(buf, maxHitsPerSig);
  const claimed = new Set(
    findings.filter((f) => f.full).map((f) => `${f.offset}:${f.encoding}`),
  );

  if (generic) {
    const perms = [
      ...scanBytePermutations(buf).map((o) => ({
        offset: o,
        encoding: "u8",
        read: (i) => buf[o + i],
      })),
      ...scanWidenedPermutations(buf).map((o) => ({
        offset: o,
        encoding: "u8w32",
        read: (i) => buf.readUInt32LE(o + 4 * i),
      })),
    ];
    for (const p of perms) {
      if (claimed.has(`${p.offset}:${p.encoding}`)) continue;
      const s = Array.from({ length: 256 }, (_, i) => p.read(i));
      const cls = classifyPermutation(s, { metrics });
      findings.push({
        offset: p.offset,
        id: `perm_${cls.relation.type}`,
        name: cls.relation.label,
        family: cls.relation.base ? "AES-derived" : "Permutation",
        kind: "sbox",
        encoding: p.encoding,
        entries: 256,
        matched: 256,
        full: true,
        analysis: cls,
      });
    }
    for (const m of scanCirculantMatrices(buf)) {
      if (claimed.has(`${m.offset}:u8`)) continue;
      findings.push({
        offset: m.offset,
        id: "mds_circulant",
        name: `4x4 circulant MDS matrix circ(${m.rows[0].map((v) => "0x" + v.toString(16)).join(",")})`,
        family: "Matrix",
        kind: "matrix",
        encoding: "u8",
        entries: 16,
        matched: 16,
        full: true,
        analysis: { mds: true, field: "GF(2^8)/0x11b" },
      });
    }
  }

  for (const f of findings) Object.assign(f, locateOffset(f.offset, sections));
  findings.sort((a, b) => a.offset - b.offset || a.id.localeCompare(b.id));
  return findings;
}

export function formatCryptoFinding(f) {
  const where = `0x${f.offset.toString(16)}${f.va !== null && f.va !== undefined ? ` va=0x${f.va.toString(16)}` : ""}${f.section ? ` ${f.section}` : ""}`;
  const cov = `${f.encoding}, ${f.matched}/${f.entries}${f.full ? " full" : " partial"}`;
  let extra = "";
  if (f.analysis?.differentialUniformity !== undefined) {
    extra = ` | DU=${f.analysis.differentialUniformity} NL=${f.analysis.nonlinearity} fixed=${f.analysis.fixedPoints} -> ${f.analysis.strength}`;
  }
  return `${where.padEnd(34)} ${f.name} [${cov}]${extra}`;
}
