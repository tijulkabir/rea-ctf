/**
 * REA // CTF Packer & Obfuscation Signatures
 * Definitions and heuristics for detecting packers, protectors, and obfuscation.
 */

export const PACKER_SIGNATURES = [
  {
    id: "upx",
    name: "UPX (Ultimate Packer for eXecutables)",
    magicHex: "55505821", // UPX!
    sections: ["UPX0", "UPX1", "UPX2", ".upx"],
    remediation: "Run `upx -d <binary>` to decompress, then re-analyze.",
  },
  {
    id: "vmprotect",
    name: "VMProtect",
    sections: [".vmp0", ".vmp1", ".vmp2"],
    magicHex: null,
    remediation:
      "Virtualization packer detected. Functions are virtualized into bytecode; dynamic tracing / emulation recommended.",
  },
  {
    id: "themida",
    name: "Themida / WinLicense",
    sections: [".themida", ".winlic"],
    magicHex: null,
    remediation:
      "Complex protector with virtualization and anti-dump. Use memory dumps after OEP transition or dynamic instrumentation.",
  },
  {
    id: "aspack",
    name: "ASPack",
    sections: [".aspack", ".adata"],
    magicHex: null,
    remediation:
      "Standard PE compressor. Unpack with generic OEP hunting or debugger dump.",
  },
  {
    id: "enigma",
    name: "Enigma Protector",
    sections: [".enigma1", ".enigma2"],
    magicHex: null,
    remediation:
      "Enigma protector detected. Check for anti-debugging and API hooks.",
  },
  {
    id: "mpress",
    name: "MPRESS",
    sections: [".mpress1", ".mpress2"],
    magicHex: null,
    remediation:
      "MPRESS decompressor. Break on OEP jump in debugger to unpack.",
  },
  {
    id: "pyinstaller",
    name: "PyInstaller Executable",
    sections: [],
    magicHex: null,
    stringPatterns: ["_MEI", "pyi-runtime", "pyiboot"],
    remediation:
      "Python bundle detected. Extract with `pyinstaller-extractor` (pyinstxtractor.py) to recover .pyc bytecode.",
  },
];

/**
 * Calculates Shannon entropy of a byte buffer
 * @param {Buffer} buffer
 * @returns {number} entropy value between 0.0 and 8.0
 */
export function calculateEntropy(buffer) {
  if (!buffer || buffer.length === 0) return 0;
  return entropyOfSlice(buffer, 0, buffer.length);
}

/**
 * Shannon entropy over an explicit byte slice [start, end).
 * @param {Buffer} buffer
 * @param {number} start
 * @param {number} end
 * @returns {number} entropy between 0.0 and 8.0
 */
export function entropyOfSlice(buffer, start, end) {
  const s = Math.max(0, start),
    e = Math.min(buffer.length, end);
  if (e <= s) return 0;
  const freqs = new Uint32Array(256);
  for (let i = s; i < e; i++) freqs[buffer[i]]++;
  let h = 0;
  const len = e - s;
  for (let i = 0; i < 256; i++) {
    if (freqs[i]) {
      const p = freqs[i] / len;
      h -= p * Math.log2(p);
    }
  }
  return Number(h.toFixed(3));
}

/**
 * Match packers by section names.
 * @param {string[]} sectionNames
 * @returns {{sig: object, section: string}[]}
 */
export function detectPackersBySection(sectionNames) {
  const hits = [];
  const lower = sectionNames.map((n) => n.toLowerCase());
  for (const sig of PACKER_SIGNATURES) {
    for (const s of sig.sections || []) {
      if (lower.includes(s.toLowerCase())) {
        hits.push({ sig, section: s });
        break;
      }
    }
  }
  return hits;
}
