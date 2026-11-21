/**
 * REA // CTF Binary Section & Format Parser
 * Authoritative parser for binary section tables (PE & ELF) with REA layout fallback.
 * Zero external dependencies — pure Node.js Buffer manipulation.
 */

export function parseElfSections(buffer) {
  if (!buffer || buffer.length < 0x34) return [];
  if (
    buffer[0] !== 0x7f ||
    buffer[1] !== 0x45 ||
    buffer[2] !== 0x4c ||
    buffer[3] !== 0x46
  ) {
    return [];
  }

  const is64 = buffer[4] === 2;
  const isLE = buffer[5] === 1;

  const readU16 = (off) =>
    isLE ? buffer.readUInt16LE(off) : buffer.readUInt16BE(off);
  const readU32 = (off) =>
    isLE ? buffer.readUInt32LE(off) : buffer.readUInt32BE(off);
  const readU64 = (off) =>
    isLE
      ? Number(buffer.readBigUInt64LE(off))
      : Number(buffer.readBigUInt64BE(off));

  let shoff = 0;
  let shentsize = 0;
  let shnum = 0;
  let shstrndx = 0;

  if (is64) {
    if (buffer.length < 0x40) return [];
    shoff = readU64(0x28);
    shentsize = readU16(0x3a);
    shnum = readU16(0x3c);
    shstrndx = readU16(0x3e);
  } else {
    shoff = readU32(0x20);
    shentsize = readU16(0x2e);
    shnum = readU16(0x30); // Elf32_Half e_shnum (u16); e_shstrndx follows at 0x32
    shstrndx = readU16(0x32);
  }

  if (shnum === 0 && shoff > 0) {
    const entry0 = shoff;
    if (is64 && entry0 + 64 <= buffer.length) {
      shnum = readU64(entry0 + 32);
    } else if (!is64 && entry0 + 40 <= buffer.length) {
      shnum = readU32(entry0 + 20);
    }
  }

  if (
    shnum <= 0 ||
    shentsize <= 0 ||
    shoff + shnum * shentsize > buffer.length
  ) {
    return [];
  }

  let shstrTabOff = 0;
  let shstrTabSize = 0;
  if (shstrndx > 0 && shstrndx < shnum) {
    const strHdrOff = shoff + shstrndx * shentsize;
    if (is64) {
      shstrTabOff = readU64(strHdrOff + 24);
      shstrTabSize = readU64(strHdrOff + 32);
    } else {
      shstrTabOff = readU32(strHdrOff + 16);
      shstrTabSize = readU32(strHdrOff + 20);
    }
  }

  const sections = [];
  for (let i = 0; i < shnum; i++) {
    const entryOff = shoff + i * shentsize;
    const nameOff = readU32(entryOff);
    let fileOffset = 0;
    let fileSize = 0;
    let virtualAddress = 0;
    let shType = 0;

    if (is64) {
      shType = readU32(entryOff + 4);
      virtualAddress = readU64(entryOff + 16);
      fileOffset = readU64(entryOff + 24);
      fileSize = readU64(entryOff + 32);
    } else {
      shType = readU32(entryOff + 4);
      virtualAddress = readU32(entryOff + 12);
      fileOffset = readU32(entryOff + 16);
      fileSize = readU32(entryOff + 20);
    }

    if (fileSize <= 0 || shType === 8 /* SHT_NOBITS occupies no file bytes */)
      continue;

    let name = "";
    if (
      shstrTabOff > 0 &&
      shstrTabSize > 0 &&
      nameOff < shstrTabSize &&
      shstrTabOff + nameOff < buffer.length
    ) {
      const start = shstrTabOff + nameOff;
      let end = start;
      const maxEnd = Math.min(
        start + 128,
        shstrTabOff + shstrTabSize,
        buffer.length,
      );
      while (end < maxEnd && buffer[end] !== 0) {
        end++;
      }
      name = buffer.toString("utf8", start, end);
    }
    if (!name) {
      name = `sec_${i}`;
    }

    sections.push({
      name,
      fileOffset,
      fileSize,
      virtualAddress: virtualAddress > 0 ? virtualAddress : null,
    });
  }

  return sections;
}

export function parsePeSections(buffer) {
  if (!buffer || buffer.length <= 0x40 || buffer.readUInt16LE(0) !== 0x5a4d) {
    return [];
  }
  try {
    const peOff = buffer.readUInt32LE(0x3c);
    if (
      peOff + 24 > buffer.length ||
      buffer.toString("utf8", peOff, peOff + 4) !== "PE\0\0"
    ) {
      return [];
    }
    const numSec = buffer.readUInt16LE(peOff + 6);
    const optHdrSize = buffer.readUInt16LE(peOff + 20);
    const opt = peOff + 24;
    let imageBase = 0;
    if (opt + 32 <= buffer.length) {
      const magic = buffer.readUInt16LE(opt);
      imageBase =
        magic === 0x20b
          ? Number(buffer.readBigUInt64LE(opt + 24))
          : buffer.readUInt32LE(opt + 28);
    }
    let secOff = opt + optHdrSize;
    const sections = [];
    for (let i = 0; i < numSec && secOff + 40 <= buffer.length; i++) {
      const name = buffer
        .toString("utf8", secOff, secOff + 8)
        .replace(/\0+$/, "");
      const rva = buffer.readUInt32LE(secOff + 12);
      const fileSize = buffer.readUInt32LE(secOff + 16);
      const fileOffset = buffer.readUInt32LE(secOff + 20);
      if (fileSize > 0)
        sections.push({
          name,
          fileOffset,
          fileSize,
          virtualAddress: imageBase + rva,
        });
      secOff += 40;
    }
    return sections;
  } catch {
    return [];
  }
}

export function detectBinaryFormat(buffer, filePath = "") {
  const ext = (filePath.toLowerCase().split(".").pop() || "").trim();
  let isDll = ext === "dll" || ext === "so" || ext === "dylib";
  let format = "unknown";
  let bits = null;

  if (buffer && buffer.length >= 0x40 && buffer.readUInt16LE(0) === 0x5a4d) {
    try {
      const peOff = buffer.readUInt32LE(0x3c);
      if (
        peOff + 24 <= buffer.length &&
        buffer.toString("utf8", peOff, peOff + 4) === "PE\0\0"
      ) {
        format = "pe";
        if (peOff + 26 <= buffer.length) {
          bits = buffer.readUInt16LE(peOff + 24) === 0x20b ? 64 : 32;
        }
        const characteristics = buffer.readUInt16LE(peOff + 22);
        if ((characteristics & 0x2000) !== 0) {
          isDll = true;
        }
      }
    } catch {}
  } else if (
    buffer &&
    buffer.length >= 0x34 &&
    buffer[0] === 0x7f &&
    buffer[1] === 0x45 &&
    buffer[2] === 0x4c &&
    buffer[3] === 0x46
  ) {
    format = "elf";
    bits = buffer[4] === 2 ? 64 : 32;
    try {
      const isLE = buffer[5] === 1;
      const readU16 = (off) =>
        isLE ? buffer.readUInt16LE(off) : buffer.readUInt16BE(off);
      const e_type = readU16(0x10);
      if (e_type === 3 && ext === "so") {
        isDll = true;
      }
    } catch {}
  }

  return { format, isDll, bits };
}

export function parseSections(stdout, buffer) {
  if (stdout) {
    try {
      const j = JSON.parse(stdout);
      const secs = j?.sections ?? j?.normalized_result?.sections ?? [];
      const res = secs
        .map((s) => ({
          name: String(s.name ?? s.sectionName ?? "?"),
          fileOffset: Number(s.fileOffset ?? s.offset ?? s.file_offset ?? 0),
          fileSize: Number(s.fileSize ?? s.size ?? s.file_size ?? 0),
          virtualAddress:
            (s.virtualAddress ?? s.address ?? s.vaddr ?? null)
              ? Number(s.virtualAddress ?? s.address ?? s.vaddr)
              : null,
        }))
        .filter((s) => s.fileSize > 0);
      if (res.length > 0) return res;
    } catch {}
  }

  if (buffer && buffer.length > 0) {
    if (buffer.length > 0x40 && buffer.readUInt16LE(0) === 0x5a4d) {
      const peSecs = parsePeSections(buffer);
      if (peSecs.length > 0) return peSecs;
    }
    if (
      buffer.length >= 0x34 &&
      buffer[0] === 0x7f &&
      buffer[1] === 0x45 &&
      buffer[2] === 0x4c &&
      buffer[3] === 0x46
    ) {
      const elfSecs = parseElfSections(buffer);
      if (elfSecs.length > 0) return elfSecs;
    }
  }

  return [];
}
