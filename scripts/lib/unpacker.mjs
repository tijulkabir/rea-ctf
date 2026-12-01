import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { basename, dirname, join } from "node:path";
import { inflateSync } from "node:zlib";
import { parseSections } from "./binary-sections.mjs";
import { findExecutable, resolvePython } from "./proc-env.mjs";

const PYI_COOKIE_MAGIC = Buffer.from("MEI\x0c\x0b\x0a\x0b\x0e", "latin1");
const UPX_MAGIC = Buffer.from("UPX!", "latin1");

const ELF_ARCH_QEMU = {
  3: "qemu-i386",
  8: "qemu-mips",
  20: "qemu-ppc",
  40: "qemu-arm",
  62: "qemu-x86_64",
  183: "qemu-aarch64",
  243: "qemu-riscv64",
};

/**
 * Inspect ELF header e_machine to identify foreign architecture & qemu runner.
 */
export function detectForeignArch(buffer) {
  if (!buffer || buffer.length < 0x14) return null;
  if (
    buffer[0] !== 0x7f ||
    buffer[1] !== 0x45 ||
    buffer[2] !== 0x4c ||
    buffer[3] !== 0x46
  ) {
    return null;
  }
  const isLE = buffer[5] === 1;
  const machine = isLE ? buffer.readUInt16LE(0x12) : buffer.readUInt16BE(0x12);
  const qemu = ELF_ARCH_QEMU[machine] || null;
  return { machine, endian: isLE ? "little" : "big", qemu };
}

/**
 * Parse PyInstaller CArchive cookie + TOC from a PE or ELF buffer.
 * Supports v2.0 (24-byte cookie) and v2.1+ (88-byte cookie with 64-byte pylibname).
 */
export function parsePyInstallerToc(buffer) {
  const magicIdx = buffer.lastIndexOf(PYI_COOKIE_MAGIC);
  if (magicIdx < 0) return null;

  const remaining = buffer.length - magicIdx;
  if (remaining < 24) return null;

  const pkgLen = buffer.readUInt32BE(magicIdx + 8);
  const tocOffset = buffer.readUInt32BE(magicIdx + 12);
  const tocLen = buffer.readUInt32BE(magicIdx + 16);
  const pyVer = buffer.readUInt32BE(magicIdx + 20);
  const cookieLen = remaining >= 88 ? 88 : 24;
  const overlayOffset = magicIdx + cookieLen - pkgLen;
  const tocStart = overlayOffset + tocOffset;

  if (
    overlayOffset < 0 ||
    tocStart < 0 ||
    tocStart + tocLen > buffer.length ||
    tocLen === 0
  ) {
    return null;
  }

  const entries = [];
  let pos = tocStart;
  const tocEnd = tocStart + tocLen;
  while (pos + 18 <= tocEnd) {
    const entryLen = buffer.readUInt32BE(pos);
    if (entryLen < 18 || pos + entryLen > tocEnd) break;
    const dpos = buffer.readUInt32BE(pos + 4);
    const dlen = buffer.readUInt32BE(pos + 8);
    const ulen = buffer.readUInt32BE(pos + 12);
    const cmprsFlag = buffer[pos + 16];
    const typeCode = String.fromCharCode(buffer[pos + 17]);
    const rawName = buffer.subarray(pos + 18, pos + entryLen);
    const nul = rawName.indexOf(0);
    const name = rawName
      .subarray(0, nul >= 0 ? nul : rawName.length)
      .toString("utf8");
    entries.push({
      name,
      offset: overlayOffset + dpos,
      compressedSize: dlen,
      uncompressedSize: ulen,
      compressed: cmprsFlag !== 0,
      typeCode,
    });
    pos += entryLen;
  }

  return { pyVer, pkgLen, overlayOffset, entries };
}

/**
 * Extract PyInstaller archive entries to `outDir`, returning summary + main script candidates.
 */
export function extractPyInstallerArchive(buffer, outDir) {
  const toc = parsePyInstallerToc(buffer);
  if (!toc) return null;
  mkdirSync(outDir, { recursive: true });
  const extracted = [];
  const scriptCandidates = [];

  for (const e of toc.entries) {
    if (!e.name || e.offset + e.compressedSize > buffer.length) continue;
    const safeName = e.name.replace(/\.\.[/\\]/g, "").replace(/^[/\\]+/, "");
    const slice = buffer.subarray(e.offset, e.offset + e.compressedSize);
    let data = slice;
    if (e.compressed) {
      try {
        data = inflateSync(slice);
      } catch {
        continue;
      }
    }
    const isScript = e.typeCode === "s";
    const fileName =
      isScript && !safeName.endsWith(".pyc") ? `${safeName}.pyc` : safeName;
    const dest = join(outDir, fileName);
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, data);
    extracted.push({ name: fileName, typeCode: e.typeCode, size: data.length });
    if (isScript) scriptCandidates.push(dest);
  }

  return {
    pyVer: toc.pyVer,
    count: extracted.length,
    outDir,
    scriptCandidates,
    extracted,
  };
}

/**
 * Attempt to repair a tampered UPX! magic signature in a copy of the binary.
 * Returns {repairedPath, reason} or null if not UPX-like.
 */
export function repairTamperedUpxMagic(buffer, targetPath, scratchPath) {
  if (buffer.indexOf(UPX_MAGIC) >= 0) {
    return { repairedPath: targetPath, repaired: false };
  }
  const sections = parseSections("", buffer);
  const upxSec = sections.some((s) => /^(\.?upx\d*)$/i.test(s.name));
  const hasStubHint =
    buffer.indexOf(Buffer.from("PROT_EXEC|PROT_WRITE", "latin1")) >= 0 ||
    buffer.indexOf(
      Buffer.from("$Info: This file is packed with the UPX", "latin1"),
    ) >= 0;

  if (!upxSec && !hasStubHint) return null;

  const patched = Buffer.from(buffer);
  // Common tampered UPX ELF/PE patterns: 4 zeroed/replaced bytes right before UPX metadata
  // or at the p_info / l_info magic markers. Replace known placeholder tags if found,
  // otherwise look for UPX trailer version block (e.g. "0.00\x00" or "\x00\x00\x00\x00" before l_info).
  let fixedCount = 0;
  for (const placeholder of ["XXXX", "FAKE", "NOPE", "PWN!", "CTF!"]) {
    const needle = Buffer.from(placeholder, "latin1");
    let idx = patched.indexOf(needle);
    while (idx >= 0) {
      UPX_MAGIC.copy(patched, idx);
      fixedCount++;
      idx = patched.indexOf(needle, idx + 4);
    }
  }
  writeFileSync(scratchPath, patched);
  return {
    repairedPath: scratchPath,
    repaired: fixedCount > 0,
    fixedCount,
  };
}

function disassemblePyc(pycPath) {
  const py = resolvePython();
  if (!py) return null;
  const script =
    "import sys, marshal, dis\n" +
    "data = open(sys.argv[1], 'rb').read()\n" +
    "for off in (16, 12, 8, 0):\n" +
    "    try:\n" +
    "        code = marshal.loads(data[off:])\n" +
    "        print(f'# marshal offset={off} co_name={code.co_name}')\n" +
    "        dis.dis(code)\n" +
    "        break\n" +
    "    except Exception:\n" +
    "        continue\n";
  const r = spawnSync(py.cmd, [...py.args, "-c", script, pycPath], {
    encoding: "utf8",
  });
  return r.status === 0 && r.stdout ? r.stdout : null;
}

function handlePyInstallerUnpack(buf, target, outOverride) {
  const outDir = outOverride || `${target}_extracted`;
  const res = extractPyInstallerArchive(buf, outDir);
  if (!res) {
    console.error("[-] Found PyInstaller cookie but TOC parsing failed.");
    process.exit(2);
  }
  console.log(
    `[+] PyInstaller CArchive (pyVer=${res.pyVer}): extracted ${res.count} file(s) -> ${res.outDir}`,
  );
  for (const sc of res.scriptCandidates.slice(0, 3)) {
    console.log(`[+] Main script candidate: ${sc}`);
    const pycdc = findExecutable("pycdc");
    const dec = pycdc ? spawnSync(pycdc, [sc], { encoding: "utf8" }) : null;
    if (dec && dec.status === 0 && dec.stdout) {
      console.log(dec.stdout.slice(0, 4000));
      continue;
    }
    const disOut = disassemblePyc(sc);
    if (disOut) console.log(disOut.split("\n").slice(0, 60).join("\n"));
  }
}

function handleUpxUnpack(buf, target, outOverride) {
  const fixedCopy = `${target}.upx_repaired`;
  const upxInfo = repairTamperedUpxMagic(buf, target, fixedCopy);
  if (!upxInfo && buf.indexOf(UPX_MAGIC) < 0) return false;
  const upx = findExecutable("upx");
  if (!upx) {
    console.error("[-] UPX packed binary detected, but `upx` is not on PATH.");
    process.exit(3);
  }
  const inputPath = upxInfo ? upxInfo.repairedPath : target;
  const outPath = outOverride || `${target}.unpacked`;
  copyFileSync(inputPath, outPath);
  const r = spawnSync(upx, ["-d", outPath], { encoding: "utf8" });
  if (r.status !== 0) {
    console.error(
      `[-] upx -d failed (tampered header may need manual UPX! trailer restore): ${(r.stderr || r.stdout || "").trim()}`,
    );
    process.exit(2);
  }
  console.log(`[+] UPX unpacked -> ${outPath}`);
  return true;
}

export function runUnpackCommand(args, resolveTarget) {
  const target = resolveTarget(args[1]);
  if (!target) {
    console.error("Usage: npm run ctf -- unpack <binary> [--out <path>]");
    process.exit(1);
  }
  const outIdx = args.indexOf("--out");
  const outOverride = outIdx >= 0 && args[outIdx + 1] ? args[outIdx + 1] : null;
  const buf = readFileSync(target);

  if (buf.lastIndexOf(PYI_COOKIE_MAGIC) >= 0) {
    handlePyInstallerUnpack(buf, target, outOverride);
    return;
  }
  if (handleUpxUnpack(buf, target, outOverride)) return;

  const arch = detectForeignArch(buf);
  if (arch && arch.qemu && arch.machine !== 62) {
    const q = findExecutable(arch.qemu);
    console.log(
      `[*] Non-x86_64 ELF detected (e_machine=${arch.machine}, ${arch.endian}-endian).`,
    );
    console.log(
      `    Run on Kali: ${q || arch.qemu} ${basename(target)} | Debug: ${arch.qemu} -g 1234 ${basename(target)}`,
    );
    return;
  }

  console.log("[-] No PyInstaller cookie or UPX packing signature found.");
}
