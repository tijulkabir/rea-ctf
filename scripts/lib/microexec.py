#!/usr/bin/env python3
"""REA // CTF Micro-Execution Slice Runner (Phase 9.2, Unicorn).

Emulates a code slice (a basic-block loop or a whole function) as a black-box
oracle when static AST extraction meets non-linear transforms (rotates,
multiplies, table lookups, chained state). Modes:

  run       execute once on --input / --input-str, print the output buffer
  probe     measure which output bytes each input byte influences
  invert    recover the input that produces --target:
              separable  -> per-position 256-entry tables, exact preimages
              causal     -> prefix-ordered depth-first search with backtracking
              diffusing  -> refuse (exit 3) and recommend concolic/angr

Images: PE (sections at ImageBase+RVA), ELF (PT_LOAD), or raw code via
--code HEX / --raw FILE with --arch and --base. Every run restores memory via
a write undo-log, so slices that mutate globals stay deterministic.
"""
import argparse
import json
import struct
import sys
import time

from unicorn import (
    UC_ARCH_ARM,
    UC_ARCH_ARM64,
    UC_ARCH_X86,
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ_UNMAPPED,
    UC_HOOK_MEM_FETCH_UNMAPPED,
    UC_HOOK_MEM_WRITE,
    UC_HOOK_MEM_WRITE_UNMAPPED,
    UC_MEM_FETCH_UNMAPPED,
    UC_MEM_READ_UNMAPPED,
    UC_MEM_WRITE_UNMAPPED,
    UC_MODE_32,
    UC_MODE_64,
    UC_MODE_ARM,
    UC_PROT_ALL,
    Uc,
    UcError,
    arm64_const,
    arm_const,
    x86_const,
)

PAGE = 0x1000
INPUT_BASE = 0x0D000000
OUTPUT_BASE = 0x0D800000
STACK_BASE = 0x0E000000
STACK_SIZE = 0x00100000
SENTINEL = 0x0EF00000
SCRATCH = 0x00100000

ARCHES = {
    "x86_64": dict(arch=UC_ARCH_X86, mode=UC_MODE_64, const=x86_const, prefix="UC_X86_REG_", sp="rsp", pc="rip", ret="rax", lr=None, word=8),
    "x86": dict(arch=UC_ARCH_X86, mode=UC_MODE_32, const=x86_const, prefix="UC_X86_REG_", sp="esp", pc="eip", ret="eax", lr=None, word=4),
    "arm64": dict(arch=UC_ARCH_ARM64, mode=UC_MODE_ARM, const=arm64_const, prefix="UC_ARM64_REG_", sp="sp", pc="pc", ret="x0", lr="x30", word=8),
    "arm": dict(arch=UC_ARCH_ARM, mode=UC_MODE_ARM, const=arm_const, prefix="UC_ARM_REG_", sp="sp", pc="pc", ret="r0", lr="lr", word=4),
}


def num(v):
    return int(str(v), 0)


def page_down(x):
    return x & ~(PAGE - 1)


def page_up(x):
    return (x + PAGE - 1) & ~(PAGE - 1)


class LoadError(Exception):
    pass


def load_pe(data):
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise LoadError("MZ header without PE signature")
    machine, nsec = struct.unpack_from("<HH", data, pe + 4)
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    image_base = struct.unpack_from("<Q", data, opt + 24)[0] if magic == 0x20B else struct.unpack_from("<I", data, opt + 28)[0]
    hdr_size = struct.unpack_from("<I", data, opt + 60)[0]
    arch = {0x8664: "x86_64", 0x14C: "x86", 0xAA64: "arm64", 0x1C0: "arm", 0x1C4: "arm"}.get(machine)
    if arch is None:
        raise LoadError(f"unsupported PE machine 0x{machine:x}")
    segs = [(image_base, data[:hdr_size], max(hdr_size, 1))]
    sec = opt + opt_size
    for _ in range(nsec):
        vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", data, sec + 8)
        span = max(vsize, rawsize)
        body = data[rawptr:rawptr + min(rawsize, span)] if rawsize else b""
        if span:
            segs.append((image_base + va, body, span))
        sec += 40
    return arch, segs, image_base


def load_elf(data, rebase):
    if data[5] != 1:
        raise LoadError("big-endian ELF is not supported by this runner")
    is64 = data[4] == 2
    e_type, machine = struct.unpack_from("<HH", data, 0x10)
    if is64:
        phoff = struct.unpack_from("<Q", data, 0x20)[0]
        phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
    else:
        phoff = struct.unpack_from("<I", data, 0x1C)[0]
        phentsize, phnum = struct.unpack_from("<HH", data, 0x2A)
    arch = {62: "x86_64", 3: "x86", 183: "arm64", 40: "arm"}.get(machine)
    if arch is None:
        raise LoadError(f"unsupported ELF e_machine {machine}")
    segs = []
    for i in range(phnum):
        o = phoff + i * phentsize
        if is64:
            p_type, _flags, p_off, p_vaddr, _pa, p_filesz, p_memsz = struct.unpack_from("<IIQQQQQ", data, o)
        else:
            p_type, p_off, p_vaddr, _pa, p_filesz, p_memsz = struct.unpack_from("<IIIIII", data, o)
        if p_type == 1 and p_memsz:
            segs.append((rebase + p_vaddr, data[p_off:p_off + p_filesz], p_memsz))
    note = None
    if e_type == 3 and rebase == 0:
        note = "ET_DYN image mapped at link addresses (base 0); pass --rebase 0x100000 to match Ghidra's default PIE base"
    return arch, segs, rebase, note


class Slice:
    def __init__(self, a):
        self.a = a
        self.note = None
        if a.code:
            if not a.arch:
                raise LoadError("--code requires --arch")
            self.arch = a.arch
            self.segs = [(num(a.base), bytes.fromhex(a.code.replace(" ", "")), None)]
        elif a.raw:
            if not a.arch:
                raise LoadError("--raw requires --arch")
            with open(a.image, "rb") as f:
                self.segs = [(num(a.base), f.read(), None)]
            self.arch = a.arch
        else:
            if not a.image:
                raise LoadError("provide a binary, --raw FILE, or --code HEX")
            with open(a.image, "rb") as f:
                data = f.read()
            if data[:2] == b"MZ":
                self.arch, self.segs, _ = load_pe(data)
            elif data[:4] == b"\x7fELF":
                self.arch, self.segs, _, self.note = load_elf(data, num(a.rebase))
            else:
                raise LoadError("unrecognised image format; use --raw with --arch/--base")
            if a.arch and a.arch != self.arch:
                raise LoadError(f"--arch {a.arch} conflicts with image architecture {self.arch}")
        self.cfg = ARCHES[self.arch]
        self.uc = Uc(self.cfg["arch"], self.cfg["mode"])
        self.mapped = []
        self.undo = []
        self.fault = None
        self.stubs = {}
        self._map_image()
        self._map_region(STACK_BASE, STACK_SIZE)
        self._map_region(SENTINEL, PAGE)
        self.uc.mem_write(SENTINEL, self._nop_page())
        self.in_len = a.input_len
        self.out_len = a.output_len or a.input_len
        self.in_addr = num(a.input_addr) if a.input_addr else INPUT_BASE
        self.out_addr = num(a.output_addr) if a.output_addr else (OUTPUT_BASE if a.output_reg else self.in_addr)
        self._ensure_mapped(self.in_addr, self.in_len + PAGE)
        self._ensure_mapped(self.out_addr, self.out_len + PAGE)
        for spec in a.mem:
            addr, hexdata = spec.split("=", 1)
            blob = bytes.fromhex(hexdata)
            self._ensure_mapped(num(addr), len(blob))
            self.uc.mem_write(num(addr), blob)
        for spec in a.stub:
            addr, ret = spec.split("=", 1)
            self.stubs[num(addr)] = num(ret)
        self.start = num(a.start)
        self.until = num(a.until) if a.until else SENTINEL
        self._install_hooks()
        self.base_ctx = self.uc.context_save()
        self.runs = 0
        self.deadline = time.monotonic() + a.deadline_s

    def _nop_page(self):
        if self.arch in ("x86_64", "x86"):
            return b"\x90" * PAGE
        if self.arch == "arm64":
            return b"\x1f\x20\x03\xd5" * (PAGE // 4)
        return b"\x00\xf0\x20\xe3" * (PAGE // 4)

    def _is_mapped(self, addr):
        return any(lo <= addr < hi for lo, hi in self.mapped)

    def _map_region(self, addr, size):
        lo, hi = page_down(addr), page_up(addr + size)
        cur = lo
        while cur < hi:
            if self._is_mapped(cur):
                cur += PAGE
                continue
            run_end = cur
            while run_end < hi and not self._is_mapped(run_end):
                run_end += PAGE
            self.uc.mem_map(cur, run_end - cur, UC_PROT_ALL)
            self.mapped.append((cur, run_end))
            cur = run_end

    def _ensure_mapped(self, addr, size):
        self._map_region(addr, max(size, 1))

    def _map_image(self):
        for base, body, span in self.segs:
            self._map_region(base, max(span or len(body), len(body), 1))
            if body:
                self.uc.mem_write(base, bytes(body))

    def reg(self, name):
        key = self.cfg["prefix"] + name.upper()
        if not hasattr(self.cfg["const"], key):
            raise LoadError(f"unknown register '{name}' for {self.arch}")
        return getattr(self.cfg["const"], key)

    def _install_hooks(self):
        def on_write(uc, _access, address, size, _value, _ud):
            try:
                self.undo.append((address, bytes(uc.mem_read(address, size))))
            except UcError:
                pass
            return True

        def on_unmapped(uc, access, address, size, _value, _ud):
            pc = uc.reg_read(self.reg(self.cfg["pc"]))
            if self.a.map_on_fault:
                self._map_region(address, size)
                return True
            kind = {UC_MEM_READ_UNMAPPED: "read", UC_MEM_WRITE_UNMAPPED: "write", UC_MEM_FETCH_UNMAPPED: "fetch"}.get(access, "access")
            self.fault = f"unmapped memory {kind} at 0x{address:x} (size {size}) from pc=0x{pc:x}"
            return False

        def on_code(uc, address, _size, _ud):
            if address in self.stubs:
                uc.reg_write(self.reg(self.cfg["ret"]), self.stubs[address])
                if self.cfg["lr"]:
                    uc.reg_write(self.reg(self.cfg["pc"]), uc.reg_read(self.reg(self.cfg["lr"])))
                else:
                    sp = uc.reg_read(self.reg(self.cfg["sp"]))
                    w = self.cfg["word"]
                    ret = int.from_bytes(uc.mem_read(sp, w), "little")
                    uc.reg_write(self.reg(self.cfg["sp"]), sp + w)
                    uc.reg_write(self.reg(self.cfg["pc"]), ret)

        self.uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
        self.uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED, on_unmapped)
        if self.stubs:
            self.uc.hook_add(UC_HOOK_CODE, on_code)

    def _restore(self):
        for addr, old in reversed(self.undo):
            self.uc.mem_write(addr, old)
        self.undo.clear()

    def run(self, data):
        """Execute the slice on `data`; returns output bytes. Raises RuntimeError on fault."""
        if time.monotonic() > self.deadline:
            raise RuntimeError(f"job deadline of {self.a.deadline_s}s exceeded after {self.runs} run(s)")
        self.runs += 1
        uc = self.uc
        uc.context_restore(self.base_ctx)
        uc.mem_write(self.in_addr, bytes(data))
        if self.out_addr != self.in_addr:
            uc.mem_write(self.out_addr, b"\0" * self.out_len)
        self.undo.clear()
        sp = STACK_BASE + STACK_SIZE - 0x1000
        w = self.cfg["word"]
        if self.cfg["lr"]:
            uc.reg_write(self.reg(self.cfg["lr"]), SENTINEL)
        else:
            sp -= w
            uc.mem_write(sp, SENTINEL.to_bytes(w, "little"))
        uc.reg_write(self.reg(self.cfg["sp"]), sp)
        if self.a.input_reg:
            uc.reg_write(self.reg(self.a.input_reg), self.in_addr)
        if self.a.output_reg:
            uc.reg_write(self.reg(self.a.output_reg), self.out_addr)
        if self.a.len_reg:
            uc.reg_write(self.reg(self.a.len_reg), self.in_len)
        for spec in self.a.reg:
            name, val = spec.split("=", 1)
            uc.reg_write(self.reg(name), num(val))
        self.fault = None
        try:
            uc.emu_start(self.start, self.until, timeout=self.a.timeout_ms * 1000, count=self.a.max_insns)
            pc = uc.reg_read(self.reg(self.cfg["pc"]))
            if pc != self.until:
                raise RuntimeError(f"slice did not reach stop address 0x{self.until:x} (pc=0x{pc:x}; instruction/time budget exhausted)")
            return bytes(uc.mem_read(self.out_addr, self.out_len))
        except UcError as e:
            raise RuntimeError(self.fault or f"emulation error: {e}")
        finally:
            self._restore()


def printable_first(cands):
    return sorted(cands, key=lambda v: (not (0x20 <= v <= 0x7E), v))


def probe(sl, baseline):
    """deps[i] = set of output positions that change when input byte i changes."""
    ref = sl.run(baseline)
    deps = []
    for i in range(sl.in_len):
        hit = set()
        for flip in (0x01, 0x80, 0x5A, 0xFF):
            t = bytearray(baseline)
            t[i] ^= flip
            o = sl.run(t)
            hit.update(j for j in range(sl.out_len) if o[j] != ref[j])
        deps.append(hit)
    if all(d <= {i} for i, d in enumerate(deps)):
        cls = "separable"
    elif all(all(j >= i for j in d) for i, d in enumerate(deps)):
        cls = "causal"
    else:
        cls = "diffusing"
    return cls, deps


def invert_separable(sl, target, baseline):
    solution = bytearray(baseline)
    ambiguous = {}
    for i in range(min(sl.in_len, len(target))):
        cands = []
        for v in range(256):
            t = bytearray(baseline)
            t[i] = v
            if sl.run(t)[i] == target[i]:
                cands.append(v)
        if not cands:
            return None, {"unsat_position": i}
        cands = printable_first(cands)
        solution[i] = cands[0]
        if len(cands) > 1:
            ambiguous[i] = len(cands)
    return bytes(solution), {"ambiguous_positions": ambiguous}


def invert_causal(sl, target, baseline, max_runs):
    n = min(sl.in_len, len(target))
    buf = bytearray(baseline)
    runs = [0]

    def candidates(i):
        out = []
        for v in printable_first(range(256)):
            if runs[0] >= max_runs:
                break
            buf[i] = v
            runs[0] += 1
            if sl.run(buf)[i] == target[i]:
                out.append(v)
        return out

    def dfs(i):
        if i == n:
            return True
        for v in candidates(i):
            buf[i] = v
            if dfs(i + 1):
                return True
        buf[i] = baseline[i]
        return False

    ok = dfs(0)
    return (bytes(buf) if ok else None), {"runs": runs[0], "budget_exhausted": runs[0] >= max_runs}


def main():
    ap = argparse.ArgumentParser("microexec", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image", nargs="?", help="PE/ELF image, or raw blob with --raw")
    ap.add_argument("--code", help="inline hex machine code (no image file)")
    ap.add_argument("--raw", action="store_true", help="treat target as a raw code blob")
    ap.add_argument("--arch", choices=sorted(ARCHES), help="required for --code/--raw")
    ap.add_argument("--base", default="0x10000", help="load address for --code/--raw")
    ap.add_argument("--rebase", default="0", help="added to ELF segment addresses (PIE)")
    ap.add_argument("--start", required=True, help="slice entry address")
    ap.add_argument("--until", help="stop address; omitted = run as a function until it returns")
    ap.add_argument("--mode", choices=["run", "probe", "invert"], default="run")
    ap.add_argument("--input", help="input bytes as hex")
    ap.add_argument("--input-str", help="input bytes as latin-1 text")
    ap.add_argument("--input-len", type=int, default=0)
    ap.add_argument("--output-len", type=int, default=0)
    ap.add_argument("--input-addr", help="write input here instead of the scratch buffer")
    ap.add_argument("--output-addr", help="read output from here (default: output buffer or in-place)")
    ap.add_argument("--input-reg", help="register receiving the input pointer (e.g. rdi, rcx, x0)")
    ap.add_argument("--output-reg", help="register receiving a separate output pointer")
    ap.add_argument("--len-reg", help="register receiving the input length")
    ap.add_argument("--reg", action="append", default=[], help="NAME=VALUE initial register (repeatable)")
    ap.add_argument("--mem", action="append", default=[], help="ADDR=HEX initial memory (repeatable)")
    ap.add_argument("--stub", action="append", default=[], help="ADDR=RET: return RET immediately when ADDR executes")
    ap.add_argument("--target", help="expected output (hex) for --mode invert")
    ap.add_argument("--baseline", default="41", help="filler byte (hex) for untouched positions")
    ap.add_argument("--max-insns", type=int, default=2_000_000)
    ap.add_argument("--timeout-ms", type=int, default=0,
                    help="per-run wall clock; 0 = rely on --max-insns (Unicorn's timer thread costs ~15ms/run on Windows)")
    ap.add_argument("--deadline-s", type=float, default=300.0, help="wall-clock budget for the whole job")
    ap.add_argument("--max-runs", type=int, default=400_000)
    ap.add_argument("--map-on-fault", action="store_true", help="map zero pages on unmapped access instead of stopping")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    data = None
    if a.input:
        data = bytes.fromhex(a.input.replace(" ", ""))
    elif a.input_str is not None:
        data = a.input_str.encode("latin-1")
    target = bytes.fromhex(a.target.replace(" ", "")) if a.target else None
    if not a.input_len:
        a.input_len = len(data) if data else (len(target) if target else 0)
    if a.input_len <= 0:
        print("[-] input length unknown: pass --input/--input-str, --target, or --input-len", file=sys.stderr)
        return 1
    if a.mode == "invert" and not target:
        print("[-] --mode invert requires --target HEX", file=sys.stderr)
        return 1

    try:
        sl = Slice(a)
    except (LoadError, OSError, ValueError, UcError) as e:
        print(f"[-] setup failed: {e}", file=sys.stderr)
        return 1
    if sl.note:
        print(f"[*] {sl.note}", file=sys.stderr)

    baseline = bytes([int(a.baseline, 16)]) * a.input_len
    if data is not None:
        data = (data + baseline)[: a.input_len]
    report = {"arch": sl.arch, "start": hex(sl.start), "until": hex(sl.until) if a.until else "return", "mode": a.mode}
    code = 0
    try:
        if a.mode == "run":
            out = sl.run(data if data is not None else baseline)
            report["output_hex"] = out.hex()
            report["output_text"] = out.decode("latin-1")
        elif a.mode == "probe":
            cls, deps = probe(sl, data if data is not None else baseline)
            report["class"] = cls
            report["dependencies"] = {str(i): sorted(d) for i, d in enumerate(deps)}
        else:
            cls, deps = probe(sl, baseline)
            report["class"] = cls
            if cls == "separable":
                sol, meta = invert_separable(sl, target, baseline)
            elif cls == "causal":
                sol, meta = invert_causal(sl, target, baseline, a.max_runs)
            else:
                sol, meta = None, {"reason": "output bytes depend on later input bytes (diffusion); use 'concolic' or 'emulate' (angr)"}
                code = 3
            report.update(meta)
            if sol is not None:
                check = sl.run(sol)
                report["verified"] = check[: len(target)] == target[: len(check)]
                report["solution_hex"] = sol.hex()
                report["solution_text"] = sol.decode("latin-1")
            elif code == 0:
                code = 2
    except RuntimeError as e:
        report["fault"] = str(e)
        code = 4

    if a.json:
        print(json.dumps(report))
    else:
        print(f"==== MICRO-EXEC [{sl.arch}] {report['start']} -> {report['until']} ({a.mode}) ====")
        for k, v in report.items():
            if k in ("arch", "start", "until", "mode"):
                continue
            if k == "dependencies":
                for i, d in v.items():
                    print(f"  in[{i}] -> out{d}")
                continue
            print(f"  {k:16}: {v}")
    return code


if __name__ == "__main__":
    sys.exit(main())
