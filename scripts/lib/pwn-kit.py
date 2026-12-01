#!/usr/bin/env python3
"""REA // CTF pwn diagnostics & binary mitigation/layout inspection kit."""
import argparse
import json
import re
import shutil
import subprocess
import sys
from pwn import ELF, ROP, cyclic, cyclic_find, context


def checksec_pe(binary_path):
    import pefile
    pe = pefile.PE(binary_path)
    is_64 = pe.OPTIONAL_HEADER.Magic == 0x20B
    arch_map = {0x8664: "amd64", 0x14C: "i386", 0xAA64: "aarch64", 0x1C0: "arm"}
    arch = arch_map.get(pe.FILE_HEADER.Machine, "unknown")
    nx = bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0100)
    pie = bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0040)
    canary = hasattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG") and bool(
        getattr(pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct, "SecurityCookie", 0)
    )
    return {
        "arch": arch,
        "bits": 64 if is_64 else 32,
        "endian": "little",
        "NX": nx,
        "PIE": pie,
        "RELRO": "Full",
        "Canary": canary,
        "Fortify": False,
    }


def is_pe_file(binary_path):
    with open(binary_path, "rb") as f:
        return f.read(2) == b"MZ"


def get_binary_props(binary_path):
    if is_pe_file(binary_path):
        return checksec_pe(binary_path)
    e = ELF(binary_path, checksec=False)
    return {
        "arch": e.arch,
        "bits": e.bits,
        "endian": e.endian,
        "NX": e.nx,
        "PIE": e.pie,
        "RELRO": e.relro,
        "Canary": e.canary,
        "Fortify": e.fortify,
    }


def cmd_checksec(a):
    try:
        props = get_binary_props(a.binary)
    except Exception as ex:
        print(f"[-] Cannot inspect binary: {ex}", file=sys.stderr)
        return 1

    if getattr(a, "json", False):
        print(json.dumps(props, indent=2))
        return 0

    print("==== checksec:", a.binary, "====")
    for k, v in props.items():
        print(f"  {k:8}: {v}")
    if not props.get("NX"):
        print("  [!] Mitigation gap: NX disabled (executable stack/data)")
    if not props.get("PIE"):
        print("  [!] Mitigation gap: PIE disabled (fixed base addresses)")
    if not props.get("Canary"):
        print("  [!] Mitigation gap: Stack canary disabled")
    if props.get("RELRO") != "Full":
        print(f"  [!] Mitigation gap: RELRO is {props.get('RELRO')} (GOT writable)")
    return 0


def cmd_cyclic(a):
    context.arch = a.arch
    if a.find is not None:
        val = int(a.find, 16) if a.find.lower().startswith("0x") else int(a.find)
        off = cyclic_find(val, n=a.n)
        print(f"[+] offset of 0x{val:x} in cyclic pattern: {off}")
    else:
        sys.stdout.buffer.write(cyclic(a.length, n=a.n))
        print()
    return 0


def cmd_badchars(a):
    full = bytes(range(1, 256))
    bad = bytes.fromhex(a.exclude.replace("0x", "").replace(" ", ""))
    good = bytes(b for b in full if b not in bad)
    print(f"[+] good bytes ({len(good)}): " + good.hex(" "))
    print(f"[+] bad bytes  ({len(bad)}): " + bad.hex(" "))
    return 0


def cmd_fmtstr(a):
    marker = b"AAAABBBB"
    print("[*] Diagnostic format-string stack-index probe (read-only %p markers):")
    probe = marker.decode() + ".".join(f"%{i}$p" for i in range(1, a.max + 1))
    print("[*] Probe string:", probe)
    print("[*] Look for 0x4242424241414141 (64-bit) or 0x41414141 / 0x42424242 (32-bit) to identify stack index.")
    return 0


def cmd_rop(a):
    try:
        if is_pe_file(a.binary):
            print("[-] pwntools ROP inspector requires ELF targets. For PE binaries, use ROPgadget.", file=sys.stderr)
            return 1
    except Exception as ex:
        print(f"[-] Cannot read binary: {ex}", file=sys.stderr)
        return 1

    elves = [ELF(a.binary, checksec=False)]
    if a.libc:
        elves.append(ELF(a.libc, checksec=False))

    rop = ROP(elves)
    if a.gadgets:
        flt = a.gadgets.lower() if a.gadgets != "*" else ""
        shown = 0
        print(f"==== GADGET INVENTORY ({a.binary}) ====")
        for addr, gadget in rop.gadgets.items():
            insns = " ; ".join(gadget.insns)
            if flt and flt not in insns.lower():
                continue
            print(f"  0x{addr:016x} : {insns}  (move={gadget.move})")
            shown += 1
            if shown >= a.limit:
                break
        print(f"[+] Listed {shown} gadget(s) (total indexed: {len(rop.gadgets)})")
        return 0

    if a.call:
        parts = a.call.split(",")
        name = parts[0]
        argv = [int(x, 0) for x in parts[1:]]
        rop.call(name, argv)
    else:
        for attr in ("ret", "rdi", "rsi", "rdx", "rcx", "rbp", "rsp", "syscall"):
            g = getattr(rop, attr, None)
            if g is not None:
                print(f"  [gadget] {attr:8}: 0x{g.address:x} ({' ; '.join(g.insns)})")
        print(f"[+] Total indexed gadgets: {len(rop.gadgets)}")
        return 0

    print(rop.dump())
    print(f"[+] sequence length: {len(bytes(rop))} bytes")
    return 0


def parse_libc_info(libc_path):
    e = ELF(libc_path, checksec=False)
    with open(libc_path, "rb") as f:
        raw = f.read()
    m = re.search(rb"GNU C Library.*?release version ([0-9]+\.[0-9]+)", raw)
    ver_str = m.group(1).decode("ascii") if m else "unknown"
    ver_tuple = tuple(int(x) for x in ver_str.split(".")) if m else (0, 0)

    sym_names = [
        "system", "execve", "puts", "printf", "read", "write",
        "__libc_start_main", "_IO_2_1_stdout_", "_IO_2_1_stdin_",
        "__malloc_hook", "__free_hook", "environ",
    ]
    symbols = {name: hex(e.symbols[name]) for name in sym_names if name in e.symbols}
    binsh = list(e.search(b"/bin/sh\x00"))
    return {
        "path": libc_path,
        "arch": e.arch,
        "bits": e.bits,
        "glibc_version": ver_str,
        "tcache": ver_tuple >= (2, 26),
        "safe_linking": ver_tuple >= (2, 32),
        "hooks_removed": ver_tuple >= (2, 34),
        "symbols": symbols,
        "bin_sh": hex(binsh[0]) if binsh else None,
    }


def cmd_libc(a):
    try:
        info = parse_libc_info(a.libc)
    except Exception as ex:
        print(f"[-] Failed to inspect libc '{a.libc}': {ex}", file=sys.stderr)
        return 1

    if a.json:
        print(json.dumps(info, indent=2))
        return 0

    print(f"==== LIBC AUDIT: {a.libc} ====")
    print(f"  arch/bits    : {info['arch']} ({info['bits']}-bit)")
    print(f"  glibc        : {info['glibc_version']}")
    print(f"  tcache       : {info['tcache']}")
    print(f"  safe-linking : {info['safe_linking']}")
    print(f"  hooks_removed: {info['hooks_removed']}")
    print(f"  /bin/sh      : {info['bin_sh'] or 'not found'}")
    print("  symbols:")
    for k, v in info["symbols"].items():
        print(f"    {k:20} {v}")

    og = shutil.which("one_gadget")
    if og:
        res = subprocess.run([og, a.libc], capture_output=True, text=True)
        if res.stdout:
            print("  one_gadget:")
            for line in res.stdout.splitlines()[:25]:
                print(f"    {line}")
    return 0


def cmd_heap_mangle(a):
    chunk_addr = int(a.chunk_addr, 0)
    target_ptr = int(a.target_ptr, 0)
    mangled = (chunk_addr >> 12) ^ target_ptr
    if a.json:
        print(json.dumps({
            "chunk_addr": hex(chunk_addr),
            "target_ptr": hex(target_ptr),
            "mangled": hex(mangled),
        }))
    else:
        print(f"[+] chunk=0x{chunk_addr:x} ptr=0x{target_ptr:x} -> mangled=0x{mangled:x}")
    return 0


def cmd_heap_demangle(a):
    val = int(a.mangled, 0)
    if a.chunk_addr is not None:
        chunk_addr = int(a.chunk_addr, 0)
        plain = (chunk_addr >> 12) ^ val
    else:
        # Self-mangled single-page recovery (glibc safe-linking when pointer lies on same/nearby page)
        plain = val
        for _ in range(4):
            plain = val ^ (plain >> 12)
    if a.json:
        print(json.dumps({"mangled": hex(val), "demangled": hex(plain)}))
    else:
        print(f"[+] mangled=0x{val:x} -> demangled=0x{plain:x}")
    return 0


def main():
    p = argparse.ArgumentParser("pwn-kit")
    sub = p.add_subparsers(dest="sub", required=True)

    c = sub.add_parser("checksec")
    c.add_argument("binary")
    c.add_argument("--json", action="store_true")
    c.set_defaults(fn=cmd_checksec)

    y = sub.add_parser("cyclic")
    y.add_argument("--length", type=int, default=200)
    y.add_argument("--find", default=None)
    y.add_argument("--n", type=int, default=4)
    y.add_argument("--arch", default="amd64")
    y.set_defaults(fn=cmd_cyclic)

    b = sub.add_parser("badchars")
    b.add_argument("--exclude", default="00 0a 0d")
    b.set_defaults(fn=cmd_badchars)

    f = sub.add_parser("fmtstr")
    f.add_argument("--max", type=int, default=20)
    f.set_defaults(fn=cmd_fmtstr)

    r = sub.add_parser("rop")
    r.add_argument("binary")
    r.add_argument("--libc", default=None)
    r.add_argument("--call", default=None)
    r.add_argument("--gadgets", default=None, help="filter gadget instructions (or * for all)")
    r.add_argument("--limit", type=int, default=40)
    r.set_defaults(fn=cmd_rop)

    lc = sub.add_parser("libc")
    lc.add_argument("libc")
    lc.add_argument("--json", action="store_true")
    lc.set_defaults(fn=cmd_libc)

    hm = sub.add_parser("heap-mangle")
    hm.add_argument("chunk_addr")
    hm.add_argument("target_ptr")
    hm.add_argument("--json", action="store_true")
    hm.set_defaults(fn=cmd_heap_mangle)

    hd = sub.add_parser("heap-demangle")
    hd.add_argument("mangled")
    hd.add_argument("chunk_addr", nargs="?", default=None)
    hd.add_argument("--json", action="store_true")
    hd.set_defaults(fn=cmd_heap_demangle)

    a = p.parse_args()
    sys.exit(a.fn(a))


if __name__ == "__main__":
    main()
