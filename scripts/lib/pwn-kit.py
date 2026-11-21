#!/usr/bin/env python3
"""REA // CTF pwn kit: checksec / cyclic / badchars / fmtstr offset."""
import argparse
import sys
from pwn import ELF, cyclic, cyclic_find, context

def checksec_pe(binary_path):
    import pefile
    pe = pefile.PE(binary_path)
    is_64 = pe.OPTIONAL_HEADER.Magic == 0x20B
    arch_map = {0x8664: "amd64", 0x14C: "i386", 0xAA64: "aarch64", 0x1C0: "arm"}
    arch = arch_map.get(pe.FILE_HEADER.Machine, "unknown")
    nx = bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0100)
    pie = bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0040)
    canary = hasattr(pe, 'DIRECTORY_ENTRY_LOAD_CONFIG') and bool(getattr(pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct, 'SecurityCookie', 0))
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

def cmd_checksec(a):
    is_pe = False
    try:
        with open(a.binary, "rb") as f:
            magic = f.read(2)
            if magic == b"MZ":
                is_pe = True
    except Exception as ex:
        print(f"[-] Cannot read binary: {ex}", file=sys.stderr)
        return 1

    if is_pe:
        props = checksec_pe(a.binary)
    else:
        try:
            e = ELF(a.binary, checksec=False)
            props = {
                "arch": e.arch, "bits": e.bits, "endian": e.endian,
                "NX": e.nx, "PIE": e.pie, "RELRO": e.relro, "Canary": e.canary,
                "Fortify": e.fortify,
            }
        except Exception:
            props = checksec_pe(a.binary)

    print("==== checksec:", a.binary, "====")
    for k, v in props.items():
        print(f"  {k:8}: {v}")
    # exploitation hint
    if not props.get("NX"):
        print("  [!] NX disabled -> shellcode on stack viable")
    if not props.get("PIE"):
        print("  [+] No PIE -> fixed addresses; ROP gadgets stable")
    if not props.get("Canary"):
        print("  [+] No stack canary -> straight stack smash")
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
    print("[*] Sentinel model: send 'AAAABBBB' + '%p.'*N and match 0x42424242/0x41414141")
    payload = marker.decode() + ".".join(f"%{i}$p" for i in range(1, a.max + 1))
    print("[*] Suggested payload:", payload)
    return 0

def cmd_rop(a):
    is_pe = False
    try:
        with open(a.binary, "rb") as f:
            if f.read(2) == b"MZ":
                is_pe = True
    except Exception as ex:
        print(f"[-] Cannot read binary: {ex}", file=sys.stderr)
        return 1

    from pwn import ROP, ELF
    if is_pe:
        print("[-] pwntools ROP builder requires ELF targets. For PE binaries, use ropgadget.", file=sys.stderr)
        return 1

    e = ELF(a.binary, checksec=False)
    rop = ROP(e)
    if a.call:
        parts = a.call.split(",")
        name = parts[0]
        argv = [int(x, 0) for x in parts[1:]]
        rop.call(name, argv)
    else:
        try:
            rop.ret2win()
        except Exception:
            pass
    print(rop.dump())
    print(f"[+] chain length: {len(bytes(rop))} bytes")
    return 0

def main():
    p = argparse.ArgumentParser("pwn-kit")
    sub = p.add_subparsers(dest="sub", required=True)

    c = sub.add_parser("checksec")
    c.add_argument("binary")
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
    r.add_argument("--call", default=None)
    r.set_defaults(fn=cmd_rop)

    a = p.parse_args()
    sys.exit(a.fn(a))

if __name__ == "__main__":
    main()
