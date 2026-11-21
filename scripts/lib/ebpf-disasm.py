#!/usr/bin/env python3
"""REA // eBPF bytecode disassembler (capstone BPF mode)."""
import argparse
import sys
from capstone import Cs, CS_ARCH_BPF, CS_MODE_BPF_EXTENDED, CS_MODE_LITTLE_ENDIAN

def main():
    ap = argparse.ArgumentParser("ebpf-disasm")
    ap.add_argument("file", help="raw eBPF bytecode (8-byte insns)")
    ap.add_argument("--offset", type=lambda x: int(x, 0), default=0)
    a = ap.parse_args()
    try:
        with open(a.file, "rb") as f:
            code = f.read()[a.offset:]
    except Exception as ex:
        print(f"[-] Cannot read file: {ex}", file=sys.stderr)
        return 1

    md = Cs(CS_ARCH_BPF, CS_MODE_BPF_EXTENDED | CS_MODE_LITTLE_ENDIAN)
    n = 0
    for ins in md.disasm(code, 0):
        print(f"  {ins.address:#06x}:  {ins.mnemonic:8} {ins.op_str}")
        n += 1
    if n == 0:
        print("[-] No eBPF instructions decoded (check endianness/offset).", file=sys.stderr)
        return 2
    print(f"[+] {n} eBPF instruction(s).")
    return 0

if __name__ == "__main__":
    sys.exit(main())
