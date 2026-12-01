#!/usr/bin/env python3
"""REA // Concolic (Symbion) solver: concrete run to a hook address, then symbolic."""
import argparse
import os
import shutil
import socket
import subprocess
import sys
import time

try:
    import claripy
except ImportError:
    from angr import claripy

import angr


def parse_addr(v):
    return int(v, 16) if v.lower().startswith("0x") else int(v)


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    ap = argparse.ArgumentParser("concolic")
    ap.add_argument("binary")
    ap.add_argument("--find", required=True)
    ap.add_argument("--avoid", default="")
    ap.add_argument("--symbolize-at", required=True, help="addr where concrete state hands off to symbolic")
    ap.add_argument("--length", type=int, default=32)
    ap.add_argument("--sym-reg", default=None, help="register pointing to input buffer at symbolize-at (e.g. rdi, rcx, x0)")
    ap.add_argument("--sym-addr", default=None, help="explicit hex address where symbolic bytes are injected")
    ap.add_argument("--no-ascii", action="store_true", help="allow full 0x00..0xFF byte range")
    ap.add_argument("--gdb", default=None, help="existing gdbserver host:port for Symbion")
    ap.add_argument("--auto-gdb", action="store_true", help="spawn local gdbserver automatically (Linux/Kali)")
    args = ap.parse_args()

    find = parse_addr(args.find)
    avoid = [parse_addr(a) for a in args.avoid.split(",") if a.strip()]
    sym_at = parse_addr(args.symbolize_at)

    gdb_proc = None
    gdb_endpoint = args.gdb
    try:
        if args.auto_gdb and not gdb_endpoint:
            gs = shutil.which("gdbserver")
            if not gs:
                print("[-] --auto-gdb requested, but gdbserver not found on PATH.", file=sys.stderr)
                return 3
            port = free_port()
            gdb_endpoint = f"127.0.0.1:{port}"
            gdb_proc = subprocess.Popen(
                [gs, gdb_endpoint, args.binary],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            time.sleep(0.35)

        if gdb_endpoint:
            from angr_targets import AvatarGDBConcreteTarget

            probe_proj = angr.Project(args.binary, auto_load_libs=False)
            host, port = gdb_endpoint.split(":")
            tgt = AvatarGDBConcreteTarget(probe_proj.arch, host, int(port))
            proj = angr.Project(
                args.binary,
                concrete_target=tgt,
                use_sim_procedures=True,
                auto_load_libs=False,
            )
            state = proj.factory.entry_state()
            state.options.add(angr.options.SYMBION_SYNC_CLE)
            state.options.add(angr.options.SYMBION_KEEP_STUBS_ON_SYNC)
            simgr = proj.factory.simgr(state)
            print(f"[*] Concrete run to {hex(sym_at)} via gdbserver {gdb_endpoint} (arch={proj.arch.name})...")
            simgr.use_technique(angr.exploration_techniques.Symbion(find=[sym_at]))
            simgr.run()
            if not simgr.stashes.get("found"):
                print("[-] Symbion concrete execution did not reach --symbolize-at.")
                return 1
            sym_state = simgr.stashes["found"][0]
        else:
            print("[!] No --gdb/--auto-gdb target; running pure-symbolic from entry.")
            proj = angr.Project(args.binary, auto_load_libs=False)
            sym_state = proj.factory.full_init_state()

        flag = [claripy.BVS(f"b{i}", 8) for i in range(args.length)]
        buf = claripy.Concat(*flag)
        if not args.no_ascii:
            for c in flag:
                sym_state.solver.add(claripy.And(c >= 0x20, c <= 0x7E))

        if args.sym_addr:
            target_addr = parse_addr(args.sym_addr)
        elif args.sym_reg:
            target_addr = getattr(sym_state.regs, args.sym_reg)
        else:
            # Default: allocate fresh scratch page in symbolic memory and point SP-safe region
            sp_val = sym_state.solver.eval(sym_state.regs.sp)
            target_addr = sp_val - 0x200
        sym_state.memory.store(target_addr, buf)

        simgr = proj.factory.simgr(sym_state)
        print(f"[*] Symbolic explore -> find {hex(find)} avoid {[hex(a) for a in avoid]}")
        simgr.explore(find=find, avoid=avoid)
        if simgr.found:
            sol = simgr.found[0].solver.eval(buf, cast_to=bytes)
            print("=" * 56)
            print(f"[+] Raw hex: {sol.hex()}")
            print(f"[+] Input:   {sol.decode('latin1', 'replace')}")
            print("=" * 56)
            return 0
        print("[-] No path reached target.")
        return 1
    finally:
        if gdb_proc is not None:
            gdb_proc.terminate()
            try:
                gdb_proc.wait(timeout=2)
            except Exception:
                gdb_proc.kill()


if __name__ == "__main__":
    sys.exit(main())
