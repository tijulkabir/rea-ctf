#!/usr/bin/env python3
"""REA // Concolic (Symbion) solver: concrete run to a hook address, then symbolic."""
import argparse
import sys

try:
    import claripy
except ImportError:
    from angr import claripy

import angr

def parse_addr(v):
    return int(v, 16) if v.lower().startswith("0x") else int(v)

def main():
    ap = argparse.ArgumentParser("concolic")
    ap.add_argument("binary")
    ap.add_argument("--find", required=True)
    ap.add_argument("--avoid", default="")
    ap.add_argument(
        "--symbolize-at",
        required=True,
        help="addr where concrete state is handed to symbolic",
    )
    ap.add_argument("--length", type=int, default=32)
    ap.add_argument(
        "--gdb",
        default=None,
        help="gdbserver host:port for Symbion concrete target",
    )
    args = ap.parse_args()

    find = parse_addr(args.find)
    avoid = [parse_addr(a) for a in args.avoid.split(",") if a.strip()]
    sym_at = parse_addr(args.symbolize_at)

    if args.gdb:
        from angr_targets import AvatarGDBConcreteTarget

        host, port = args.gdb.split(":")
        tgt = AvatarGDBConcreteTarget(
            angr.archinfo.arch_amd64.ArchAMD64(), host, int(port)
        )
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
        print(f"[*] Concrete run to symbolize point {hex(sym_at)} via gdb {args.gdb}...")
        simgr.use_technique(angr.exploration_techniques.Symbion(find=[sym_at]))
        simgr.run()
        sym_state = simgr.stashes["found"][0]
    else:
        print("[!] No --gdb concrete target; degrading to pure-symbolic from entry.")
        proj = angr.Project(args.binary, auto_load_libs=False)
        sym_state = proj.factory.full_init_state()

    # Symbolize the input buffer and explore the hard check symbolically.
    flag = [claripy.BVS(f"b{i}", 8) for i in range(args.length)]
    buf = claripy.Concat(*flag)
    for c in flag:
        sym_state.solver.add(claripy.And(c >= 0x20, c <= 0x7E))
    sym_state.memory.store(sym_state.regs.rsp - 0x100, buf)

    simgr = proj.factory.simgr(sym_state)
    print(f"[*] Symbolic explore -> find {hex(find)} avoid {[hex(a) for a in avoid]}")
    simgr.explore(find=find, avoid=avoid)
    if simgr.found:
        sol = simgr.found[0].solver.eval(buf, cast_to=bytes)
        print("=" * 56)
        print(f"[+] Input: {sol.decode('latin1', 'replace')}")
        print("=" * 56)
        return 0
    print("[-] No path reached target.")
    return 1

if __name__ == "__main__":
    sys.exit(main())
