#!/usr/bin/env python3
"""
REA // angr Symbolic Execution Runner
Automatically explores binary state space to find inputs reaching target addresses.
"""

import sys
import argparse
import angr
from angr import claripy

def parse_addr(val):
    if not val:
        return None
    val = val.strip()
    if val.startswith("0x") or val.startswith("0X"):
        return int(val, 16)
    try:
        return int(val, 16)
    except ValueError:
        return int(val)

def main():
    parser = argparse.ArgumentParser(description="REA CTF angr Symbolic Solver")
    parser.add_argument("binary", help="Path to target binary")
    parser.add_argument("--find", required=True, help="Target address or symbol to reach (hex)")
    parser.add_argument("--avoid", default="", help="Comma-separated addresses to avoid (hex)")
    parser.add_argument("--length", type=int, default=32, help="Symbolic flag/input length in bytes (default: 32)")
    parser.add_argument("--prefix", default="", help="Known flag prefix e.g. CTF{")
    parser.add_argument("--ascii-only", action="store_true", default=True, help="Constrain input to printable ASCII")
    parser.add_argument("--base-addr", default=None, help="Base address override (for PIE binaries)")

    args = parser.parse_args()

    find_target = parse_addr(args.find)
    avoid_targets = [parse_addr(a) for a in args.avoid.split(",") if a.strip()]

    load_options = {"auto_load_libs": False}
    if args.base_addr:
        load_options["main_opts"] = {"base_addr": parse_addr(args.base_addr)}

    print(f"[*] Loading binary into angr: {args.binary}")
    project = angr.Project(args.binary, **load_options)

    # Resolve symbol if find was given as name
    if find_target is None and hasattr(project.loader.main_object, 'get_symbol'):
        sym = project.loader.main_object.get_symbol(args.find)
        if sym:
            find_target = sym.rebased_addr

    print(f"[*] Target address (find):  {hex(find_target) if find_target else args.find}")
    if avoid_targets:
        print(f"[*] Avoid addresses:        {[hex(a) for a in avoid_targets]}")

    # Create symbolic input
    flag_chars = [claripy.BVS(f"flag_{i}", 8) for i in range(args.length)]
    flag_bytes = claripy.Concat(*flag_chars)

    initial_state = project.factory.full_init_state(
        stdin=flag_bytes,
        add_options={
            angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY,
            angr.options.LAZY_SOLVES,
        }
    )

    # Constrain to printable ASCII
    if args.ascii_only:
        for c in flag_chars:
            initial_state.solver.add(claripy.And(c >= 0x20, c <= 0x7E))

    # Add prefix constraints if provided
    if args.prefix:
        for i, ch in enumerate(args.prefix):
            if i < len(flag_chars):
                initial_state.solver.add(flag_chars[i] == ord(ch))

    sm = project.factory.simulation_manager(initial_state)

    print("[*] Exploring execution states...")
    sm.explore(find=find_target, avoid=avoid_targets)

    if sm.found:
        found_state = sm.found[0]
        solution = found_state.solver.eval(flag_bytes, cast_to=bytes)
        print("\n" + "=" * 60)
        print("[+] SUCCESS! Target reached.")
        print(f"[+] Raw input (hex):   {solution.hex()}")
        try:
            decoded = solution.decode('utf-8', errors='replace').rstrip('\x00')
            print(f"[+] Recovered input:   {decoded}")
        except Exception:
            pass
        print("=" * 60)
    else:
        print("\n[-] Exploration finished: No path found reaching target.")
        if sm.errored:
            print(f"[-] Errored states: {len(sm.errored)}")

if __name__ == "__main__":
    main()
