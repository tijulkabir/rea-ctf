#!/usr/bin/env python3
"""
REA // angr Symbolic Execution Runner
Explores binary state space to find inputs reaching target addresses across
stdin, argv, or file input modes with configurable exploration strategies.
"""

import argparse
import os
import sys
import tempfile
import time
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
    parser.add_argument("--length", type=int, default=32, help="Symbolic input length in bytes (default: 32)")
    parser.add_argument("--prefix", default="", help="Known flag prefix e.g. CTF{")
    parser.add_argument("--input-mode", choices=["stdin", "argv", "file"], default="stdin", help="How target reads input")
    parser.add_argument("--input-file", default="flag.txt", help="Virtual filename when --input-mode file")
    parser.add_argument("--no-ascii", action="store_true", help="Allow arbitrary 0x00..0xFF bytes instead of printable ASCII")
    parser.add_argument("--dfs", action="store_true", help="Use DFS exploration to reduce memory blowup")
    parser.add_argument("--veritesting", action="store_true", help="Enable Veritesting state merging")
    parser.add_argument("--timeout", type=int, default=120, help="Exploration timeout in seconds (default: 120)")
    parser.add_argument("--base-addr", default=None, help="Base address override (for PIE binaries)")

    args = parser.parse_args()

    find_target = parse_addr(args.find)
    avoid_targets = [parse_addr(a) for a in args.avoid.split(",") if a.strip()]

    load_options = {"auto_load_libs": False}
    if args.base_addr:
        load_options["main_opts"] = {"base_addr": parse_addr(args.base_addr)}

    print(f"[*] Loading binary into angr: {args.binary}")
    project = angr.Project(args.binary, **load_options)

    if find_target is None and hasattr(project.loader.main_object, "get_symbol"):
        sym = project.loader.main_object.get_symbol(args.find)
        if sym:
            find_target = sym.rebased_addr

    print(f"[*] Target (find): {hex(find_target) if find_target else args.find} | Mode: {args.input_mode}")
    if avoid_targets:
        print(f"[*] Avoid:         {[hex(a) for a in avoid_targets]}")

    flag_chars = [claripy.BVS(f"flag_{i}", 8) for i in range(args.length)]
    flag_bytes = claripy.Concat(*flag_chars)

    state_opts = {
        angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY,
        angr.options.LAZY_SOLVES,
    }
    if args.input_mode == "argv":
        sym_arg = claripy.Concat(flag_bytes, claripy.BVV(0, 8))
        initial_state = project.factory.full_init_state(
            args=[args.binary, sym_arg],
            add_options=state_opts,
        )
    elif args.input_mode == "file":
        sim_file = angr.SimFile(args.input_file, content=flag_bytes, size=args.length)
        initial_state = project.factory.full_init_state(
            args=[args.binary, args.input_file],
            fs={args.input_file: sim_file},
            add_options=state_opts,
        )
    else:
        initial_state = project.factory.full_init_state(
            stdin=flag_bytes,
            add_options=state_opts,
        )

    if not args.no_ascii:
        for c in flag_chars:
            initial_state.solver.add(claripy.And(c >= 0x20, c <= 0x7E))

    if args.prefix:
        for i, ch in enumerate(args.prefix):
            if i < len(flag_chars):
                initial_state.solver.add(flag_chars[i] == ord(ch))

    sm = project.factory.simulation_manager(initial_state, veritesting=args.veritesting)
    if args.dfs:
        sm.use_technique(angr.exploration_techniques.DFS())

    deadline = time.monotonic() + max(args.timeout, 1)

    print(f"[*] Exploring states (timeout={args.timeout}s, dfs={args.dfs}, veritesting={args.veritesting})...")
    explore_kwargs = {"find": find_target, "avoid": avoid_targets}
    if args.timeout > 0:
        explore_kwargs["until"] = lambda _sm: time.monotonic() > deadline
    sm.explore(**explore_kwargs)

    if sm.found:
        found_state = sm.found[0]
        solution = found_state.solver.eval(flag_bytes, cast_to=bytes)
        print("\n" + "=" * 60)
        print("[+] SUCCESS! Target reached.")
        print(f"[+] Raw input (hex):   {solution.hex()}")
        try:
            decoded = solution.decode("utf-8", errors="replace").rstrip("\x00")
            print(f"[+] Recovered input:   {decoded}")
        except Exception:
            pass
        print("=" * 60)
        return 0

    print("\n[-] Exploration finished: No path found reaching target.")
    if sm.errored:
        print(f"[-] Errored states: {len(sm.errored)}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
