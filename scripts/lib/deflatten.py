#!/usr/bin/env python3
"""REA // OLLVM control-flow unflattener (multi-arch switch-dispatch recovery)."""
import argparse
import json
import sys

try:
    import claripy
except ImportError:
    from angr import claripy

import angr


def parse_addr(v):
    return int(v, 16) if v.lower().startswith("0x") else int(v)


def state_location(state, state_reg, state_base, state_off):
    if state_reg:
        return ("reg", state_reg)
    base_reg = state_base
    if not base_reg:
        arch = state.arch.name.lower()
        if "amd64" in arch:
            base_reg = "rbp"
        elif "x86" in arch:
            base_reg = "ebp"
        elif "aarch64" in arch:
            base_reg = "x29"
        else:
            base_reg = "sp"
    base_val = getattr(state.regs, base_reg)
    return ("mem", base_val - state_off)


def recover_edges(proj, func_addr, dispatcher_addr, state_reg, state_base, state_var_off, nblocks=96):
    """For each basic block in the flattened function, symbolically track the state variable to the dispatcher."""
    edges = []
    cfg = proj.analyses.CFGFast(regions=[(func_addr, func_addr + 0x4000)])
    blocks = [n.addr for n in cfg.graph.nodes() if func_addr <= n.addr < func_addr + 0x4000]
    for b in blocks[:nblocks]:
        try:
            state = proj.factory.blank_state(addr=b)
            sv = claripy.BVS("state", 32)
            kind, loc = state_location(state, state_reg, state_base, state_var_off)
            if kind == "reg":
                setattr(state.regs, loc, sv)
            else:
                state.mem[loc].dword = sv
            sm = proj.factory.simulation_manager(state)
            sm.explore(find=dispatcher_addr, num_find=1)
            if sm.found:
                fstate = sm.found[0]
                _, floc = state_location(fstate, state_reg, state_base, state_var_off)
                if kind == "reg":
                    val = fstate.solver.eval(getattr(fstate.regs, floc))
                else:
                    val = fstate.mem[floc].dword.concrete
                edges.append({"from": hex(b), "next_state": int(val)})
        except Exception:
            continue
    return edges


def main():
    ap = argparse.ArgumentParser("deflatten")
    ap.add_argument("binary")
    ap.add_argument("func", help="0x address of flattened function")
    ap.add_argument("--dispatcher", required=True, help="0x address of switch dispatcher head")
    ap.add_argument("--state-off", type=lambda x: int(x, 0), default=0x3C, help="frame-base minus offset for state var")
    ap.add_argument("--state-base", default=None, help="base register for stack state var (rbp, rsp, ebp, x29)")
    ap.add_argument("--state-reg", default=None, help="register holding state var directly (e.g. eax, ecx)")
    ap.add_argument("--out", default="cfg_recovered.json")
    ap.add_argument("--dot", default="cfg_recovered.dot")
    a = ap.parse_args()

    proj = angr.Project(a.binary, auto_load_libs=False)
    faddr = parse_addr(a.func)
    edges = recover_edges(
        proj, faddr, parse_addr(a.dispatcher), a.state_reg, a.state_base, a.state_off
    )
    with open(a.out, "w") as f:
        json.dump({"function": hex(faddr), "arch": proj.arch.name, "edges": edges}, f, indent=2)
    with open(a.dot, "w") as f:
        f.write("digraph CFG {\n  rankdir=TB;\n")
        for e in edges:
            f.write(f'  "{e["from"]}" -> "state_{e["next_state"]}";\n')
        f.write("}\n")
    print(f"[+] Recovered {len(edges)} real edges ({proj.arch.name}) -> {a.out}, {a.dot}")
    print("[+] Render: dot -Tsvg cfg_recovered.dot -o cfg.svg")
    return 0 if edges else 2


if __name__ == "__main__":
    sys.exit(main())
