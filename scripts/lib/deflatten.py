#!/usr/bin/env python3
"""REA // OLLVM control-flow unflattener (switch-dispatch recovery)."""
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

def recover_edges(proj, func_addr, dispatcher_addr, state_var_off, nblocks=64):
    """For each 'real' block, symbolically set the state var symbolic, run to the
    dispatcher, and read the concrete successor state value -> that is the true edge."""
    edges = []
    cfg = proj.analyses.CFGFast(regions=[(func_addr, func_addr + 0x2000)])
    blocks = [n.addr for n in cfg.graph.nodes() if func_addr <= n.addr < func_addr + 0x2000]
    for b in blocks[:nblocks]:
        try:
            state = proj.factory.blank_state(addr=b)
            sv = claripy.BVS("state", 32)
            state.mem[state.regs.rbp - state_var_off].dword = sv
            sm = proj.factory.simulation_manager(state)
            sm.explore(find=dispatcher_addr, num_find=1)
            if sm.found:
                val = sm.found[0].mem[sm.found[0].regs.rbp - state_var_off].dword.concrete
                edges.append({"from": hex(b), "next_state": int(val)})
        except Exception:
            continue
    return edges

def main():
    ap = argparse.ArgumentParser("deflatten")
    ap.add_argument("binary")
    ap.add_argument("func", help="0x address of flattened function")
    ap.add_argument("--dispatcher", required=True, help="0x address of switch dispatcher head")
    ap.add_argument("--state-off", type=lambda x: int(x, 0), default=0x3c, help="rbp-relative state var offset")
    ap.add_argument("--out", default="cfg_recovered.json")
    ap.add_argument("--dot", default="cfg_recovered.dot")
    a = ap.parse_args()

    proj = angr.Project(a.binary, auto_load_libs=False)
    faddr = parse_addr(a.func)
    edges = recover_edges(proj, faddr, parse_addr(a.dispatcher), a.state_off)
    with open(a.out, "w") as f:
        json.dump({"function": hex(faddr), "edges": edges}, f, indent=2)
    with open(a.dot, "w") as f:
        f.write("digraph CFG {\n  rankdir=TB;\n")
        for e in edges:
            f.write(f'  "{e["from"]}" -> "state_{e["next_state"]}";\n')
        f.write("}\n")
    print(f"[+] Recovered {len(edges)} real edges -> {a.out}, {a.dot}")
    print("[+] Render: dot -Tsvg cfg_recovered.dot -o cfg.svg")
    return 0 if edges else 2

if __name__ == "__main__":
    sys.exit(main())
