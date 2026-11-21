//Recovers struct field layouts from high P-code LOAD/STORE address expressions.
//Args: <function-name | 0xaddress | *> <output.jsonl>
//Emits one JSON object per memory access:
//  {"fn","entry","at","root","path":[parent deref offsets],"offset","size","stride","access","dtype"}
//@category CTF
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

public class StructRecover extends GhidraScript {

    private static final class Decomp {
        String root = "unknown";
        final List<Long> path = new ArrayList<>();
        long off = 0;
        long stride = 0;
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            printerr("usage: StructRecover <func|0xaddr|*> <out.jsonl>");
            return;
        }
        String sel = args[0];
        File out = new File(args[1]);

        FunctionManager fm = currentProgram.getFunctionManager();
        List<Function> fns = new ArrayList<>();
        if (sel.equals("*")) {
            for (Function f : fm.getFunctions(true)) fns.add(f);
        } else if (sel.toLowerCase().startsWith("0x")) {
            Address a = toAddr(sel);
            Function f = a == null ? null : fm.getFunctionContaining(a);
            if (f != null) fns.add(f);
        } else {
            for (Function f : fm.getFunctions(true)) {
                if (f.getName().equals(sel)) fns.add(f);
            }
        }
        if (fns.isEmpty()) {
            printerr("StructRecover: no function matches '" + sel + "'");
        }

        DecompInterface di = new DecompInterface();
        int emitted = 0;
        try (PrintWriter pw = new PrintWriter(new FileWriter(out))) {
            if (!di.openProgram(currentProgram)) {
                printerr("StructRecover: decompiler failed to open program: " + di.getLastMessage());
                return;
            }
            for (Function f : fns) {
                if (monitor.isCancelled()) break;
                DecompileResults r = di.decompileFunction(f, 60, monitor);
                HighFunction hf = r == null ? null : r.getHighFunction();
                if (hf == null) continue;
                Iterator<PcodeOpAST> it = hf.getPcodeOps();
                while (it.hasNext()) {
                    PcodeOpAST op = it.next();
                    int opc = op.getOpcode();
                    Varnode addr;
                    Varnode value;
                    String access;
                    if (opc == PcodeOp.LOAD) {
                        addr = op.getInput(1);
                        value = op.getOutput();
                        access = "read";
                    } else if (opc == PcodeOp.STORE) {
                        addr = op.getInput(1);
                        value = op.getInput(2);
                        access = "write";
                    } else {
                        continue;
                    }
                    if (addr == null || value == null) continue;
                    Decomp d = decompose(addr, 0);
                    pw.println(json(f, op, d, value, access));
                    emitted++;
                }
            }
        } finally {
            di.dispose();
        }
        println("StructRecover: " + emitted + " access record(s) from " + fns.size() + " function(s) -> " + out.getAbsolutePath());
    }

    private static long signed(Varnode v) {
        long x = v.getOffset();
        int bits = v.getSize() * 8;
        if (bits > 0 && bits < 64) {
            long m = 1L << (bits - 1);
            x = ((x & ((1L << bits) - 1)) ^ m) - m;
        }
        return x;
    }

    /** Constant scale of an index term (INT_MULT by const, INT_LEFT by const), else 0. */
    private static long strideOf(Varnode v) {
        if (v == null || v.isConstant()) return 0;
        PcodeOp d = v.getDef();
        if (d == null) return 0;
        if (d.getOpcode() == PcodeOp.INT_MULT) {
            if (d.getInput(1).isConstant()) return Math.abs(signed(d.getInput(1)));
            if (d.getInput(0).isConstant()) return Math.abs(signed(d.getInput(0)));
        }
        if (d.getOpcode() == PcodeOp.INT_LEFT && d.getInput(1).isConstant()) {
            return 1L << signed(d.getInput(1));
        }
        if (d.getOpcode() == PcodeOp.CAST || d.getOpcode() == PcodeOp.INT_SEXT || d.getOpcode() == PcodeOp.INT_ZEXT) {
            return strideOf(d.getInput(0));
        }
        return 0;
    }

    private static boolean isPointer(Varnode v) {
        HighVariable h = v == null ? null : v.getHigh();
        DataType dt = h == null ? null : h.getDataType();
        return dt instanceof ghidra.program.model.data.Pointer;
    }

    private Decomp decompose(Varnode vn, int depth) {
        Decomp d = new Decomp();
        Varnode cur = vn;
        for (int guard = 0; cur != null && guard < 24; guard++) {
            PcodeOp def = cur.getDef();
            if (def == null) break;
            int c = def.getOpcode();
            if (c == PcodeOp.CAST || c == PcodeOp.COPY) {
                cur = def.getInput(0);
                continue;
            }
            if (c == PcodeOp.PTRSUB && def.getInput(1).isConstant()) {
                d.off += signed(def.getInput(1));
                cur = def.getInput(0);
                continue;
            }
            if (c == PcodeOp.PTRADD) {
                long el = def.getInput(2).getOffset();
                if (def.getInput(1).isConstant()) d.off += signed(def.getInput(1)) * el;
                else d.stride = Math.max(d.stride, el);
                cur = def.getInput(0);
                continue;
            }
            if (c == PcodeOp.INT_ADD || c == PcodeOp.INT_SUB) {
                Varnode a = def.getInput(0);
                Varnode b = def.getInput(1);
                long sign = c == PcodeOp.INT_SUB ? -1 : 1;
                if (b.isConstant()) {
                    d.off += sign * signed(b);
                    cur = a;
                    continue;
                }
                if (c == PcodeOp.INT_ADD && a.isConstant()) {
                    d.off += signed(a);
                    cur = b;
                    continue;
                }
                if (c == PcodeOp.INT_ADD) {
                    long sb = strideOf(b);
                    long sa = strideOf(a);
                    if (sb > 0) { d.stride = Math.max(d.stride, sb); cur = a; continue; }
                    if (sa > 0) { d.stride = Math.max(d.stride, sa); cur = b; continue; }
                    if (isPointer(a) || !isPointer(b)) { d.stride = Math.max(d.stride, 1); cur = a; continue; }
                    d.stride = Math.max(d.stride, 1);
                    cur = b;
                    continue;
                }
                break;
            }
            if (c == PcodeOp.LOAD && depth < 6) {
                Decomp parent = decompose(def.getInput(1), depth + 1);
                d.root = parent.root;
                d.path.addAll(parent.path);
                d.path.add(parent.off);
                return d;
            }
            break;
        }
        if (cur != null && (cur.isConstant() || cur.isAddress())) {
            d.off += cur.getOffset(); // absolute address of a global access
            d.root = "global";
            return d;
        }
        d.root = nameOf(cur);
        return d;
    }

    private String nameOf(Varnode v) {
        if (v == null) return "unknown";
        if (v.isConstant() || v.isAddress()) return "global";
        HighVariable h = v.getHigh();
        if (h != null) {
            String n = h.getName();
            if (n != null && !n.isEmpty() && !n.equals("UNNAMED")) return n;
        }
        if (v.isRegister()) {
            Register r = currentProgram.getRegister(v);
            if (r != null) return "reg_" + r.getName();
        }
        return "vn_" + Long.toHexString(v.getOffset());
    }

    private static String esc(String s) {
        if (s == null) return "";
        StringBuilder b = new StringBuilder();
        for (char ch : s.toCharArray()) {
            if (ch == '"' || ch == '\\') b.append('\\').append(ch);
            else if (ch < 0x20) b.append(String.format("\\u%04x", (int) ch));
            else b.append(ch);
        }
        return b.toString();
    }

    private String json(Function f, PcodeOpAST op, Decomp d, Varnode value, String access) {
        HighVariable hv = value.getHigh();
        DataType dt = hv == null ? null : hv.getDataType();
        StringBuilder p = new StringBuilder("[");
        for (int i = 0; i < d.path.size(); i++) {
            if (i > 0) p.append(',');
            p.append(d.path.get(i));
        }
        p.append(']');
        Address at = op.getSeqnum().getTarget();
        return "{\"fn\":\"" + esc(f.getName()) + "\""
            + ",\"entry\":\"0x" + f.getEntryPoint().toString(false) + "\""
            + ",\"at\":\"0x" + (at == null ? "0" : at.toString(false)) + "\""
            + ",\"root\":\"" + esc(d.root) + "\""
            + ",\"path\":" + p
            + ",\"offset\":" + d.off
            + ",\"size\":" + value.getSize()
            + ",\"stride\":" + d.stride
            + ",\"access\":\"" + access + "\""
            + ",\"dtype\":\"" + esc(dt == null ? "" : dt.getName()) + "\"}";
    }
}
