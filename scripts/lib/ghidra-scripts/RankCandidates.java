//Ranks stripped, library, and non-trivial functions by CTF validation signals.
//Args: <output.jsonl> [limit]
//@category CTF
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.*;

public class RankCandidates extends GhidraScript {

    private static final String[] CMP_APIS = {
        "strcmp", "strncmp", "strcasecmp", "memcmp", "wcscmp", "strlen", "scanf", "fgets", "read"
    };
    private static final String[] FLAG_STRINGS = {
        "correct", "wrong", "flag", "valid", "invalid", "win", "access", "granted", "denied", "password", "success"
    };

    private static final class Scored {
        final String name;
        final String entry;
        final int score;
        final boolean exported;
        final List<String> reasons;

        Scored(String n, String e, int s, boolean ex, List<String> r) {
            this.name = n;
            this.entry = e;
            this.score = s;
            this.exported = ex;
            this.reasons = r;
        }
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            printerr("usage: RankCandidates <output.jsonl> [limit]");
            return;
        }
        String outPath = args[0];
        int limit = args.length > 1 ? Integer.parseInt(args[1]) : 10;

        FunctionManager fm = currentProgram.getFunctionManager();
        SymbolTable st = currentProgram.getSymbolTable();
        ReferenceManager rm = currentProgram.getReferenceManager();
        Listing listing = currentProgram.getListing();

        List<Scored> results = new ArrayList<>();
        for (Function f : fm.getFunctions(true)) {
            if (f.isExternal() || f.isThunk()) continue;
            int score = 0;
            List<String> reasons = new ArrayList<>();
            String fname = f.getName();
            if (fname.matches("(?i).*(validate|check|verify|flag|auth|license|solve|win).*")) {
                score += 60;
                reasons.add("name");
            }
            boolean isExp = st.isExternalEntryPoint(f.getEntryPoint());
            if (isExp) {
                score += 20;
                reasons.add("exported");
            }

            for (Function callee : f.getCalledFunctions(monitor)) {
                String cn = callee.getName().toLowerCase();
                for (String api : CMP_APIS) {
                    if (cn.contains(api)) {
                        score += 18;
                        if (!reasons.contains("cmp:" + api)) reasons.add("cmp:" + api);
                    }
                }
            }

            int xorCount = 0;
            int insnCount = 0;
            InstructionIterator it = listing.getInstructions(f.getBody(), true);
            while (it.hasNext() && insnCount < 800) {
                Instruction ins = it.next();
                insnCount++;
                if (ins.getMnemonicString().equalsIgnoreCase("XOR")) {
                    // Exclude self-xor reg zeroing like XOR EAX, EAX
                    if (!Objects.equals(ins.getDefaultOperandRepresentation(0), ins.getDefaultOperandRepresentation(1))) {
                        xorCount++;
                    }
                }
                for (Reference ref : rm.getReferencesFrom(ins.getAddress())) {
                    Data d = listing.getDefinedDataAt(ref.getToAddress());
                    if (d != null && d.hasStringValue()) {
                        String val = String.valueOf(d.getValue()).toLowerCase();
                        for (String kw : FLAG_STRINGS) {
                            if (val.contains(kw)) {
                                score += 25;
                                if (!reasons.contains("str:" + kw)) reasons.add("str:" + kw);
                                break;
                            }
                        }
                    }
                }
            }
            if (xorCount >= 3) {
                score += 20;
                reasons.add("xor_ops:" + xorCount);
            }
            if (score > 0) {
                results.add(new Scored(fname, "0x" + f.getEntryPoint().toString(), score, isExp, reasons));
            }
        }

        results.sort((a, b) -> Integer.compare(b.score, a.score));
        try (PrintWriter pw = new PrintWriter(new FileWriter(outPath))) {
            int n = Math.min(limit, results.size());
            for (int i = 0; i < n; i++) {
                Scored s = results.get(i);
                StringBuilder rs = new StringBuilder("[");
                for (int j = 0; j < s.reasons.size(); j++) {
                    if (j > 0) rs.append(",");
                    rs.append("\"").append(s.reasons.get(j).replace("\"", "\\\"")).append("\"");
                }
                rs.append("]");
                pw.println(
                    "{\"name\":\"" + s.name.replace("\"", "\\\"") +
                    "\",\"entry\":\"" + s.entry +
                    "\",\"score\":" + s.score +
                    ",\"exported\":" + s.exported +
                    ",\"reasons\":" + rs + "}"
                );
            }
        }
    }
}
