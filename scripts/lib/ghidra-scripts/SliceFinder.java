//Locates candidate loop basic-block slices inside a function for microexec handoff.
//Args: <func|0xaddr> <output.jsonl>
//@category CTF
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.block.*;
import ghidra.program.model.listing.*;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.*;

public class SliceFinder extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            printerr("usage: SliceFinder <func|0xaddr> <output.jsonl>");
            return;
        }
        String sel = args[0];
        String outPath = args[1];

        FunctionManager fm = currentProgram.getFunctionManager();
        Function target = null;
        if (sel.toLowerCase().startsWith("0x")) {
            Address a = toAddr(sel);
            if (a != null) target = fm.getFunctionContaining(a);
        } else {
            for (Function f : fm.getFunctions(true)) {
                if (f.getName().equals(sel)) {
                    target = f;
                    break;
                }
            }
        }

        BasicBlockModel bbm = new BasicBlockModel(currentProgram);
        try (PrintWriter pw = new PrintWriter(new FileWriter(outPath))) {
            if (target == null) return;
            CodeBlockIterator it = bbm.getCodeBlocksContaining(target.getBody(), monitor);
            List<CodeBlock> blocks = new ArrayList<>();
            while (it.hasNext()) blocks.add(it.next());

            for (CodeBlock blk : blocks) {
                CodeBlockReferenceIterator dests = blk.getDestinations(monitor);
                while (dests.hasNext()) {
                    CodeBlockReference ref = dests.next();
                    Address dAddr = ref.getDestinationAddress();
                    // Back-edge indicates a loop header -> slice [dAddr, blk.maxAddress]
                    if (dAddr != null && target.getBody().contains(dAddr) && dAddr.compareTo(blk.getMinAddress()) <= 0) {
                        pw.println(
                            "{\"fn\":\"" + target.getName().replace("\"", "\\\"") +
                            "\",\"fnEntry\":\"0x" + target.getEntryPoint().toString() +
                            "\",\"loopStart\":\"0x" + dAddr.toString() +
                            "\",\"loopEnd\":\"0x" + blk.getMaxAddress().toString() + "\"}"
                        );
                    }
                }
            }
        }
    }
}
