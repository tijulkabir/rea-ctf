//Finds references to crypto-looking constants and renames their functions.
//@category CTF
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;

public class FindCryptoRefs extends GhidraScript {
    @Override
    public void run() throws Exception {
        long[] magic = { 0x9E3779B9L /*TEA delta*/, 0x67452301L /*MD5 A*/, 0x6A09E667L /*SHA256 H0*/ };
        FunctionManager fm = currentProgram.getFunctionManager();
        for (Function f : fm.getFunctions(true)) {
            InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                for (int op = 0; op < ins.getNumOperands(); op++) {
                    Object[] objs = ins.getOpObjects(op);
                    for (Object o : objs) {
                        if (o instanceof Scalar) {
                            long v = ((Scalar) o).getUnsignedValue();
                            for (long mg : magic) {
                                if (v == mg) {
                                    println("[crypto] " + f.getName() + " @ " + ins.getAddress() + " const=0x" + Long.toHexString(v));
                                    f.setName("crypto_" + f.getName(), ghidra.program.model.symbol.SourceType.USER_DEFINED);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
