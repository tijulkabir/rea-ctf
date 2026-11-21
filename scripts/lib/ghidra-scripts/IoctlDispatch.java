// Recover Windows Driver MajorFunction table and IOCTL dispatching
// @category CTF.Driver
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;

public class IoctlDispatch extends GhidraScript {
    @Override
    public void run() throws Exception {
        FunctionManager fm = currentProgram.getFunctionManager();
        Function driverEntry = null;
        for (Function f : fm.getFunctions(true)) {
            String name = f.getName().toLowerCase();
            if (name.contains("driverentry") || name.equals("entry")) {
                driverEntry = f;
                break;
            }
        }
        if (driverEntry == null) {
            println("[-] DriverEntry not found by name.");
            return;
        }

        println("[+] DriverEntry at " + driverEntry.getEntryPoint());
        Listing listing = currentProgram.getListing();
        InstructionIterator it = listing.getInstructions(driverEntry.getBody(), true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            // Look for stores with offset 0x70 + index * 8
            for (int i = 0; i < ins.getNumOperands(); i++) {
                Object[] objs = ins.getOpObjects(i);
                for (Object o : objs) {
                    if (o instanceof Scalar) {
                        long val = ((Scalar) o).getUnsignedValue();
                        if (val >= 0x70 && val <= 0x150 && (val - 0x70) % 8 == 0) {
                            long idx = (val - 0x70) / 8;
                            println(String.format("[irp] 0x%x  offset=0x%x at %s", idx, val, ins.getAddress()));
                        }
                    }
                }
            }
        }
    }
}
