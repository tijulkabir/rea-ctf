# Dump defined strings from current program
# @category CTF
from ghidra.program.model.data import StringDataInstance

listing = currentProgram.getListing()
data = listing.getDefinedData(True)
for d in data:
    sdi = StringDataInstance.getStringDataInstance(d)
    if sdi and sdi.getStringValue():
        print("[str] 0x%s: %s" % (d.getAddress(), sdi.getStringValue()))
