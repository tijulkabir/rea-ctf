/**
 * Frida Recipe: bypass-ptrace
 * Replaces ptrace syscall/wrapper to always return 0 (success / no tracer).
 */

const ptracePtr = Module.findExportByName(null, "ptrace");
if (ptracePtr) {
  Interceptor.replace(
    ptracePtr,
    new NativeCallback(
      (request, pid, addr, data) => {
        console.log(
          `[*] Hooked ptrace(request=${request}, pid=${pid}) -> returning 0`,
        );
        return 0;
      },
      "long",
      ["int", "int", "pointer", "pointer"],
    ),
  );
  console.log("[+] Frida: ptrace anti-debug bypass active.");
} else {
  console.log("[-] ptrace export not found (target may not be Linux native).");
}
