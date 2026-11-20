/**
 * Frida Recipe: bypass-debugger (Windows)
 * Bypasses IsDebuggerPresent, CheckRemoteDebuggerPresent, NtQueryInformationProcess
 */

const kernel32 = Process.platform === "win32" ? "kernel32.dll" : null;
const ntdll = Process.platform === "win32" ? "ntdll.dll" : null;

if (kernel32) {
  const isDbg = Module.findExportByName(kernel32, "IsDebuggerPresent");
  if (isDbg) {
    Interceptor.replace(
      isDbg,
      new NativeCallback(
        () => {
          console.log("[*] IsDebuggerPresent() called -> returning 0");
          return 0;
        },
        "int",
        [],
      ),
    );
    console.log("[+] Frida: IsDebuggerPresent bypassed.");
  }

  const checkRemoteDbg = Module.findExportByName(
    kernel32,
    "CheckRemoteDebuggerPresent",
  );
  if (checkRemoteDbg) {
    Interceptor.replace(
      checkRemoteDbg,
      new NativeCallback(
        (hProcess, pbDebuggerPresent) => {
          if (!pbDebuggerPresent.isNull()) {
            pbDebuggerPresent.writeU32(0);
          }
          console.log(
            "[*] CheckRemoteDebuggerPresent() called -> spoofing false",
          );
          return 1;
        },
        "int",
        ["pointer", "pointer"],
      ),
    );
    console.log("[+] Frida: CheckRemoteDebuggerPresent bypassed.");
  }
}

if (ntdll) {
  const ntQuery = Module.findExportByName(ntdll, "NtQueryInformationProcess");
  if (ntQuery) {
    Interceptor.attach(ntQuery, {
      onEnter(args) {
        this.processInfoClass = args[1].toInt32();
        this.processInfo = args[2];
      },
      onLeave(retval) {
        // ProcessDebugPort = 7
        if (this.processInfoClass === 7 && !this.processInfo.isNull()) {
          this.processInfo.writePointer(ptr(0));
          console.log(
            "[*] NtQueryInformationProcess(ProcessDebugPort) -> spoofing 0",
          );
        }
        // ProcessDebugFlags = 0x1f
        if (this.processInfoClass === 0x1f && !this.processInfo.isNull()) {
          this.processInfo.writeU32(1); // 1 = NoDebugInherit
          console.log(
            "[*] NtQueryInformationProcess(ProcessDebugFlags) -> spoofing 1",
          );
        }
      },
    });
    console.log("[+] Frida: NtQueryInformationProcess debugger flags hooked.");
  }
}
