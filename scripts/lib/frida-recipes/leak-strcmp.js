/**
 * Frida Recipe: leak-strcmp
 * Intercepts string and buffer comparisons to leak secrets & expected flags.
 */

function hookComparison(symbolName, isWide, isMem) {
  const exportPtr = Module.findExportByName(null, symbolName);
  if (!exportPtr) return;

  Interceptor.attach(exportPtr, {
    onEnter(args) {
      try {
        let str1 = "[null]";
        let str2 = "[null]";
        if (!args[0].isNull() && !args[1].isNull()) {
          if (isMem) {
            const len = Math.min(args[2].toInt32(), 128);
            str1 = args[0].readByteArray(len);
            str2 = args[1].readByteArray(len);
          } else if (isWide) {
            str1 = args[0].readUtf16String();
            str2 = args[1].readUtf16String();
          } else {
            str1 = args[0].readUtf8String();
            str2 = args[1].readUtf8String();
          }
        }
        console.log(`[+] ${symbolName} called:`);
        console.log(`    Arg1: ${str1}`);
        console.log(`    Arg2: ${str2}`);
      } catch (e) {
        // Suppress pointer read faults on invalid pointers
      }
    },
  });
}

hookComparison("strcmp", false, false);
hookComparison("strncmp", false, false);
hookComparison("strcasecmp", false, false);
hookComparison("wcscmp", true, false);
hookComparison("memcmp", false, true);

console.log("[*] Frida: String comparison leakage hooks active.");
