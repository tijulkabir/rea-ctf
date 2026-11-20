/**
 * Frida Recipe: trace-malloc
 * Monitors dynamic heap allocations and frees for heap layout analysis and size patterns.
 */

const mallocPtr = Module.findExportByName(null, "malloc");
if (mallocPtr) {
  Interceptor.attach(mallocPtr, {
    onEnter(args) {
      this.size = args[0].toInt32();
    },
    onLeave(retval) {
      if (this.size > 0 && !retval.isNull()) {
        console.log(
          `[malloc] size=${this.size} (0x${this.size.toString(16)}) -> ptr=${retval}`,
        );
      }
    },
  });
}

const freePtr = Module.findExportByName(null, "free");
if (freePtr) {
  Interceptor.attach(freePtr, {
    onEnter(args) {
      if (!args[0].isNull()) {
        console.log(`[free] ptr=${args[0]}`);
      }
    },
  });
}

console.log("[*] Frida: Dynamic heap allocation tracing active.");
