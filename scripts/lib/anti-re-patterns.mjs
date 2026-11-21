/**
 * REA // Anti-Reverse Engineering & Anti-Debug Trap Signatures
 * Pattern definitions for detecting debugger checks, timing probes, and evasion techniques.
 */

export const ANTI_RE_PATTERNS = {
  windowsApis: [
    {
      name: "IsDebuggerPresent",
      type: "api_check",
      desc: "PEB BeingDebugged flag query",
    },
    {
      name: "CheckRemoteDebuggerPresent",
      type: "api_check",
      desc: "ProcessDebugPort query via kernel",
    },
    {
      name: "NtQueryInformationProcess",
      type: "kernel_query",
      desc: "Low-level ProcessDebugPort (7) / ProcessDebugFlags (0x1f)",
    },
    {
      name: "NtSetInformationThread",
      type: "thread_hide",
      desc: "ThreadHideFromDebugger (0x11)",
    },
    {
      name: "OutputDebugString",
      type: "exception_probe",
      desc: "LastError tampering probe via OutputDebugString",
    },
    {
      name: "FindWindowA",
      type: "tool_search",
      desc: "Searches for debugger window names (x64dbg, IDA, OllyDbg)",
    },
    {
      name: "FindWindowW",
      type: "tool_search",
      desc: "Searches for debugger window names (x64dbg, IDA, OllyDbg)",
    },
    {
      name: "GetTickCount",
      type: "timing_check",
      desc: "Execution latency check across operations",
    },
    {
      name: "QueryPerformanceCounter",
      type: "timing_check",
      desc: "High-resolution execution latency probe",
    },
  ],

  linuxApis: [
    {
      name: "ptrace",
      type: "anti_attach",
      desc: "PTRACE_TRACEME (0x0) self-attach check",
    },
    {
      name: "TracerPid",
      type: "status_probe",
      desc: "Reads /proc/self/status to check for active tracer",
    },
    {
      name: "/proc/self/status",
      type: "status_probe",
      desc: "Reads process status for debugger presence",
    },
    {
      name: "/proc/self/wchan",
      type: "status_probe",
      desc: "Kernel wait channel inspection",
    },
    {
      name: "SIGTRAP",
      type: "signal_trap",
      desc: "Custom handler for trap exceptions",
    },
  ],

  byteInstructions: [
    {
      name: "rdtsc",
      pattern: "0f31",
      desc: "Read Time-Stamp Counter (timing probe)",
      rawFileSafe: true,
    },
    {
      name: "cpuid",
      pattern: "0fa2",
      desc: "CPUID (hypervisor / VM detection)",
      rawFileSafe: true,
    },
    {
      name: "int 2d",
      pattern: "cd2d",
      desc: "Kernel debugger interrupt",
      rawFileSafe: true,
    },
    // int 3 (0xCC) intentionally excluded from raw-file scan: it is ubiquitous padding between functions in PE/ELF.
    {
      name: "int 3 (in-code)",
      pattern: "cc",
      desc: "Breakpoint instruction (only meaningful inside analyzed code)",
      rawFileSafe: false,
    },
  ],
};
