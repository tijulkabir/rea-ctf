/** Decode a Windows IOCTL (CTL_CODE) into its components. */
export function decodeIoctl(code) {
  const c = typeof code === "string" ? parseInt(code, 16) : code >>> 0;
  const deviceType = (c >> 16) & 0xffff;
  const access = (c >> 14) & 0x3;
  const func = (c >> 2) & 0xfff;
  const method = c & 0x3;
  const METHODS = [
    "METHOD_BUFFERED",
    "METHOD_IN_DIRECT",
    "METHOD_OUT_DIRECT",
    "METHOD_NEITHER",
  ];
  const ACCESS = [
    "FILE_ANY_ACCESS",
    "FILE_READ_ACCESS",
    "FILE_WRITE_ACCESS",
    "FILE_READ|WRITE",
  ];
  return {
    raw: "0x" + c.toString(16).padStart(8, "0"),
    deviceType: "0x" + deviceType.toString(16),
    function: "0x" + func.toString(16),
    method: METHODS[method],
    access: ACCESS[access],
    custom: deviceType >= 0x8000, // vendor/custom device type
  };
}

/** IRP major function index -> name (the MajorFunction[] slots that matter). */
export const IRP_MJ = Object.freeze({
  0x00: "IRP_MJ_CREATE",
  0x01: "IRP_MJ_CREATE_NAMED_PIPE",
  0x02: "IRP_MJ_CLOSE",
  0x03: "IRP_MJ_READ",
  0x04: "IRP_MJ_WRITE",
  0x05: "IRP_MJ_QUERY_INFORMATION",
  0x06: "IRP_MJ_SET_INFORMATION",
  0x0e: "IRP_MJ_DEVICE_CONTROL",
  0x0f: "IRP_MJ_INTERNAL_DEVICE_CONTROL",
  0x12: "IRP_MJ_CLEANUP",
});
