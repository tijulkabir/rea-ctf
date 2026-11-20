/**
 * Frida Recipe: dump-crypto-keys
 * Intercepts common symmetric cipher setup routines to extract keys & IVs.
 */

function dumpHex(ptrVal, length) {
  if (ptrVal.isNull()) return "(null)";
  try {
    const bytes = ptrVal.readByteArray(length);
    const u8 = new Uint8Array(bytes);
    return Array.from(u8)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join(" ");
  } catch (e) {
    return "(unreadable)";
  }
}

// OpenSSL AES_set_encrypt_key(const unsigned char *userKey, const int bits, AES_KEY *key)
const aesKeyPtr = Module.findExportByName(null, "AES_set_encrypt_key");
if (aesKeyPtr) {
  Interceptor.attach(aesKeyPtr, {
    onEnter(args) {
      const bits = args[1].toInt32();
      const byteLen = Math.floor(bits / 8);
      console.log(`[+] AES_set_encrypt_key called (${bits}-bit):`);
      console.log(`    Key bytes: ${dumpHex(args[0], byteLen)}`);
    },
  });
}

// OpenSSL EVP_EncryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type, ENGINE *impl, const unsigned char *key, const unsigned char *iv)
const evpInitPtr = Module.findExportByName(null, "EVP_EncryptInit_ex");
if (evpInitPtr) {
  Interceptor.attach(evpInitPtr, {
    onEnter(args) {
      console.log("[+] EVP_EncryptInit_ex called:");
      console.log(`    Key: ${dumpHex(args[3], 32)}`);
      console.log(`    IV:  ${dumpHex(args[4], 16)}`);
    },
  });
}

// RC4_set_key(RC4_KEY *key, int len, const unsigned char *data)
const rc4KeyPtr = Module.findExportByName(null, "RC4_set_key");
if (rc4KeyPtr) {
  Interceptor.attach(rc4KeyPtr, {
    onEnter(args) {
      const len = args[1].toInt32();
      console.log(`[+] RC4_set_key called (len=${len}):`);
      console.log(`    Key: ${dumpHex(args[2], Math.min(len, 64))}`);
    },
  });
}

console.log("[*] Frida: Cryptographic key dumping hooks active.");
