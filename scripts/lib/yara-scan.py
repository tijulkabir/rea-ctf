#!/usr/bin/env python3
"""
REA // YARA Crypto Constant & Pattern Scanner
Scans binary artifacts for cryptographic tables, encoding alphabets, and flag signatures.
"""

import sys
import os
import argparse
import yara

BUILTIN_RULES = """
rule AES_SBox {
    meta:
        description = "Rijndael / AES Forward S-Box table"
    strings:
        $sbox = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 }
    condition:
        $sbox
}

rule AES_InvSBox {
    meta:
        description = "Rijndael / AES Inverse S-Box table"
    strings:
        $inv_sbox = { 52 09 6A D5 30 36 A5 38 BF 40 A3 9E 81 F3 D7 FB }
    condition:
        $inv_sbox
}

rule Base64_Alphabet {
    meta:
        description = "Standard Base64 encoding table"
    strings:
        $b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        $b64_url = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    condition:
        $b64 or $b64_url
}

rule MD5_Constants {
    meta:
        description = "MD5 initialization constants"
    strings:
        $init = { 01 23 45 67 89 AB CD EF FE DC BA 98 76 54 32 10 }
    condition:
        $init
}

rule SHA256_Constants {
    meta:
        description = "SHA-256 K constants"
    strings:
        $k = { 98 2F 8A 42 91 44 37 71 CF FB C0 B5 A5 DB B5 E9 }
    condition:
        $k
}

rule CTF_Flag_Markers {
    meta:
        description = "Common CTF flag prefixes"
    strings:
        $ctf1 = /CTF\\{[a-zA-Z0-9_!?-]{4,100}\\}/
        $ctf2 = /flag\\{[a-zA-Z0-9_!?-]{4,100}\\}/
        $ctf3 = /picoCTF\\{[a-zA-Z0-9_!?-]{4,100}\\}/
        $ctf4 = /HTB\\{[a-zA-Z0-9_!?-]{4,100}\\}/
        $ctf5 = /THM\\{[a-zA-Z0-9_!?-]{4,100}\\}/
    condition:
        any of ($ctf*)
}
"""

def main():
    parser = argparse.ArgumentParser(description="REA YARA Pattern Scanner")
    parser.add_argument("binary", help="Target binary to scan")
    parser.add_argument("--rules", default=None, help="Path to custom YARA rules file")
    args = parser.parse_args()

    if not os.path.isfile(args.binary):
        print(f"[-] Target binary not found: {args.binary}")
        sys.exit(1)

    print(f"[*] Scanning {args.binary} with YARA rules...")

    rules_source = BUILTIN_RULES
    if args.rules and os.path.isfile(args.rules):
        with open(args.rules, "r", encoding="utf-8", errors="ignore") as f:
            rules_source += "\n" + f.read()

    try:
        compiled = yara.compile(source=rules_source)
        matches = compiled.match(args.binary)
    except Exception as e:
        print(f"[-] YARA compilation/matching error: {e}")
        sys.exit(1)

    if not matches:
        print("[-] No known cryptographic constants or flag patterns detected.")
        return

    print("=" * 60)
    print(f"[+] Found {len(matches)} signature match(es):")
    print("=" * 60)
    for m in matches:
        desc = m.meta.get("description", "Pattern match")
        print(f"\n[+] Rule: {m.rule}")
        print(f"    Description: {desc}")
        for s in m.strings:
            if hasattr(s, "instances"):
                # yara-python >= 4.3: StringMatch(identifier, instances[offset, matched_data])
                hits = [(inst.offset, s.identifier, inst.matched_data) for inst in s.instances]
            else:
                # yara-python < 4.3: (offset, identifier, data) tuples
                hits = [(s[0], s[1], s[2])]
            for offset, ident, data in hits:
                preview = repr(data[:48])[1:-1]
                print(f"    - Offset: 0x{offset:X} | Ident: {ident} | Preview: {preview}")

if __name__ == "__main__":
    main()
