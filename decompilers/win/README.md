# Windows Reversing Workspace (`decompilers/win`)

Place target Windows binaries here (`.exe`, `.dll`, `.sys`).

### Useful Commands

```powershell
# 1. Triage binary
npm run ctf -- inspect decompilers/win/<target.exe>

# 2. Decompile entrypoint or main function
npm run ctf -- decompile decompilers/win/<target.exe> main

# 3. Disassemble function
npm run ctf -- disasm decompilers/win/<target.exe> main

# 4. Search strings
npm run ctf -- strings decompilers/win/<target.exe> "key"
```
