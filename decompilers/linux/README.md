# Linux Reversing Workspace (`decompilers/linux`)

Place Linux binaries here (ELF executables, `.so` shared objects).

### Useful Commands

```powershell
# 1. Triage ELF binary
npm run ctf -- inspect decompilers/linux/<target_elf>

# 2. Decompile main function to C pseudocode
npm run ctf -- decompile decompilers/linux/<target_elf> main

# 3. Disassemble instructions
npm run ctf -- disasm decompilers/linux/<target_elf> main

# 4. Search strings
npm run ctf -- strings decompilers/linux/<target_elf> "CTF{"

# 5. Generate pwntools/z3 solver template
npm run ctf -- template decompilers/linux/<target_elf>
```
