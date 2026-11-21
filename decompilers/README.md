# Decompilers Workspace

This directory organizes target binaries and reversing artifacts across three platforms:

- **[`win/`](./win/)**: Windows executables (`.exe`, `.dll`, .NET binaries, PE targets).
- **[`and/`](./and/)**: Android applications (`.apk`, `.dex`, `.so` native libraries).
- **[`linux/`](./linux/)**: Linux binaries (`ELF`, shared libraries `.so`, shell/scripts).

---

## Quick Command Reference

Run commands from the repository root:

```powershell
# Windows target
npm run ctf -- inspect decompilers/win/<target.exe>
npm run ctf -- decompile decompilers/win/<target.exe> main

# Android target
npm run ctf -- inspect decompilers/and/<target.apk>

# Linux target
npm run ctf -- inspect decompilers/linux/<target.elf>
npm run ctf -- decompile decompilers/linux/<target.elf> main
```
