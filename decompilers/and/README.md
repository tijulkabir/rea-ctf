# Android Reversing Workspace (`decompilers/and`)

Place Android targets here (`.apk`, `.xapk`, `.dex`, `.so` JNI libraries).

### Useful Commands

```powershell
# 1. Triage package / binary
npm run ctf -- inspect decompilers/and/<target.apk>

# 2. Decompile native JNI .so libraries
npm run ctf -- decompile decompilers/and/libnative-lib.so Java_com_example_MainActivity_validateKey

# 3. Search strings in APK or native library
npm run ctf -- strings decompilers/and/<target.apk> "flag{"
```
