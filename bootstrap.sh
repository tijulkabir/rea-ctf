#!/usr/bin/env bash
set -e

echo "============================================================"
echo "   REA // TWO-MODE REVERSE ENGINEERING BOOTSTRAP (UNIX/KALI)"
echo "============================================================"

# 1. Check Node
echo "[1/6] Checking Node.js..."
node -v

# 2. Check Java
echo "[2/6] Checking Java JDK..."
if ! command -v java >/dev/null 2>&1; then
    echo "[!] Java not found in PATH. Ghidra requires JDK 21+."
else
    java -version 2>&1 | head -n 2
fi

# 3. Locate or Download Ghidra
echo "[3/6] Locating Ghidra..."
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FOUND_GHIDRA=""
for CAND in "$GHIDRA_INSTALL_DIR" "$SCRIPT_DIR/../ghidra" "$SCRIPT_DIR/ghidra" "/usr/share/ghidra" "/usr/lib/ghidra" "/opt/ghidra" "/usr/local/ghidra" "$HOME/ghidra"; do
    if [ -n "$CAND" ] && [ -f "$CAND/Ghidra/application.properties" ]; then
        FOUND_GHIDRA="$(cd "$CAND" && pwd)"
        export GHIDRA_INSTALL_DIR="$FOUND_GHIDRA"
        echo "[+] Found Ghidra at: $GHIDRA_INSTALL_DIR"
        break
    fi
done

if [ -z "$FOUND_GHIDRA" ]; then
    echo "[!] Ghidra not found in standard paths."
    if [ "$1" = "--auto-download" ] || [ -n "$AUTO_DOWNLOAD" ]; then
        echo "[*] Downloading official Ghidra 12.1.4 PUBLIC from GitHub..."
        ZIP_URL="https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.4_build/ghidra_12.1.4_PUBLIC_20241029.zip"
        TEMP_ZIP="/tmp/ghidra_12.1.4.zip"
        TEMP_EXTRACT="/tmp/ghidra_extract"
        curl -fSL "$ZIP_URL" -o "$TEMP_ZIP"
        mkdir -p "$TEMP_EXTRACT"
        unzip -q "$TEMP_ZIP" -d "$TEMP_EXTRACT"
        TARGET_DIR="$SCRIPT_DIR/../ghidra"
        mkdir -p "$TARGET_DIR"
        mv "$TEMP_EXTRACT"/*/* "$TARGET_DIR"/
        rm -rf "$TEMP_EXTRACT" "$TEMP_ZIP"
        export GHIDRA_INSTALL_DIR="$(cd "$TARGET_DIR" && pwd)"
        echo "[+] Ghidra installed to: $GHIDRA_INSTALL_DIR"
    else
        echo "[!] To auto-download Ghidra, run: ./bootstrap.sh --auto-download"
    fi
fi

# 4. Engine Detection (IDA / Binary Ninja)
echo "[4/6] Inspecting engines..."
mkdir -p "$SCRIPT_DIR/config"
if [ ! -f "$SCRIPT_DIR/config/ida-mcp.json" ]; then
    cat << 'EOF' > "$SCRIPT_DIR/config/ida-mcp.json"
{
  "mode": "attached",
  "protocol": "native",
  "url": "http://127.0.0.1:13337/mcp"
}
EOF
fi

# 5. Prepare PEP-668-safe CTF Python .venv
echo "[5/6] Preparing Python CTF virtualenv (.venv)..."
VENV_DIR="$SCRIPT_DIR/.venv"
if command -v python3 >/dev/null 2>&1; then
    if [ ! -x "$VENV_DIR/bin/python3" ]; then
        if python3 -m venv "$VENV_DIR" 2>/dev/null; then
            echo "[+] Created virtualenv at $VENV_DIR"
        else
            echo "[!] Could not create .venv (on Kali run: sudo apt install python3-venv python3-full)"
        fi
    fi
    if [ -x "$VENV_DIR/bin/pip" ]; then
        if [ "${SKIP_PY_INSTALL:-0}" != "1" ]; then
            "$VENV_DIR/bin/pip" install --upgrade pip >/dev/null 2>&1 || true
            "$VENV_DIR/bin/pip" install angr z3-solver pwntools yara-python capstone unicorn ropgadget pefile
        else
            echo "[*] SKIP_PY_INSTALL=1 set; skipping pip package installation."
        fi
    fi
else
    echo "[!] python3 not found; skipping .venv creation."
fi

# Check recommended Kali/Linux system utilities
echo "[*] Checking Kali/Linux CTF utilities..."
for TOOL in gdb patchelf pwninit one_gadget seccomp-tools upx ltrace strace dot jadx qemu-x86_64; do
    if command -v "$TOOL" >/dev/null 2>&1; then
        echo "  [+] $TOOL: $(command -v "$TOOL")"
    else
        echo "  [!] $TOOL missing (optional/recommended for full Pwn & Rev)"
    fi
done

# 6. Build REA runtime
echo "[6/6] Building REA runtime..."
npm ci
npm run build:cached
npm run ctf -- doctor

echo ""
echo "[+] REA Bootstrap Complete!"
echo "  - CTF Mode:    npm run ctf -- <command> [binary]"
echo "  - Modern Mode: node scripts/rea.mjs <command> [target]"
