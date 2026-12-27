#!/usr/bin/env bash
# Publish LocomoKeyLocker.Desktop.exe + lkl-mcp.exe side-by-side into dist/win-x64/
# Usage: ./scripts/publish-windows.sh [--self-contained]
set -euo pipefail

SELF_CONTAINED="false"
for arg in "$@"; do
  case "$arg" in
    --self-contained) SELF_CONTAINED="true" ;;
    -h|--help)
      echo "Usage: ./scripts/publish-windows.sh [--self-contained]"
      exit 0
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
"$SCRIPT_DIR/sync-to-windows.sh"

WIN_ROOT="${WIN_ROOT:-C:\\Users\\dev360_03\\Documents\\Visual Studio 2022\\Projects\\LocomoKeylocker-Desktop}"
WIN_OUT="${WIN_ROOT}\\dist\\win-x64"

echo "[publish-windows] Publishing Desktop + lkl-mcp.exe (self-contained=${SELF_CONTAINED})..."
timeout 300 dotnet.exe publish "${WIN_ROOT}\\src\\LocomoKeyLocker.Desktop\\LocomoKeyLocker.Desktop.csproj" \
  -c Release -r win-x64 --self-contained "$SELF_CONTAINED" -o "$WIN_OUT" < /dev/null

timeout 180 dotnet.exe publish "${WIN_ROOT}\\src\\LklMcpShim\\LklMcpShim.csproj" \
  -c Release -r win-x64 --self-contained "$SELF_CONTAINED" -o "$WIN_OUT" < /dev/null

echo "[publish-windows] Done: $WIN_OUT"
