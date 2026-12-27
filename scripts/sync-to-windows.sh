#!/usr/bin/env bash
# Mandatory SSoT (WSL2) -> Windows Visual Studio 2022 Projects Mirror Sync
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DST="/mnt/c/Users/dev360_03/Documents/Visual Studio 2022/Projects/LocomoKeylocker-Desktop"

mkdir -p "$DST"

if command -v rsync >/dev/null 2>&1; then
  rsync -a --delete \
    --exclude='.git/' \
    --exclude='.vs/' \
    --exclude='bin/' \
    --exclude='obj/' \
    --exclude='dist/' \
    --exclude='TestResults/' \
    --exclude='*.user' \
    --exclude='*.lklvault' \
    --exclude='*.lklvault.bak.*' \
    "$SRC/" "$DST/"
else
  # Fallback if rsync is unavailable
  python3 - "$SRC" "$DST" <<'PY'
import shutil, sys
from pathlib import Path

src, dst = Path(sys.argv[1]), Path(sys.argv[2])
skip_dirs = {".git", ".vs", "bin", "obj", "TestResults"}

def copy_tree(s: Path, d: Path):
    d.mkdir(parents=True, exist_ok=True)
    src_names = set()
    for item in s.iterdir():
        if item.name in skip_dirs or item.name.endswith((".user", ".lklvault")) or ".lklvault.bak." in item.name:
            continue
        src_names.add(item.name)
        target = d / item.name
        if item.is_dir():
            copy_tree(item, target)
        else:
            shutil.copy2(item, target)
    for existing in d.iterdir():
        if existing.name in skip_dirs or existing.name.endswith((".user", ".lklvault")):
            continue
        if existing.name not in src_names:
            if existing.is_dir():
                shutil.rmtree(existing)
            else:
                existing.unlink()

copy_tree(src, dst)
PY
fi

echo "[sync-to-windows] Mirrored OK: $SRC -> $DST"
