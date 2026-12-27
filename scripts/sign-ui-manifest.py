#!/usr/bin/env python3
"""Rebuild ui-schemas/manifest.json SHA-256 digests and optionally sign with an Ed25519 private key.

Usage:
  ./scripts/sign-ui-manifest.py
  ./scripts/sign-ui-manifest.py --private-key /secure/path/ed25519.key
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "src" / "LocomoKeyLocker.Desktop" / "ui-schemas"


def canonical_manifest_bytes(manifest: dict) -> bytes:
    lines = [
        f"v={manifest['manifest_version']}",
        f"pack={manifest['schema_pack_version']}",
        f"by={manifest['signed_by']}",
    ]
    for entry in sorted(manifest["files"], key=lambda x: x["id"]):
        norm_path = entry["path"].replace("\\", "/")
        lines.append(f"{entry['id']}|{norm_path}|{entry['sha256'].strip().lower()}")
    return "\n".join(lines).encode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", default="2026.12.27")
    parser.add_argument("--private-key", default=None, help="Raw 32-byte Ed25519 private key file (kept outside Git)")
    args = parser.parse_args()

    files = []
    for p in sorted(ROOT.rglob("*.json")):
        if p.name == "manifest.json":
            continue
        raw = p.read_bytes()
        doc = json.loads(raw.decode("utf-8"))
        files.append({
            "id": doc["schema_id"],
            "path": p.relative_to(ROOT).as_posix(),
            "sha256": hashlib.sha256(raw).hexdigest(),
        })

    manifest: dict = {
        "manifest_version": "1.0",
        "schema_pack_version": args.version,
        "signed_by": "locomo-official-ed25519",
        "signature_b64": None,
        "files": files,
    }

    if args.private_key:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        priv_bytes = Path(args.private_key).read_bytes()
        key = Ed25519PrivateKey.from_private_bytes(priv_bytes)
        sig = key.sign(canonical_manifest_bytes(manifest))
        manifest["signature_b64"] = base64.b64encode(sig).decode("ascii")

    out_path = ROOT / "manifest.json"
    out_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"[sign-ui-manifest] Updated {out_path} ({len(files)} schemas, signed={bool(manifest['signature_b64'])})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
