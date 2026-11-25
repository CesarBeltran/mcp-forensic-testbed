#!/usr/bin/env python3
"""
AgentDFIR Phase 2 — Ed25519 key generator for the external anchor (run on VM-forensics).

Key management is kept SEPARATE from the anchor service, so you control when the
key is created and where it lives. Run this once; keep the private file (0600) off
the victim host; publish the .pub with the paper's artifact so anyone can verify
anchor receipts offline.

Usage:
  python3 anchor_keygen.py --key anchor_ed25519.key
  python3 anchor_keygen.py --key /secure/path/anchor_ed25519.key --pub anchor_ed25519.pub
  python3 anchor_keygen.py --key anchor_ed25519.key --force     # overwrite existing

Outputs:
  <key>       private key, hex, chmod 600  (keep secret, never copy to VM-victim)
  <key>.pub   public key, hex              (publish; used by verify_chain.py --pubkey)
"""
from __future__ import annotations

import argparse
import hashlib
import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding, PrivateFormat, PublicFormat, NoEncryption,
)


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate the Ed25519 anchor key pair")
    ap.add_argument("--key", default="anchor_ed25519.key", help="output path for the PRIVATE key")
    ap.add_argument("--pub", default=None, help="output path for the public key (default: <key>.pub)")
    ap.add_argument("--force", action="store_true", help="overwrite an existing private key")
    args = ap.parse_args()

    pub_path = args.pub or (args.key + ".pub")
    if os.path.exists(args.key) and not args.force:
        raise SystemExit(f"refusing to overwrite existing key: {args.key}  (use --force)")

    priv = Ed25519PrivateKey.generate()
    raw = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    with open(args.key, "w", encoding="utf-8") as fh:
        fh.write(raw.hex() + "\n")
    os.chmod(args.key, 0o600)

    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    with open(pub_path, "w", encoding="utf-8") as fh:
        fh.write(pub_raw.hex() + "\n")
    key_id = hashlib.sha256(pub_raw).hexdigest()[:16]

    print(f"private key : {args.key}  (chmod 600 -- keep secret, never copy to VM-victim)")
    print(f"public key  : {pub_path}  (publish with the artifact)")
    print(f"key_id      : {key_id}")
    print(f"pubkey_hex  : {pub_raw.hex()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
