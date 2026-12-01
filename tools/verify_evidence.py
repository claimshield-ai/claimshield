#!/usr/bin/env python3
"""Verify exported synthetic evidence locally. No network or signing key needed.

Install: pip install 'cryptography>=42,<47'
Export an API bundle as JSON; pin the expected public key fingerprint using an
independent trusted channel to prevent key-substitution attacks.
"""
import argparse
import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'python-risk'))
from investigation import verify_bundle, bundle_hash


def main():
    parser = argparse.ArgumentParser(description='Offline Ed25519 and Merkle verification')
    parser.add_argument('bundle', type=Path)
    parser.add_argument('--public-key-fingerprint', required=True,
                        help='Trusted SHA-256 fingerprint of Ed25519 public key (hex)')
    parser.add_argument('--previous-bundle', type=Path, help='Predecessor bundle JSON for chain verification')
    args = parser.parse_args()
    try:
        bundle = json.loads(args.bundle.read_text())
        prev = json.loads(args.previous_bundle.read_text()) if args.previous_bundle else None
        fp = args.public_key_fingerprint.strip().lower()
        if bundle.get('publicKeyFingerprint') != fp:
            print('INVALID: signer fingerprint does not match trusted fingerprint')
            return 1
        key_bytes = base64.b64decode(bundle['publicKey'], validate=True)
        if not verify_bundle(bundle, public_key=key_bytes, previous_bundle=prev):
            print('INVALID: signature, Merkle evidence, or predecessor integrity failed')
            return 1
        if bundle['payload']['previousBundleHash'] is not None and prev is None:
            print('PARTIAL: signature/Merkle OK, but chain link NOT verified; supply --previous-bundle')
            return 2
        if prev is not None and bundle['payload']['previousBundleHash'] is None:
            print('INVALID: supplied predecessor for a genesis bundle')
            return 1
        print('VALID: Ed25519 signature, Merkle evidence, and available chain linkage verified')
        print('Bundle SHA-256:', bundle_hash(bundle))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print('INVALID:', exc)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
