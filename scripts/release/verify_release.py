#!/usr/bin/env python3
"""Verify an autopilot release without trusting the download site.

usage: verify_release.py PUBLIC_KEY SHA256SUMS SHA256SUMS.mldsa65 FILE...

1. The ML-DSA-65 signature over SHA256SUMS must verify under the published
   public key (DER or PEM SubjectPublicKeyInfo; AWS KMS GetPublicKey returns
   DER).
2. Each FILE's SHA-256 must match its line in SHA256SUMS.

Needs the Python 'cryptography' package with ML-DSA support (50.0 or later).
"""
import hashlib
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import load_der_public_key, load_pem_public_key


def load_key(path):
    data = open(path, "rb").read()
    key = load_pem_public_key(data) if data.startswith(b"-----BEGIN") else load_der_public_key(data)
    if not isinstance(key, mldsa.MLDSA65PublicKey):
        raise SystemExit(f"FAIL: {path} is not an ML-DSA-65 public key")
    return key


def main(argv):
    if len(argv) < 5:
        print(__doc__)
        return 2
    key = load_key(argv[1])
    sums = open(argv[2], "rb").read()
    sig = open(argv[3], "rb").read()
    try:
        key.verify(sig, sums)
    except InvalidSignature:
        print("FAIL: SHA256SUMS signature does not verify")
        return 1
    listed = {}
    for line in sums.decode().splitlines():
        digest, name = line.split(None, 1)
        listed[name.lstrip("*")] = digest
    for path in argv[4:]:
        name = path.replace("\\", "/").rsplit("/", 1)[-1]
        h = hashlib.sha256(open(path, "rb").read()).hexdigest()
        if listed.get(name) != h:
            print(f"FAIL: {name} does not match SHA256SUMS")
            return 1
        print(f"ok   {name}")
    print("release verified: ML-DSA-65 signature and checksums")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
