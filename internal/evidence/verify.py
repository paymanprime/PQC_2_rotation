#!/usr/bin/env python3
"""Verifies an evidence export from Rotation Autopilot.

usage: python3 verify.py EXPORT_DIR

Checks, without trusting anything else in the export:
  1. every record links to the one before it (SHA-256 of the previous
     hash and the record's bytes), with sequence numbers 1, 2, 3, ...;
  2. every record is in RFC 8785 canonical form (if the 'rfc8785'
     package is installed; otherwise this check is skipped and said so);
  3. the signed head names the last record's hash and the record count;
  4. the head's ECDSA P-384 signature (SHA-384) and ML-DSA-65 signature
     verify with the public keys in the export, whose fingerprints should
     be compared with the ones the vendor publishes.
Needs the 'cryptography' package (version 47 or later for ML-DSA).
"""
import base64, hashlib, json, os, sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

try:
    import rfc8785
except ImportError:  # pragma: no cover
    rfc8785 = None


def fail(msg):
    print("FAIL", msg)
    sys.exit(1)


def main(d):
    raw = open(os.path.join(d, "records.jsonl"), "rb").read()
    lines = [l for l in raw.split(b"\n") if l]
    prev = bytes(32)
    for i, line in enumerate(lines, 1):
        rec = json.loads(line)
        if rfc8785 is not None and rfc8785.dumps(rec) != line:
            fail(f"record {i}: not in canonical form")
        if rec.get("seq") != i:
            fail(f"record {i}: sequence number {rec.get('seq')}")
        if rec.get("prev") != prev.hex():
            fail(f"record {i}: does not link to the record before it")
        prev = hashlib.sha256(prev + line).digest()
    signed = json.load(open(os.path.join(d, "head.json")))
    head = signed["head"]
    if head["seq"] != len(lines):
        fail(f"head: signed for {head['seq']} records, {len(lines)} present")
    if head["hash"] != prev.hex():
        fail("head: hash does not match the last record")
    if rfc8785 is not None:
        hb = rfc8785.dumps(head)
    else:  # the head holds only ASCII strings and integers
        hb = json.dumps(head, sort_keys=True, separators=(",", ":")).encode()
    p384 = serialization.load_pem_public_key(open(os.path.join(d, "ecdsa_p384.pem"), "rb").read())
    try:
        p384.verify(base64.b64decode(signed["ecdsa_p384"]), hb, ec.ECDSA(hashes.SHA384()))
    except Exception:
        fail("head: ECDSA P-384 signature does not verify")
    mldsa = serialization.load_pem_public_key(open(os.path.join(d, "ml_dsa_65.pem"), "rb").read())
    try:
        mldsa.verify(base64.b64decode(signed["ml_dsa_65"]), hb)
    except Exception:
        fail("head: ML-DSA-65 signature does not verify")
    for name in ("ecdsa_p384.pem", "ml_dsa_65.pem"):
        der = serialization.load_pem_public_key(open(os.path.join(d, name), "rb").read()).public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        print(f"key {name}: SHA-256 {hashlib.sha256(der).hexdigest()}")
    print(f"OK {len(lines)} records, head {head['hash'][:16]}..., signed {head['at']}"
          + ("" if rfc8785 else " (canonical form not checked: rfc8785 not installed)"))


if __name__ == "__main__":
    main(sys.argv[1])
