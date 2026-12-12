"""Open an Autopilot audit-log export with the customer's X-Wing seed and
check its hash chain. Needs only Python's cryptography (HPKE).
usage: audit_decrypt.py SEED_HEX MANIFEST.json BATCH.hpke"""
import hashlib, json, sys
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

seed = bytes.fromhex(sys.argv[1])
m = json.load(open(sys.argv[2]))
exp = hashlib.shake_256(seed).digest(96)
key = hpke.MLKEM768X25519PrivateKey(mlkem.MLKEM768PrivateKey.from_seed_bytes(exp[:64]), x25519.X25519PrivateKey.from_private_bytes(exp[64:]))
suite = hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
plain = suite.decrypt(open(sys.argv[3], "rb").read(), key, info=m["info"].encode())
assert hashlib.sha256(plain).hexdigest() == m["plain_sha256"], "plaintext hash"
prev = bytes.fromhex(m["prev_hash"])
lines = plain.split(b"\n")[:-1]
for i, line in enumerate(lines):
    rec = json.loads(line)
    assert rec["seq"] == m["from"] + i and rec["prev"] == prev.hex(), "line %d does not link" % (i + 1)
    prev = hashlib.sha256(prev + line).digest()
assert prev.hex() == m["head_hash"], "head"
print("OK %d events %d..%d, head %s" % (len(lines), m["from"], m["to"], prev.hex()[:16]))
