"""HPKE MLKEM768-X25519 with Python's cryptography, for the interop test.
usage: pyhpke.py seal MLKEMSEED_HEX X25519_HEX AEAD INFO_HEX   (plaintext on stdin, message on stdout)
       pyhpke.py open MLKEMSEED_HEX X25519_HEX AEAD INFO_HEX   (message on stdin, plaintext on stdout)"""
import sys
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

op, ms, xs, aead, info = sys.argv[1], bytes.fromhex(sys.argv[2]), bytes.fromhex(sys.argv[3]), sys.argv[4], bytes.fromhex(sys.argv[5])
key = hpke.MLKEM768X25519PrivateKey(mlkem.MLKEM768PrivateKey.from_seed_bytes(ms), x25519.X25519PrivateKey.from_private_bytes(xs))
suite = hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, {"128": hpke.AEAD.AES_128_GCM, "256": hpke.AEAD.AES_256_GCM}[aead])
data = sys.stdin.buffer.read()
if op == "seal":
    sys.stdout.buffer.write(suite.encrypt(data, key.public_key(), info=info))
else:
    sys.stdout.buffer.write(suite.decrypt(data, key, info=info))
