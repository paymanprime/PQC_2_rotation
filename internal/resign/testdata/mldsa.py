"""ML-DSA-65 for tests, standing in for KMS.
usage: mldsa.py keygen DIR          -> DIR/mldsa.key (PKCS#8), DIR/mldsa.pem (SPKI)
       mldsa.py sign KEY            -> signs stdin, signature to stdout
       mldsa.py verify PUB SIGFILE  -> verifies stdin; exit 0 if valid"""
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

if sys.argv[1] == "keygen":
    k = mldsa.MLDSA65PrivateKey.generate()
    d = sys.argv[2]
    open(d + "/mldsa.key", "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    open(d + "/mldsa.pem", "wb").write(k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
elif sys.argv[1] == "sign":
    k = serialization.load_pem_private_key(open(sys.argv[2], "rb").read(), None)
    sys.stdout.buffer.write(k.sign(sys.stdin.buffer.read()))
else:
    pub = serialization.load_pem_public_key(open(sys.argv[2], "rb").read())
    try:
        pub.verify(open(sys.argv[3], "rb").read(), sys.stdin.buffer.read())
    except Exception:
        sys.exit(1)
