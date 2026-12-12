"""Makes and checks ML-DSA JWTs for the token-size test.
usage: jws_mldsa.py make ALG     -> prints the raw public key (hex) and a JWT
       jws_mldsa.py verify ALG PUBHEX JWT -> 'ok' or 'fail'"""
import base64, json, sys
from cryptography.hazmat.primitives.asymmetric import mldsa

CLS = {"ML-DSA-44": mldsa.MLDSA44PrivateKey, "ML-DSA-65": mldsa.MLDSA65PrivateKey, "ML-DSA-87": mldsa.MLDSA87PrivateKey}
PUB = {"ML-DSA-44": mldsa.MLDSA44PublicKey, "ML-DSA-65": mldsa.MLDSA65PublicKey, "ML-DSA-87": mldsa.MLDSA87PublicKey}
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
alg = sys.argv[2]
if sys.argv[1] == "make":
    k = CLS[alg].generate()
    header = {"alg": alg, "kid": "k-2027-pq", "typ": "JWT"}
    # A typical access token's claims: about 300 bytes of JSON.
    claims = {"iss": "https://auth.example.com", "sub": "user-4b1d2c", "aud": "api.example.com", "iat": 1806192000,
              "exp": 1806192900, "scope": "orders:read orders:write payments:read", "tenant": "acme", "jti": "0f4c9a7e-2d1b-4e8a-9c3f-5b6a7d8e9f01"}
    si = b64(json.dumps(header, separators=(",", ":")).encode()) + "." + b64(json.dumps(claims, separators=(",", ":")).encode())
    print(k.public_key().public_bytes_raw().hex())
    print(si + "." + b64(k.sign(si.encode())))
else:
    pub = PUB[alg].from_public_bytes(bytes.fromhex(sys.argv[3]))
    h, p, s = sys.argv[4].split(".")
    try:
        pub.verify(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)), (h + "." + p).encode())
        print("ok")
    except Exception:
        print("fail")
