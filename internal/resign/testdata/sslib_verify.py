"""Verify a DSSE envelope the way a securesystemslib consumer does.
usage: sslib_verify.py ENVELOPE.json ECDSA_PUB.pem KEYID
prints ACCEPT <keyids> or REJECT <ExceptionType>: <message>"""
import json, sys
from securesystemslib.dsse import Envelope
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from securesystemslib.signer import SSlibKey

try:
    env = Envelope.from_dict(json.load(open(sys.argv[1])))
    key = SSlibKey.from_crypto(load_pem_public_key(open(sys.argv[2], "rb").read()), keyid=sys.argv[3], scheme="ecdsa-sha2-nistp256")
    ok = env.verify([key], 1)
    print("ACCEPT", ",".join(k[:12] for k in ok))
except Exception as e:
    print("REJECT", type(e).__name__ + ":", str(e)[:120])
