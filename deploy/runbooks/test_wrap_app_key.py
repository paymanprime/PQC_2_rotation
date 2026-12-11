"""Checks wrap_app_key.sh the way KMS reads its output.

KMS's RSA_AES_KEY_WRAP_SHA_256 expects the AES key encrypted with the
wrapping public key (RSA-OAEP, SHA-256, MGF1 SHA-256), followed by the key
material wrapped with that AES key (AES key wrap with padding, RFC 5649).
This test makes a wrapping key pair standing in for KMS's, runs the script
on a fresh RSA key, unwraps the output with the private half, and checks
that it is the PKCS#8 DER of the original key.

    python -m unittest discover -s deploy/runbooks
"""

import os
import pathlib
import subprocess
import tempfile
import unittest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap_with_padding

HERE = pathlib.Path(__file__).resolve().parent


class WrapTest(unittest.TestCase):
    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            app = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            (d / "app.pem").write_bytes(app.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
            kms = rsa.generate_private_key(public_exponent=65537, key_size=4096)
            (d / "wrapping.der").write_bytes(kms.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
            subprocess.run(["sh", str(HERE / "wrap_app_key.sh"), str(d / "app.pem"), str(d / "wrapping.der"), str(d / "out.bin")],
                           check=True, cwd=d)
            out = (d / "out.bin").read_bytes()
            self.assertEqual(sorted(p.name for p in d.iterdir()), ["app.pem", "out.bin", "wrapping.der"],
                             "the script left files behind")
            aes = kms.decrypt(out[:512], padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
            self.assertEqual(len(aes), 32)
            material = aes_key_unwrap_with_padding(aes, out[512:])
            want = app.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            self.assertEqual(material, want)


if __name__ == "__main__":
    unittest.main()
