"""Tests for agreement.py: the independent derivation on a synthetic PKI."""

import datetime
import os
import sys
import unittest

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

import agreement  # noqa: E402

NOW = datetime.datetime(2026, 12, 11, tzinfo=datetime.timezone.utc)


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make(subject, key, issuer_name, issuer_key, ca=True):
    b = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(issuer_name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(NOW).not_valid_after(NOW + datetime.timedelta(days=900))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    return b.sign(issuer_key, hashes.SHA384())


class Derivation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        k384, k256 = ec.generate_private_key(ec.SECP384R1()), ec.generate_private_key(ec.SECP256R1())
        ca384k, ca256k, leafk = ec.generate_private_key(ec.SECP384R1()), ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
        cls.r384 = make("Root P-384", k384, name("Root P-384"), k384)
        cls.r256 = make("Root P-256", k256, name("Root P-256"), k256)
        cls.ca384 = make("Issuing CA P-384", ca384k, name("Root P-384"), k384)
        # A cross-certificate: the same name and key, signed by the P-256 root.
        cls.ca384x = make("Issuing CA P-384", ca384k, name("Root P-256"), k256)
        cls.ca256 = make("Issuing CA P-256", ca256k, name("Root P-384"), k384)
        cls.leaf = make("shop.example.com", leafk, name("Issuing CA P-384"), ca384k, ca=False)
        cls.leaf256 = make("shop.example.com", leafk, name("Issuing CA P-256"), ca256k, ca=False)
        cls.roots = [cls.r384, cls.r256]

    def test_verdicts(self):
        cases = {
            "pass": [self.leaf, self.ca384],
            "fail": [self.leaf256, self.ca256],
            "fail (cross-certificate only)": [self.leaf, self.ca384x],
            "pass-with-warning": [self.leaf, self.ca384, self.ca384x],
            "incomplete": [self.leaf],
        }
        for label, served in cases.items():
            want = label.split(" ")[0]
            got, _ = agreement.derive(served, self.roots)
            self.assertEqual(got, want, label)

    def test_out_of_order_and_unrelated(self):
        # An unrelated P-256 CA served before the real issuer changes nothing.
        got, ps = agreement.derive([self.leaf, self.ca256, self.ca384], self.roots)
        self.assertEqual(got, "pass")
        self.assertEqual(len(ps), 1)

    def test_split_pem_and_keys(self):
        pem = b"junk\n" + b"".join(c.public_bytes(serialization.Encoding.PEM) for c in (self.leaf, self.ca384)) + b"tail"
        certs = agreement.split_pem(pem)
        self.assertEqual(len(certs), 2)
        self.assertTrue(agreement.is_p256(self.ca256))
        self.assertFalse(agreement.is_p256(self.ca384))
        self.assertEqual(agreement.key_name(self.ca384), "ECDSA P-384")

    def test_compare(self):
        self.assertEqual(agreement.compare("pass", "pass"), "agree")
        self.assertTrue(agreement.compare("at-risk", "incomplete").startswith("explain"))
        self.assertTrue(agreement.compare("fail", "pass", "no path is valid on the deadline: a certificate in the chain expires first").startswith("explain"))
        self.assertEqual(agreement.compare("pass", "fail"), "DISAGREE")

    def test_real_root_store_parses(self):
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "..", "..", "internal", "chain", "chromeroots", "root_store.certs"), "rb") as f:
            roots = agreement.split_pem(f.read())
        self.assertEqual(len(roots), 95)
        self.assertEqual(sum(agreement.is_p256(r) for r in roots), 3)


if __name__ == "__main__":
    unittest.main()
