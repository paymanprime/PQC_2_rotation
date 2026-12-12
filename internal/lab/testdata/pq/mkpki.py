"""Builds the certificate hierarchies for the ML-DSA lab (Stage 4, S4.3).

usage: python3 -I mkpki.py OUTDIR

Writes, for each hierarchy, OUTDIR/<name>/{root.pem,issuer.pem,chain.pem,
leaf.pem,key.pem} and prints one JSON line per hierarchy with the DER size
of each certificate. Needs the 'cryptography' package with ML-DSA
(cryptography 47 or later; the lab has 50.0.1 with OpenSSL 4.0.2).
"""
import datetime, json, os, sys
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa

NOW = datetime.datetime.now(datetime.timezone.utc)
NAME = "svc.lab.test"
KEYS = {
    "p256": lambda: ec.generate_private_key(ec.SECP256R1()),
    "p384": lambda: ec.generate_private_key(ec.SECP384R1()),
    "mldsa44": mldsa.MLDSA44PrivateKey.generate,
    "mldsa65": mldsa.MLDSA65PrivateKey.generate,
    "mldsa87": mldsa.MLDSA87PrivateKey.generate,
}
# name: (root, issuer, leaf) key types. "mixed" reuses the "pq" root and
# issuer and only changes the leaf key, as a new ML-DSA hierarchy would when
# it issues to a server that cannot yet hold an ML-DSA key.
HIERARCHIES = {
    "ec": ("p384", "p384", "p256"),           # today's classical hierarchy
    "pq": ("mldsa87", "mldsa65", "mldsa65"),  # the target: ML-DSA throughout
    "mixed": ("pq", "pq", "p256"),            # ML-DSA CAs, classical leaf key
    "pq44": ("mldsa65", "mldsa44", "mldsa44"),  # smallest ML-DSA chain
}


def cert(subject, issuer, pub, key, ca, days):
    b = (x509.CertificateBuilder()
         .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
         .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
         .public_key(pub).serial_number(x509.random_serial_number())
         .not_valid_before(NOW - datetime.timedelta(hours=1))
         .not_valid_after(NOW + datetime.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False))
    if ca:
        b = b.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
    else:
        b = (b.add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
             .add_extension(x509.SubjectAlternativeName([x509.DNSName(NAME)]), critical=False))
    h = hashes.SHA384() if isinstance(key, ec.EllipticCurvePrivateKey) else None
    return b.sign(key, h)


def pem(c):
    return c.public_bytes(serialization.Encoding.PEM)


def der_len(c):
    return len(c.public_bytes(serialization.Encoding.DER))


def main(out):
    cas = {}
    for name, (rt, it, lt) in HIERARCHIES.items():
        d = os.path.join(out, name)
        os.makedirs(d, exist_ok=True)
        if rt in cas:  # share the CAs of another hierarchy
            root, rk, issuer, ik = cas[rt]
        else:
            rk, ik = KEYS[rt](), KEYS[it]()
            root = cert(name + " root", name + " root", rk.public_key(), rk, True, 3650)
            issuer = cert(name + " issuer", name + " root", ik.public_key(), rk, True, 1825)
            cas[name] = (root, rk, issuer, ik)
        lk = KEYS[lt]()
        leaf = cert(NAME, issuer.subject.rfc4514_string()[3:], lk.public_key(), ik, False, 30)
        open(os.path.join(d, "root.pem"), "wb").write(pem(root))
        open(os.path.join(d, "issuer.pem"), "wb").write(pem(issuer))
        open(os.path.join(d, "leaf.pem"), "wb").write(pem(leaf))
        open(os.path.join(d, "chain.pem"), "wb").write(pem(leaf) + pem(issuer))
        open(os.path.join(d, "key.pem"), "wb").write(lk.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        print(json.dumps({"name": name, "keys": [type(root.public_key()).__name__, type(issuer.public_key()).__name__, lt],
                          "root": der_len(root), "issuer": der_len(issuer), "leaf": der_len(leaf)}))


if __name__ == "__main__":
    main(sys.argv[1])
