#!/usr/bin/env python3
"""Compare the self-check's verdicts with an independent derivation.

Exit criterion 3 of the Stage 0 plan: for about 50 public sites chosen to
cover several CAs, the service's verdict must match a derivation made
without its code, or each difference must be explained before launch.

The derivation here shares nothing with the service: OpenSSL fetches the
chain (``openssl s_client -showcerts``), the ``cryptography`` package parses
the certificates and checks each signature, and the anchors are read from the
same Chrome Root Store file the service embeds. It builds every path from the
leaf through the served certificates to a root, and asks only whether any CA
certificate on each path has a P-256 key. It does not evaluate expiry, names,
key usage or root constraints; a difference caused by those is listed for a
person to explain.

    python3 scripts/validate/agreement.py \\
        --base https://staging.check.example.com \\
        --names scripts/validate/agreement-sites.txt \\
        --roots internal/chain/chromeroots/root_store.certs --out agreement.md

Needs: openssl on the PATH, and ``pip install cryptography``.
"""

import argparse
import json
import subprocess
import sys
import time
import urllib.parse
import urllib.request

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

PEM_BEGIN = b"-----BEGIN CERTIFICATE-----"
PEM_END = b"-----END CERTIFICATE-----"


def split_pem(data):
    """Every PEM certificate in data, in order, as cryptography objects."""
    out = []
    start = 0
    while True:
        i = data.find(PEM_BEGIN, start)
        if i < 0:
            return out
        j = data.find(PEM_END, i)
        if j < 0:
            return out
        block = data[i:j + len(PEM_END)]
        try:
            out.append(x509.load_pem_x509_certificate(block))
        except ValueError:
            pass
        start = j + len(PEM_END)


def is_p256(cert):
    key = cert.public_key()
    return isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)


def key_name(cert):
    key = cert.public_key()
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "ECDSA " + {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}.get(key.curve.name, key.curve.name)
    size = getattr(key, "key_size", None)
    return f"{type(key).__name__.replace('PublicKey', '').replace('_', '')} {size}" if size else type(key).__name__


def issued_by(child, parent):
    try:
        child.verify_directly_issued_by(parent)
        return True
    except Exception:  # name mismatch, bad signature, unsupported algorithm
        return False


def same(a, b):
    return a.tbs_certificate_bytes == b.tbs_certificate_bytes and a.signature == b.signature


def paths(served, roots, max_depth=6):
    """Every path leaf -> ... -> root through the served certificates.

    The leaf is served[0]. A root may also be served; it counts as a root.
    """
    if not served:
        return []
    leaf, cas = served[0], served[1:]
    found = []

    def walk(path):
        tip = path[-1]
        for r in roots:
            if issued_by(tip, r):
                found.append(path + [r])
        if len(path) >= max_depth:
            return
        for c in cas:
            if any(same(c, p) for p in path) or any(same(c, r) for r in roots):
                continue
            if issued_by(tip, c):
                walk(path + [c])

    walk([leaf])
    return found


def derive(served, roots):
    """The independent verdict: pass, pass-with-warning, fail or incomplete."""
    ps = paths(served, roots)
    if not ps:
        return "incomplete", ps
    good = [p for p in ps if not any(is_p256(c) for c in p[1:])]
    if len(good) == len(ps):
        return "pass", ps
    if good:
        return "pass-with-warning", ps
    return "fail", ps


def fetch_chain(host, timeout=15):
    proc = subprocess.run(
        ["openssl", "s_client", "-connect", f"{host}:443", "-servername", host, "-showcerts"],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    return split_pem(proc.stdout)


def service_verdict(base, host, timeout=30):
    url = base.rstrip("/") + "/api/v0/check?host=" + urllib.parse.quote(host)
    req = urllib.request.Request(url, headers={"User-Agent": "rotation-autopilot-agreement/1"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        rep = json.load(resp)
    reason = "; ".join(c.get("reason", "") for c in rep.get("chains") or [])
    return rep.get("verdict") or "(none: " + rep.get("problem", "") + ")", reason


def compare(service, independent, reason=""):
    """agree, or a note saying what a person has to explain."""
    if service == independent:
        return "agree"
    if service == "at-risk" and independent in ("fail", "incomplete"):
        return "explain: the service used a known intermediate that the server does not send"
    if service == "not-valid-now":
        return "explain: the chain fails today for a reason this derivation does not check (expiry, name, usage)"
    if "expires first" in reason or "replaced" in reason:
        return "explain: a certificate expires before the deadline"
    return "DISAGREE"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base", required=True, help="base URL of the deployed service")
    ap.add_argument("--names", required=True, help="file with one hostname per line")
    ap.add_argument("--roots", default="internal/chain/chromeroots/root_store.certs")
    ap.add_argument("--delay", type=float, default=7.0,
                    help="seconds between names; the public per-client limit is 10 a minute")
    ap.add_argument("--out", default="-", help="Markdown report (default: standard output)")
    args = ap.parse_args(argv)

    with open(args.roots, "rb") as f:
        roots = split_pem(f.read())
    names = [n.strip() for n in open(args.names) if n.strip() and not n.startswith("#")]

    rows = []
    for i, host in enumerate(names):
        if i:
            time.sleep(args.delay)
        try:
            served = fetch_chain(host)
            independent, ps = derive(served, roots)
            detail = " | ".join(" > ".join(key_name(c) for c in p[1:]) for p in ps) or "no path to a root"
        except Exception as e:  # noqa: BLE001 - reported, not fatal
            independent, detail = "error", str(e)
        try:
            svc, reason = service_verdict(args.base, host)
        except Exception as e:  # noqa: BLE001
            svc, reason = "error", str(e)
        rows.append((host, svc, independent, compare(svc, independent, reason), detail))

    disagree = sum(1 for r in rows if r[3] != "agree")
    lines = ["| Host | Service | Independent | Outcome | CA keys on each path |", "|---|---|---|---|---|"]
    lines += [f"| {h} | {s} | {d} | {o} | {k} |" for h, s, d, o, k in rows]
    lines.append("")
    lines.append(f"{len(rows) - disagree} of {len(rows)} agree; {disagree} to explain.")
    text = "\n".join(lines) + "\n"
    if args.out == "-":
        sys.stdout.write(text)
    else:
        with open(args.out, "w") as f:
            f.write(text)
        print(lines[-1])
    return 1 if any(r[3] == "DISAGREE" for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
