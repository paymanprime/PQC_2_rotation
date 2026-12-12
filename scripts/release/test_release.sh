#!/bin/sh
# Exercises release verification end to end with a local ML-DSA-65 key
# standing in for the KMS key: build, sum, sign, verify, then tamper with a
# file, with SHA256SUMS, and with the signature, and use the wrong key.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT
mkdir "$w/dist"
(cd "$root" && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=v0.1.0" -o "$w/dist/autopilot-v0.1.0-linux-amd64" ./cmd/autopilot)
(cd "$root" && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=v0.1.0" -o "$w/dist/autopilot-runner-v0.1.0-linux-amd64" ./cmd/runner)
mkdir "$w/vb"
(cd "$root" && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=v0.1.0" -o "$w/vb/autopilot-verify" ./cmd/autopilot-verify)
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 -C "$w/vb" -cf - autopilot-verify | gzip -n > "$w/dist/autopilot-verify_v0.1.0_linux_amd64.tar.gz"
echo '{"bomFormat":"CycloneDX"}' > "$w/dist/autopilot-v0.1.0-sbom.cdx.json"
(cd "$w/dist" && sha256sum autopilot-* > SHA256SUMS)
python3 -I - "$w" <<'PY'
import sys
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives import serialization
w = sys.argv[1]
for name in ("release", "other"):
    k = mldsa.MLDSA65PrivateKey.generate()
    pub = k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    open(f"{w}/{name}-mldsa65.der", "wb").write(pub)
    if name == "release":
        sig = k.sign(open(w + "/dist/SHA256SUMS", "rb").read())  # pure ML-DSA, empty context, as KMS signs RAW messages
        open(w + "/dist/SHA256SUMS.mldsa65", "wb").write(sig)
        print(f"public key {len(pub)} bytes DER, signature {len(sig)} bytes")
PY
v() { key=$1; shift; python3 -I "$here/verify_release.py" "$w/$key" "$w/dist/SHA256SUMS" "$w/dist/SHA256SUMS.mldsa65" "$@"; }
v release-mldsa65.der "$w"/dist/autopilot-v0.1.0-linux-amd64 "$w"/dist/autopilot-runner-v0.1.0-linux-amd64 "$w"/dist/autopilot-v0.1.0-sbom.cdx.json
[ "$("$w"/dist/autopilot-runner-v0.1.0-linux-amd64 version)" = v0.1.0 ] || { echo "FAIL: the runner does not report its version"; exit 1; }
# The CI check's archive, as the GitHub Action and the GitLab component use it.
mkdir "$w/ci"
(cd "$w/dist" && grep ' autopilot-verify_v0.1.0_linux_amd64.tar.gz$' SHA256SUMS | sed "s#  #  $w/dist/#" | sha256sum -c -) >/dev/null
tar -xzf "$w/dist/autopilot-verify_v0.1.0_linux_amd64.tar.gz" -C "$w/ci" autopilot-verify
[ "$("$w"/ci/autopilot-verify -version)" = v0.1.0 ] || { echo "FAIL: autopilot-verify archive"; exit 1; }
echo "autopilot-verify archive checks and runs: ok"
echo "runner reports its version: ok"
if v other-mldsa65.der "$w"/dist/autopilot-v0.1.0-linux-amd64 >/dev/null; then echo "FAIL: wrong key accepted"; exit 1; fi
echo "wrong key rejected: ok"
cp "$w/dist/autopilot-v0.1.0-sbom.cdx.json" "$w/sbom.orig"
printf 'x' >> "$w/dist/autopilot-v0.1.0-sbom.cdx.json"
if v release-mldsa65.der "$w"/dist/autopilot-v0.1.0-sbom.cdx.json >/dev/null; then echo "FAIL: tampered file accepted"; exit 1; fi
echo "tampered file rejected: ok"
cp "$w/sbom.orig" "$w/dist/autopilot-v0.1.0-sbom.cdx.json"
cp "$w/dist/SHA256SUMS" "$w/sums.orig"
sed -i 's/^\(.\)/0/' "$w/dist/SHA256SUMS"
if v release-mldsa65.der "$w"/dist/autopilot-v0.1.0-linux-amd64 >/dev/null; then echo "FAIL: tampered SHA256SUMS accepted"; exit 1; fi
echo "tampered SHA256SUMS rejected: ok"
cp "$w/sums.orig" "$w/dist/SHA256SUMS"
python3 -I -c "import sys; p=sys.argv[1]; b=bytearray(open(p,'rb').read()); b[100]^=1; open(p,'wb').write(b)" "$w/dist/SHA256SUMS.mldsa65"
if v release-mldsa65.der "$w"/dist/autopilot-v0.1.0-linux-amd64 >/dev/null; then echo "FAIL: altered signature accepted"; exit 1; fi
echo "altered signature rejected: ok"
