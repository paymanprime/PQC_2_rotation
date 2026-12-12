#!/bin/sh
# Release build, run by the release workflow on a version tag. Produces the
# command-line tool for five platforms, the customer-side runner for Linux
# (amd64 and arm64), autopilot-verify for CI (Linux amd64 and arm64), an
# SBOM, SHA256SUMS over all of
# them, an ML-DSA-65 signature over SHA256SUMS made by an AWS KMS key that
# never leaves KMS, and a Sigstore bundle for SHA256SUMS tied to the release
# workflow's identity.
#   scripts/release/build.sh v0.1.0
set -eu
VERSION=${1:?usage: build.sh vX.Y.Z}
case "$VERSION" in v[0-9]*.[0-9]*.[0-9]*) ;; *) echo "version must look like v1.2.3" >&2; exit 2 ;; esac
KEY=${MLDSA_KEY:-alias/autopilot-release-mldsa65}
cd "$(dirname "$0")/../.."
rm -rf dist && mkdir dist
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  os=${target%/*}; arch=${target#*/}; ext=; [ "$os" = windows ] && ext=.exe
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=true \
    -ldflags "-s -w -X main.version=$VERSION" -o "dist/autopilot-$VERSION-$os-$arch$ext" ./cmd/autopilot
done
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=true \
    -ldflags "-s -w -X main.version=$VERSION" -o "dist/autopilot-runner-$VERSION-linux-$arch" ./cmd/runner
done
# autopilot-verify, the CI check (Stage 5), as the archives the GitHub
# Action and the GitLab component download and check against SHA256SUMS.
for arch in amd64 arm64; do
  b=$(mktemp -d)
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=true \
    -ldflags "-s -w -X main.version=$VERSION" -o "$b/autopilot-verify" ./cmd/autopilot-verify
  tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 -C "$b" -cf - autopilot-verify | gzip -n > "dist/autopilot-verify_${VERSION}_linux_$arch.tar.gz"
  rm -rf "$b"
done
go run github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0 app -main cmd/autopilot -json \
  -output "dist/autopilot-$VERSION-sbom.cdx.json" .
(cd dist && sha256sum autopilot-* > SHA256SUMS)
# KMS signs messages of at most 4,096 bytes directly (RAW); larger ones need
# the caller to compute ML-DSA's external mu. SHA256SUMS is far smaller.
[ "$(wc -c < dist/SHA256SUMS)" -le 4096 ] || { echo "SHA256SUMS too large for RAW signing" >&2; exit 1; }
aws kms sign --key-id "$KEY" --message fileb://dist/SHA256SUMS --message-type RAW \
  --signing-algorithm ML_DSA_SHAKE_256 --query Signature --output text | base64 -d > dist/SHA256SUMS.mldsa65
cosign sign-blob --yes --bundle dist/SHA256SUMS.sigstore.json dist/SHA256SUMS
ls -l dist
