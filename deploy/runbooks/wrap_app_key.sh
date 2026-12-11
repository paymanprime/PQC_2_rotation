#!/bin/sh
# Wrap the GitHub App's private key for import into KMS with the
# RSA_AES_KEY_WRAP_SHA_256 wrapping algorithm:
#   1. a fresh AES-256 key wraps the PKCS#8 DER key (AES key wrap with
#      padding, RFC 5649);
#   2. KMS's RSA-4096 wrapping public key encrypts the AES key (RSA-OAEP,
#      SHA-256, MGF1 SHA-256);
#   3. the two are concatenated, encrypted AES key first.
# Usage: wrap_app_key.sh app.pem WrappingPublicKey.der out.bin
# Run on an operator's machine in a RAM-backed directory; it leaves nothing
# but out.bin behind.
set -eu
pem=$1 wrapping=$2 out=$3
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
openssl pkcs8 -topk8 -inform PEM -outform DER -nocrypt -in "$pem" -out "$tmp/key.der"
openssl rand -out "$tmp/aes.bin" 32
openssl enc -id-aes256-wrap-pad -K "$(od -An -tx1 -v "$tmp/aes.bin" | tr -d ' \n')" -iv A65959A6 \
  -in "$tmp/key.der" -out "$tmp/wrapped.bin"
openssl pkeyutl -encrypt -pubin -keyform DER -inkey "$wrapping" -in "$tmp/aes.bin" -out "$tmp/aes.enc" \
  -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256
cat "$tmp/aes.enc" "$tmp/wrapped.bin" > "$out"
