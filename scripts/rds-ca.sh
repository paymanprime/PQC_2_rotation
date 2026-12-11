#!/bin/sh
# Fetches the certificate bundle for Amazon RDS into build/, for the
# images, and checks that it is what it should be: certificates for RDS
# certificate authorities and nothing else. Database connections use it to
# verify the server's name (sslmode=verify-full).
#   scripts/rds-ca.sh fetch
set -eu
cd "$(dirname "$0")/.."
URL=https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
OUT=build/rds-global-bundle.pem
mkdir -p build
curl -fsS --proto '=https' --tlsv1.2 -o "$OUT.tmp" "$URL"
n=$(grep -c 'BEGIN CERTIFICATE' "$OUT.tmp" || true)
subjects=$(openssl crl2pkcs7 -nocrl -certfile "$OUT.tmp" | openssl pkcs7 -print_certs -noout | grep '^subject=')
other=$(printf '%s\n' "$subjects" | grep -vc 'Amazon RDS' || true)
if [ "$n" -lt 5 ] || [ "$other" != 0 ]; then
  echo "unexpected bundle: $n certificates, $other not for Amazon RDS" >&2
  exit 1
fi
mv "$OUT.tmp" "$OUT"
echo "rds bundle: $n certificates, sha256 $(sha256sum "$OUT" | cut -d' ' -f1)"
