#!/bin/sh
# Smoke test after a deploy: health, a refused input, our own domain passes,
# and the service negotiates hybrid key exchange with a hybrid-capable client.
set -eu
base="$1"
host=$(echo "$base" | sed 's#https://##')
curl -fsS "$base/healthz" >/dev/null
test "$(curl -s -o /dev/null -w '%{http_code}' "$base/api/v0/check?host=localhost")" = 400
curl -fsS "$base/api/v0/check?host=$host" | grep -q '"verdict":"pass"'
curl -fsS "$base/api/v0/check?host=$host" | grep -q '"post_quantum":"yes"'
echo "smoke ok: $base"
