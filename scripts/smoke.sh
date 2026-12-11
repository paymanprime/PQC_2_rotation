#!/bin/sh
# Smoke test after every deploy (Stage 0 plan, Section 13 and exit
# criterion 1): the service is up, refuses an internal name and an IP
# literal, sends its security headers, and checks its own name with the
# result "pass" and post-quantum key exchange "yes".
#
#   scripts/smoke.sh https://check.example.com
#
# With SMOKE_ALERTS=1 (Stage 1), it also checks that alert sign-up is live
# and refuses a cross-site request, without sending any e-mail.
#
# A fresh deploy can take a few minutes to answer on its name (DNS, the
# certificate, the load balancer), so the first request is retried.
set -eu
base="${1:?usage: smoke.sh https://<domain>}"
host=$(echo "$base" | sed -e 's#^https://##' -e 's#/.*##')

fail() { echo "smoke: FAIL: $*" >&2; exit 1; }

i=0
until curl -fsS --max-time 10 "$base/healthz" >/dev/null 2>&1; do
	i=$((i + 1))
	[ "$i" -lt 30 ] || fail "$base/healthz did not answer for 5 minutes"
	sleep 10
done

code() { curl -s -o /dev/null -w '%{http_code}' --max-time 20 "$1"; }
[ "$(code "$base/api/v0/check?host=localhost")" = 400 ] || fail "localhost was not refused"
[ "$(code "$base/api/v0/check?host=10.0.0.1")" = 400 ] || fail "an IP literal was not refused"

headers=$(curl -fsS -D - -o /dev/null --max-time 10 "$base/")
echo "$headers" | grep -qi "^content-security-policy: default-src 'none'" || fail "no content security policy"
echo "$headers" | grep -qi '^strict-transport-security:' || fail "no HSTS header"

# Our own name: pass, with hybrid post-quantum key exchange. A check can be
# refused for a moment if the name was just checked; retry a few times.
i=0
while :; do
	body=$(curl -sS --max-time 20 "$base/api/v0/check?host=$host" || true)
	case "$body" in
	*'"verdict":"pass"'*'"post_quantum":"yes"'*) break ;;
	esac
	i=$((i + 1))
	[ "$i" -lt 6 ] || fail "own name did not pass with post-quantum key exchange: $(echo "$body" | head -c 400)"
	sleep 15
done
if [ "${SMOKE_ALERTS:-0}" = 1 ]; then
	post() { curl -s -o /dev/null -w '%{http_code}' --max-time 20 -X POST -H "Origin: $1" --data 'email=smoke%40example.com&host=example.com' "$base/watch"; }
	[ "$(post https://attacker.example)" = 403 ] || fail "a cross-site sign-up was not refused (is the database configured?)"
	[ "$(code "$base/confirm?t=AAAA")" = 400 ] || fail "a bad confirmation link was not refused"
fi
echo "smoke ok: $base"
