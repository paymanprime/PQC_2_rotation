#!/bin/sh
# Smoke test for the GitHub App after a deploy: it answers on its name,
# shows the sign-in page with its security headers, sends sign-in to
# GitHub with its client ID and a state, keeps tenant pages behind sign-in,
# and refuses an unsigned webhook; from Stage 6 it also checks that the
# SCIM endpoint and the audit API refuse a request without a token. It
# changes nothing.
#
#   scripts/smoke-app.sh https://app.example.com
set -eu
base="${1:?usage: smoke-app.sh https://<app domain>}"
fail() { echo "smoke-app: FAIL: $*" >&2; exit 1; }

i=0
until curl -fsS --max-time 10 "$base/healthz" >/dev/null 2>&1; do
	i=$((i + 1))
	[ "$i" -lt 30 ] || fail "$base/healthz did not answer for 5 minutes"
	sleep 10
done

page=$(curl -fsS -D /tmp/smoke-app-headers --max-time 10 "$base/")
echo "$page" | grep -q 'Sign in with GitHub' || fail "no sign-in page"
grep -qi "^content-security-policy: default-src 'none'" /tmp/smoke-app-headers || fail "no content security policy"
grep -qi '^x-content-type-options: nosniff' /tmp/smoke-app-headers || fail "no nosniff"

loc=$(curl -s -o /dev/null -w '%{redirect_url}' --max-time 10 "$base/login")
case "$loc" in
https://github.com/login/oauth/authorize?*client_id=*state=*) ;;
*) fail "sign-in does not go to GitHub with a client ID and state: $loc" ;;
esac

code() { curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$@"; }
[ "$(code "$base/t/00000000-0000-0000-0000-000000000000/")" = 302 ] || fail "a tenant page answered without sign-in"
[ "$(code -X POST -H 'X-GitHub-Event: ping' -H 'X-GitHub-Delivery: smoke' -d '{}' "$base/github/webhook")" = 401 ] ||
	fail "an unsigned webhook was not refused"
[ "$(code "$base/scim/v2/Users")" = 401 ] || fail "the SCIM endpoint answered without a token"
[ "$(code "$base/api/v1/audit/events")" = 401 ] || fail "the audit API answered without a token"
[ "$(code -H 'Authorization: Bearer apt_0000' "$base/api/v1/audit/events")" = 401 ] || fail "the audit API took an unknown token"
echo "smoke-app: ok ($base)"
