#!/bin/sh
# Renew the reporting certificates; run daily from cron.
set -eu
exec /usr/local/bin/lego --server https://dv.acme-v02.api.pki.goog/directory \
  --email ops@example.com --dns route53 \
  -d reports.example.com -d "metrics.example.com" \
  --key-type ec256 \
  renew --days 21
