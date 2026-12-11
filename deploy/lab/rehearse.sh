#!/bin/sh
# The monthly rollback rehearsal on the lab host (Stage 3, Section 12).
# The EventBridge schedule in deploy/terraform/stage3 runs this through
# Session Manager on the first Tuesday of each month at 02:00 UTC:
#
#   rehearse.sh <checkout> <bucket>
#
# It builds the lab image from the checkout, runs every template the image
# can run with -where lab, and writes the runs to a dated directory and to
# the lab bucket. A person reviews them and commits them as
# deploy/lab/README.md says. The exit status is non-zero when a run fails.
set -eu
src="${1:?checkout}"
bucket="${2:?bucket}"
day="$(date -u +%F)"
out="/var/lib/autopilot/rehearsal/$day"
mkdir -p "$out"
cd "$src"
git pull --ff-only -q
docker build -q -f deploy/lab/Dockerfile -t autopilot-labrun . >/dev/null
status=0
docker run --rm --runtime=runsc -v "$out:/out" autopilot-labrun \
  -out /out -where lab -only go,sshd,nginx -nginx /usr/sbin/nginx -strict > "$out/summary.txt" 2>&1 || status=$?
aws s3 cp --recursive --only-show-errors "$out" "s3://$bucket/rehearsal/$day/"
cat "$out/summary.txt"
exit "$status"
