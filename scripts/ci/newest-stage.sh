#!/bin/sh
# Every deploy/terraform/stageN is a full configuration over the same state:
# applying an older one would plan to remove what the newer stages added.
# Fail unless the deploy script and the deploy action name the newest, and
# no operator script reads another stage's outputs.
set -eu
newest=$(ls -d deploy/terraform/stage[0-9]* | sed 's#.*/##' | sort -V | tail -1)
ok=0
grep -q "deploy/terraform/$newest \"\$@\"" scripts/rollout.sh || { echo "scripts/rollout.sh does not apply deploy/terraform/$newest" >&2; ok=1; }
grep -q "relative to deploy/terraform/$newest\$" .github/actions/deploy/action.yml || { echo ".github/actions/deploy/action.yml does not name deploy/terraform/$newest" >&2; ok=1; }
for f in scripts/*.sh .github/actions/deploy/action.yml; do
  if grep -n "deploy/terraform/stage[0-9]" "$f" | grep -v "deploy/terraform/$newest"; then
    echo "$f names an older stage" >&2; ok=1
  fi
done
[ $ok -eq 0 ] && echo "deploy names $newest, the newest stage"
exit $ok
