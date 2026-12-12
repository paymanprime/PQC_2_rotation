#!/bin/sh
# One environment's deploy, in the order that keeps migrations additive
# (expand, then contract):
#   1. apply infrastructure and task definitions, with the running services
#      kept on the images they run now (read from ECS);
#   2. run the migration task, which applies pending migrations as the
#      database owner and sets the application role's password, and stop
#      the deploy if it fails;
#   3. apply again with the new images.
# Services that do not exist yet start with no tasks in step 1, so nothing
# runs new code against a database without its tables. From Stage 2 this
# includes the App's web and worker services, which also stay at no tasks
# until an operator has put the GitHub secrets and imported the App's key
# (deploy/runbooks/app-setup.md); the deploy says so and succeeds. From
# Stage 3 the runner-control service follows the App: it runs the App's
# image and starts with it.
#
# Usage, from the repository root with AWS credentials for the account:
#   scripts/rollout.sh env/staging.tfvars [more tfvars...]
# The first file names the environment; its backend file (env/staging.hcl:
# the state key and the state bucket's region) sits beside it. From Stage 5
# an environment is also a region: env/eu-prod.tfvars deploys the EU, and
# AWS_REGION must name the same region (the deploy action sets it).
# Environment: STATE_BUCKET, IMAGE, ALERTS_IMAGE, MIGRATE_IMAGE, SWEEP_IMAGE,
# APP_IMAGE, SCAN_IMAGE (all by digest), and any TF_VAR_* the variables need
# (domain, zone_id, app_domain, github_app_id, github_client_id,
# runner_domain...).
set -eu
: "${STATE_BUCKET:?}" "${IMAGE:?}" "${ALERTS_IMAGE:?}" "${MIGRATE_IMAGE:?}" "${SWEEP_IMAGE:?}" "${APP_IMAGE:?}" "${SCAN_IMAGE:?}"
[ $# -ge 1 ] || { echo "usage: $0 VARFILE..." >&2; exit 2; }
tf() { terraform -chdir=deploy/terraform/stage6 "$@"; }
backend="${1%.tfvars}.hcl"
[ -f "deploy/terraform/stage6/$backend" ] || { echo "no backend file $backend beside $1" >&2; exit 2; }
want=$(sed -n 's/^region *= *"\(.*\)"/\1/p' "deploy/terraform/stage6/$1")
[ -z "$want" ] || [ "${AWS_REGION:-}" = "$want" ] || { echo "AWS_REGION is '${AWS_REGION:-}' but $1 deploys $want" >&2; exit 2; }
tf init -input=false -reconfigure -backend-config="$backend" -backend-config="bucket=$STATE_BUCKET"
varfiles=""
for f in "$@"; do varfiles="$varfiles -var-file=$f"; done

# The image a service runs now, or nothing if the service does not exist.
running() {
  td=$(aws ecs describe-services --cluster "$1" --services "$2" \
    --query 'services[?status==`ACTIVE`].taskDefinition | [0]' --output text 2>/dev/null || true)
  [ -n "$td" ] && [ "$td" != None ] || return 0
  aws ecs describe-task-definition --task-definition "$td" --query 'taskDefinition.containerDefinitions[0].image' --output text
}

apply() { # selfcheck_image alerts_image alerts_tasks app_image [app_tasks [runner_tasks]]
  app_tasks=""
  [ -z "${5:-}" ] || app_tasks="-var app_tasks=$5"
  [ -z "${6:-}" ] || app_tasks="$app_tasks -var runner_tasks=$6"
  # shellcheck disable=SC2086 # varfiles and app_tasks are lists of flags
  tf apply -input=false -auto-approve $varfiles \
    -var "image=$1" -var "alerts_image=$2" -var "alerts_tasks=$3" \
    -var "app_image=$4" -var "scan_image=$SCAN_IMAGE" $app_tasks \
    -var "migrate_image=$MIGRATE_IMAGE" -var "sweep_image=$SWEEP_IMAGE"
}

cluster=$(tf output -raw cluster_name 2>/dev/null || true)
cur_app="" cur_alerts="" cur_web="" cur_runner=""
if [ -n "$cluster" ]; then
  cur_app=$(running "$cluster" selfcheck)
  cur_alerts=$(running "$cluster" alerts)
  cur_web=$(running "$cluster" autopilot-web)
  cur_runner=$(running "$cluster" autopilot-runner-control)
fi
# The App keeps its tasks only if it already runs; otherwise it waits for
# step 3 and for its secrets. Runner control likewise: the image it would
# run in step 1 may predate its mode.
web_tasks=0
[ -z "$cur_web" ] || web_tasks=""
runner_tasks=0
[ -z "$cur_runner" ] || runner_tasks=""
if [ -n "$cur_alerts" ]; then
  apply "${cur_app:-$IMAGE}" "$cur_alerts" 1 "${cur_web:-$APP_IMAGE}" "$web_tasks" "$runner_tasks"
else
  apply "${cur_app:-$IMAGE}" "$ALERTS_IMAGE" 0 "${cur_web:-$APP_IMAGE}" 0 0
fi
echo "step 1 done: infrastructure applied; services on ${cur_app:-$IMAGE}"

cluster=$(tf output -raw cluster_name)
task=$(aws ecs run-task --cluster "$cluster" --launch-type FARGATE \
  --task-definition "$(tf output -raw migrate_task)" \
  --network-configuration "awsvpcConfiguration={subnets=[$(tf output -raw migrate_subnets)],securityGroups=[$(tf output -raw migrate_security_group)],assignPublicIp=DISABLED}" \
  --query 'tasks[0].taskArn' --output text)
aws ecs wait tasks-stopped --cluster "$cluster" --tasks "$task"
code=$(aws ecs describe-tasks --cluster "$cluster" --tasks "$task" --query 'tasks[0].containers[0].exitCode' --output text)
if [ "$code" != 0 ]; then
  echo "migration failed (exit code $code); see the log stream migrate/migrate/${task##*/}" >&2
  exit 1
fi
echo "step 2 done: migrations applied"

# The App starts only once an operator has given it what Terraform cannot:
# a value for each GitHub secret, and the App's key material in KMS.
ready=yes
for s in $(tf output -raw app_operator_secrets); do
  n=$(aws secretsmanager list-secret-version-ids --secret-id "$s" --query 'length(Versions)' --output text 2>/dev/null || echo 0)
  [ "$n" != 0 ] || { echo "not set yet: secret $s" >&2; ready=no; }
done
state=$(aws kms describe-key --key-id "$(tf output -raw github_app_key)" --query KeyMetadata.KeyState --output text 2>/dev/null || echo unknown)
[ "$state" = Enabled ] || { echo "the App's key is $state, not Enabled: import its material (deploy/runbooks/app-key.md)" >&2; ready=no; }

services="selfcheck alerts"
if [ "$ready" = yes ]; then
  apply "$IMAGE" "$ALERTS_IMAGE" 1 "$APP_IMAGE"
  services="$services autopilot-web autopilot-worker autopilot-runner-control"
else
  apply "$IMAGE" "$ALERTS_IMAGE" 1 "$APP_IMAGE" 0 0
  echo "the App stays at no tasks until the steps in deploy/runbooks/app-setup.md are done; then deploy again" >&2
fi
# shellcheck disable=SC2086 # services is a list
aws ecs wait services-stable --cluster "$cluster" --services $services
echo "step 3 done: services on the new images ($services)"
echo "app_ready=$ready" >> "${GITHUB_OUTPUT:-/dev/null}"
