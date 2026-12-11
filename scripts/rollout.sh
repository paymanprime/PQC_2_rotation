#!/bin/sh
# One environment's Stage 1 deploy, in the order that keeps migrations
# additive (expand, then contract):
#   1. apply infrastructure and task definitions, with the running services
#      kept on the images they run now (read from ECS);
#   2. run the migration task, which applies pending migrations as the
#      database owner and sets the application role's password, and stop
#      the deploy if it fails;
#   3. apply again with the new images.
# On the first Stage 1 deploy the self-check keeps its Stage 0 image through
# step 2 and the alerts service starts with no tasks, so nothing runs new
# code against a database without its tables.
#
# Usage, from the repository root with AWS credentials for the account:
#   scripts/rollout.sh env/staging.tfvars [more tfvars...]
# Environment: STATE_BUCKET, IMAGE, ALERTS_IMAGE, MIGRATE_IMAGE, SWEEP_IMAGE
# (all by digest), and any TF_VAR_* the variables need (domain, zone_id...).
set -eu
: "${STATE_BUCKET:?}" "${IMAGE:?}" "${ALERTS_IMAGE:?}" "${MIGRATE_IMAGE:?}" "${SWEEP_IMAGE:?}"
[ $# -ge 1 ] || { echo "usage: $0 VARFILE..." >&2; exit 2; }
tf() { terraform -chdir=deploy/terraform/stage1 "$@"; }
tf init -input=false -backend-config="bucket=$STATE_BUCKET" -backend-config="key=selfcheck/terraform.tfstate"
varfiles=""
for f in "$@"; do varfiles="$varfiles -var-file=$f"; done

# The image a service runs now, or nothing if the service does not exist.
running() {
  td=$(aws ecs describe-services --cluster "$1" --services "$2" \
    --query 'services[?status==`ACTIVE`].taskDefinition | [0]' --output text 2>/dev/null || true)
  [ -n "$td" ] && [ "$td" != None ] || return 0
  aws ecs describe-task-definition --task-definition "$td" --query 'taskDefinition.containerDefinitions[0].image' --output text
}

apply() { # app_image alerts_image alerts_tasks
  # shellcheck disable=SC2086 # varfiles is a list of -var-file flags
  tf apply -input=false -auto-approve $varfiles \
    -var "image=$1" -var "alerts_image=$2" -var "alerts_tasks=$3" \
    -var "migrate_image=$MIGRATE_IMAGE" -var "sweep_image=$SWEEP_IMAGE"
}

cluster=$(tf output -raw cluster_name 2>/dev/null || true)
cur_app="" cur_alerts=""
if [ -n "$cluster" ]; then
  cur_app=$(running "$cluster" selfcheck)
  cur_alerts=$(running "$cluster" alerts)
fi
if [ -n "$cur_alerts" ]; then
  apply "${cur_app:-$IMAGE}" "$cur_alerts" 1
else
  apply "${cur_app:-$IMAGE}" "$ALERTS_IMAGE" 0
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

apply "$IMAGE" "$ALERTS_IMAGE" 1
aws ecs wait services-stable --cluster "$cluster" --services selfcheck alerts
echo "step 3 done: services on the new images"
