#!/bin/sh
# Adds, removes or lists opt-outs in the database, through the migration
# task (the only one with the owner's credentials). The self-check applies a
# change within a minute; adding a domain also stops alerts for its names.
# Run from the repository root, after "terraform init" in
# deploy/terraform/stage6 for the environment
# (-backend-config=env/<env>.hcl -backend-config="bucket=<state bucket>"),
# with credentials for the account and AWS_REGION set to its region.
#   scripts/optout.sh add example.com "owner asked by e-mail on 20 Jan, ticket 12"
#   scripts/optout.sh remove example.com
#   scripts/optout.sh list
set -eu
[ $# -ge 1 ] || { echo "usage: $0 add DOMAIN REASON | remove DOMAIN | list" >&2; exit 2; }
tf() { terraform -chdir=deploy/terraform/stage6 output -raw "$1"; }
cmd=$(python3 -I -c 'import json, sys; print(json.dumps(["optout"] + sys.argv[1:]))' "$@")
cluster=$(tf cluster_name)
task=$(aws ecs run-task --cluster "$cluster" --launch-type FARGATE --task-definition "$(tf migrate_task)" \
  --network-configuration "awsvpcConfiguration={subnets=[$(tf migrate_subnets)],securityGroups=[$(tf migrate_security_group)],assignPublicIp=DISABLED}" \
  --overrides "{\"containerOverrides\":[{\"name\":\"migrate\",\"command\":$cmd}]}" \
  --query 'tasks[0].taskArn' --output text)
aws ecs wait tasks-stopped --cluster "$cluster" --tasks "$task"
code=$(aws ecs describe-tasks --cluster "$cluster" --tasks "$task" --query 'tasks[0].containers[0].exitCode' --output text)
echo "output: log group $(tf log_group 2>/dev/null || echo '/selfcheck/<env>'), stream migrate/migrate/${task##*/}"
[ "$code" = 0 ] || { echo "failed (exit code $code)" >&2; exit 1; }
