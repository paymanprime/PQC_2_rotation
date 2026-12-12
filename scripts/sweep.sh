#!/bin/sh
# Starts a deadline-day sweep by hand (the scheduled ones start themselves)
# and waits for it to finish. Run from the repository root, after
# "terraform init" in deploy/terraform/stage6 for the environment
# (-backend-config=env/<env>.hcl -backend-config="bucket=<state bucket>"),
# with credentials for the account and AWS_REGION set to its region. The target list is s3://<sweep bucket>/targets.csv (tenant,host).
#   scripts/sweep.sh [RUN_KIND]        default: manual
set -eu
kind=${1:-manual}
tf() { terraform -chdir=deploy/terraform/stage6 output -raw "$1"; }
cluster=$(tf cluster_name)
task=$(aws ecs run-task --cluster "$cluster" --launch-type FARGATE --task-definition "$(tf sweep_task)" \
  --network-configuration "awsvpcConfiguration={subnets=[$(tf migrate_subnets)],securityGroups=[$(tf sweep_security_group)],assignPublicIp=DISABLED}" \
  --overrides "{\"containerOverrides\":[{\"name\":\"sweep\",\"environment\":[{\"name\":\"RUN_KIND\",\"value\":\"$kind\"}]}]}" \
  --query 'tasks[0].taskArn' --output text)
echo "started $task"
aws ecs wait tasks-stopped --cluster "$cluster" --tasks "$task"
code=$(aws ecs describe-tasks --cluster "$cluster" --tasks "$task" --query 'tasks[0].containers[0].exitCode' --output text)
aws s3 cp "s3://$(tf sweep_bucket)/runs/latest/summary.json" - || true
[ "$code" = 0 ] || { echo "sweep failed (exit code $code)" >&2; exit 1; }
