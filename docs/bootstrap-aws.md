# From nothing to a deployed service

This is Stage 0's packages S0.2 and S0.3 as steps a person runs once. They
need things only the company can create: an AWS management account, a domain
and the GitHub repository settings. Each step says what it produces; the
next step uses it. Allow about a day, most of it waiting for DNS and for
account e-mails.

Everything runs in `us-east-1`; the guardrails deny other regions.

## 1. Domain and DNS

The service needs a name such as `check.example.com`, and staging a name
under it such as `staging.check.example.com`.

1. In the production account (created in step 3; do this step after it),
   create a Route 53 public hosted zone for `check.example.com`, and point
   the parent domain at it with an `NS` record at the registrar or in the
   parent zone.
2. In the staging account, create a hosted zone for
   `staging.check.example.com` and add its four name servers as an `NS`
   record named `staging` in the production zone.

Each environment's Terraform then writes only into its own account's zone:
the service name, its CAA record, the certificate validation records, the
probe address's name and, in staging, the fixtures.

## 2. Management account

1. Create the AWS account that will own the organisation. Turn on MFA for
   its root user and lock the root credentials away.
2. Enable **IAM Identity Center** in the console (it cannot be enabled
   through the API). Require MFA with security keys for every sign-in
   (Identity Center, Settings, Authentication). Create groups, for example
   `engineers`, `readonly` and `breakglass`, and add the people.
3. Create the management account's state bucket:

   ```sh
   aws s3api create-bucket --bucket <mgmt-state-bucket> --region us-east-1
   aws s3api put-bucket-versioning --bucket <mgmt-state-bucket> --versioning-configuration Status=Enabled
   aws s3api put-public-access-block --bucket <mgmt-state-bucket> \
     --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
   ```

## 3. Organisation, accounts and guardrails

From `deploy/terraform/org`, signed in to the management account:

```sh
terraform init -backend-config="bucket=<mgmt-state-bucket>" -backend-config="key=org/terraform.tfstate"
terraform apply \
  -var 'account_emails={production="aws+production@example.com",staging="aws+staging@example.com",lab="aws+lab@example.com"}' \
  -var trail_bucket=<org-trail-bucket> \
  -var 'sso_assignments={readonly=["<group-id>"],engineer=["<group-id>"],breakglass=["<group-id>"]}'
```

This creates the production, staging and lab accounts in a `workloads`
organisational unit, attaches the service control policy
(`org/scp.json.tftpl`: stay in the organisation, keep the audit trail, no root
user, no long-lived access keys, one region: `us-east-1`, or `eu-central-1`
for an account named in `account_regions`, which goes into its own
`workloads-eu` unit and may still pull images from the registry in
`us-east-1`), turns on an organisation-wide
CloudTrail, and creates the `readonly`, `engineer` and `breakglass`
permission sets. Group IDs are on each group's page in Identity Center.
Note the account IDs it prints.

## 4. Each workload account: state, CI identity, deploy role

Sign in to each account with the break-glass permission set, and from
`deploy/terraform/bootstrap` run:

| Account | Command |
|---|---|
| production | `terraform apply -var env=prod -var state_bucket=<prod-state-bucket> -var image_role=true` |
| staging | `terraform apply -var env=staging -var state_bucket=<staging-state-bucket>` |
| lab | `terraform apply -var env=lab -var state_bucket=<lab-state-bucket>` |

Run `terraform init` first in a fresh copy of the directory for each account,
because state from one account must not be applied to another. Each run
creates the account's state bucket, GitHub's OpenID Connect provider and a
`deploy-<env>` role that only jobs in this repository's matching GitHub
environment can assume. In production it also creates `ci-images`, which
can only push to the `selfcheck` image repository. No access keys exist
anywhere.

The bootstrap state is local the first time. Keep it with the account:

```sh
aws s3 cp terraform.tfstate s3://<that-account-state-bucket>/bootstrap/terraform.tfstate
```

## 5. Image registry and release key

In the production account, from `deploy/terraform/images`:

```sh
terraform init -backend-config="bucket=<prod-state-bucket>" -backend-config="key=images/terraform.tfstate"
terraform apply -var staging_account_id=<staging account id>
```

This creates four repositories (`selfcheck`, `selfcheck-alerts`,
`selfcheck-migrate`, `selfcheck-sweep`) with immutable tags and scanning on
push, which staging may pull from; and the ML-DSA-65 key that signs
releases of the command-line tool, with the `release-signer` role that only
the `release` environment can assume. Publish the key's public half in a
reviewed commit before the first release:

```sh
aws kms get-public-key --key-id alias/autopilot-release-mldsa65 \
  --query PublicKey --output text | base64 -d > keys/release-mldsa65.der
```

The `ci-images` role made by `bootstrap` (step 4, production) may push to
the four repositories; re-apply `bootstrap` in production after pulling
Stage 1.

## 6. GitHub settings

In the repository's settings:

1. **Environments.** Create four:
   - `images`: deployment branches limited to `main`.
   - `staging`: no reviewers.
   - `production`: required reviewers (at least one person), deployment
     branches limited to `main`.
   - `release`: required reviewers, deployment tags limited to `v*`.
2. **Variables** (Settings, Secrets and variables, Actions, Variables). No
   secrets are needed: AWS access is through OpenID Connect.

   | Where | Name | Value |
   |---|---|---|
   | repository | `ECR_ACCOUNT_ID` | production account ID |
   | `images` | `AWS_IMAGES_ROLE_ARN` | `ci-images` role ARN (production) |
   | `staging` | `AWS_DEPLOY_ROLE_ARN` | `deploy-staging` role ARN |
   | `staging` | `TF_STATE_BUCKET` | staging state bucket |
   | `staging` | `DOMAIN` | `staging.check.example.com` |
   | `staging` | `ZONE_ID` | staging hosted zone ID |
   | `staging` | `ALERT_EMAIL`, `ABUSE_EMAIL` | addresses |
   | `staging` | `FIXTURES_ACME_EMAIL` | contact for the fixture's Let's Encrypt account |
   | `production` | `AWS_DEPLOY_ROLE_ARN` | `deploy-prod` role ARN |
   | `production` | `TF_STATE_BUCKET` | production state bucket |
   | `production` | `DOMAIN` | `check.example.com` |
   | `production` | `ZONE_ID` | production hosted zone ID |
   | `production` | `ALERT_EMAIL`, `ABUSE_EMAIL` | addresses |
   | `staging` | `APP_DOMAIN` | `app.staging.check.example.com` (Stage 2) |
   | `staging` | `GITHUB_APP_ID`, `GITHUB_CLIENT_ID` | the staging App's IDs ([`app-setup.md`](../deploy/runbooks/app-setup.md)) |
   | `production` | `APP_DOMAIN` | `app.check.example.com` (Stage 2) |
   | `production` | `GITHUB_APP_ID`, `GITHUB_CLIENT_ID` | the production App's IDs |
   | `staging` | `RUNNER_DOMAIN` | `runner.staging.check.example.com` (Stage 3) |
   | `production` | `RUNNER_DOMAIN` | `runner.check.example.com` (Stage 3) |
   | `release` | `AWS_RELEASE_ROLE_ARN` | `release-signer` role ARN (production) |
   | repository | `RELEASE_ENABLED` | `true` once `keys/release-mldsa65.der` is committed |
   | `staging`, `production` | `PEER_HOSTS` | Stage 5, optional: the other regions' app hosts as JSON, `{"eu":"eu.app.check.example.com"}`; unset for one region |
   | repository | `EU_PRODUCTION` | Stage 5: `true` only once the EU account exists ([`eu-region.md`](../deploy/runbooks/eu-region.md)); the `eu-production` environment then holds the EU account's variables |
   | repository | `DEDICATED_CELLS` | Stage 6: the dedicated cells as JSON, e.g. `[{"cell":"ded-bigco","region":"us-east-1"}]`; empty for none ([`dedicated-cell.md`](../deploy/runbooks/dedicated-cell.md)); each cell's environment, named for it, holds its account's variables and its own GitHub App's |

3. **Actions, General:** allow GitHub Actions to create pull requests (the
   daily root store watch opens one when the store changes).
   **Security:** turn on private vulnerability reporting (`SECURITY.md`
   points reporters to it).
4. **Rules for `main`:** require a pull request, the CI checks (`go`,
   `python`, `rootstore`, the five `terraform` jobs, `image`) and signed
   commits. With more than one engineer, require one review. From Stage 2
   also `lab`, `lab-matrix` and the two new `terraform` jobs (`stage2`,
   `lab`). From Stage 3 also `fuzz`, `helm` and `terraform (stage3)`.
   From Stage 4 also `controls` and `terraform (stage4)`. From Stage 5
   also `terraform (stage5)`. From Stage 6 also `terraform (stage6)`.
   The monthly rehearsal workflow opens pull requests with the new lab
   runs, which point 3 allows.

## 7. First deploy

Set the repository variable `DEPLOY_ENABLED` to `true`, then run the
**deploy** workflow on `main` (Actions, deploy, Run workflow). It builds and
signs the six images, rolls out staging (`scripts/rollout.sh`:
infrastructure with the running images, then the migration task, then the
new images), runs the smoke test, waits for approval and does the same in
production.

The first apply in each account takes longer: certificates are validated
through DNS and the load balancer comes up. Afterwards:

- Confirm the SNS subscription e-mail sent to `ALERT_EMAIL` in each account;
  alarms reach no one until it is confirmed.
- The incomplete-chain fixture in staging needs about five minutes after the
  apply to get its certificate.
- The GitHub App stays at no tasks until its secrets and key are in place:
  follow [`app-setup.md`](../deploy/runbooks/app-setup.md), then deploy
  again.
- `terraform output` in `deploy/terraform/stage6` shows the egress
  addresses, the IPv6 prefix and the reverse name, which the about page also
  shows, and the sweep bucket.
- SES starts in the sandbox: request production access
  ([`runbooks.md`](runbooks.md#ses-production-access)) before announcing
  alerts.

Then work through [`launch-checklist.md`](launch-checklist.md).

## What this costs

At list prices, about $119 a month for production and $94 for staging
(Stage 0 plan, Section 20), plus about $40 a month in staging while the
fixtures exist (two small load balancers, a `t4g.nano` instance and its
address). Set `fixtures = false` in `env/staging.tfvars` after the launch
validation to remove them.

Stage 1 adds about $107 a month in production and $25 in staging (Stage 1
plan, Table 14): the second NAT gateway and the database are two thirds of
it; the alerts task, secrets, SES, Cloud Map and the release key the rest.
