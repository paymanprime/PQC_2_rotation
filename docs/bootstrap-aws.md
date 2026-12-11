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
(`org/scp.json`: stay in the organisation, keep the audit trail, no root
user, no long-lived access keys, one region), turns on an organisation-wide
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

## 5. Image registry

In the production account, from `deploy/terraform/images`:

```sh
terraform init -backend-config="bucket=<prod-state-bucket>" -backend-config="key=images/terraform.tfstate"
terraform apply -var staging_account_id=<staging account id>
```

The repository has immutable tags and scans each image on push; staging may
pull from it.

## 6. GitHub settings

In the repository's settings:

1. **Environments.** Create three:
   - `images`: deployment branches limited to `main`.
   - `staging`: no reviewers.
   - `production`: required reviewers (at least one person), deployment
     branches limited to `main`.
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

3. **Actions, General:** allow GitHub Actions to create pull requests (the
   daily root store watch opens one when the store changes).
   **Security:** turn on private vulnerability reporting (`SECURITY.md`
   points reporters to it).
4. **Rules for `main`:** require a pull request, the CI checks (`go`,
   `python`, `rootstore`, the four `terraform` jobs, `image`) and signed
   commits. With more than one engineer, require one review.

## 7. First deploy

Set the repository variable `DEPLOY_ENABLED` to `true`, then run the
**deploy** workflow on `main` (Actions, deploy, Run workflow). It builds and
signs the image, applies staging, waits for the service to settle, runs the
smoke test, waits for approval and does the same in production.

The first apply in each account takes longer: certificates are validated
through DNS and the load balancer comes up. Afterwards:

- Confirm the SNS subscription e-mail sent to `ALERT_EMAIL` in each account;
  alarms reach no one until it is confirmed.
- The incomplete-chain fixture in staging needs about five minutes after the
  apply to get its certificate.
- `terraform output` in `deploy/terraform/stage0` shows the egress address
  and its reverse name, which the about page also shows.

Then work through [`launch-checklist.md`](launch-checklist.md).

## What this costs

At list prices, about $119 a month for production and $94 for staging
(Stage 0 plan, Section 20), plus about $40 a month in staging while the
fixtures exist (two small load balancers, a `t4g.nano` instance and its
address). Set `fixtures = false` in `env/staging.tfvars` after the launch
validation to remove them.
