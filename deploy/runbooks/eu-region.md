# Bringing up the EU region

Only when a signed contract needs EU residency (milestone M10). The EU is
a second, complete deployment of `deploy/terraform/stage6` with
`env/eu-prod.tfvars`: its own account, database, buckets, KMS keys,
workers and logs. Nothing in it can address the US deployment's data.
The only data the two exchange is the region directory: installation and
tenant IDs with a region name.

In this order:

1. **Account.** Create an AWS account for EU production under the
   organisation: add `eu-production` to `account_emails` and
   `{eu-production="eu-central-1"}` to `account_regions` in
   `deploy/terraform/org` and apply. The account goes into the
   `workloads-eu` unit, whose guardrail allows `eu-central-1` (and reading
   the image registry in `us-east-1`). Apply `deploy/terraform/bootstrap`
   in it with `-var env=eu-prod -var region=eu-central-1`: the state bucket
   must be in the EU, because `env/eu-prod.hcl` names `eu-central-1` and
   RES-1 checks they agree, and the deploy role it makes trusts only the
   `eu-production` environment. Then add the account to
   `pull_account_ids` in `deploy/terraform/images` and apply, so it can
   pull the images.
   **Before the first EU deploy, read the scan-image note below.**
2. **GitHub environment.** Create the `eu-production` environment (required
   reviewers; deployments from `main` only) with the same variables as
   `production`, but this account's `AWS_DEPLOY_ROLE_ARN` and
   `TF_STATE_BUCKET`, the EU names (`DOMAIN`, `APP_DOMAIN`,
   `RUNNER_DOMAIN`, e.g. `eu.app.example.com`) and
   `PEER_HOSTS={"us":"app.example.com"}`. The same GitHub App serves both
   regions: `GITHUB_APP_ID` and `GITHUB_CLIENT_ID` are the production
   ones. Add `https://eu.app.example.com/callback` and
   `https://eu.app.example.com/sso/callback` to the App's callback URLs.
3. **The directory key.** Generate 48 random bytes, base64. Put the same
   value in `autopilot/prod/directory-key` in both accounts (Secrets
   Manager). Without it the services do not start once `PEER_HOSTS` is set.
4. **First EU deploy.** Set the repository variable `EU_PRODUCTION=true`
   and run the deploy workflow. The `eu-production` job verifies the
   images, applies with `AWS_REGION=eu-central-1`, runs the migrations
   (which record `eu` as the database's region; a database that serves
   `eu` refuses `us` from then on) and starts the services once the App's
   secrets and key are in place:
   - import the GitHub App's private key into the EU account's KMS, as
     `deploy/runbooks/app-key.md` describes for the US;
   - copy the webhook secrets and the client secret into the EU account's
     secrets (`terraform output app_operator_secrets` lists them).
5. **Tell the US about the EU.** Add `PEER_HOSTS={"eu":"eu.app.example.com"}`
   to the `production` (and, if staging gets an EU twin, `staging`)
   environment and deploy. From then on the US forwards EU installations'
   events, holds unknown installations' events with 503, and asks a person
   installing the App to choose a region (`/github/setup`). Set the App's
   **Setup URL** to `https://app.example.com/github/setup` and tick
   *Redirect on update*.
6. **Check it.** Create a test installation, choose the EU on the setup
   page, and see: the held events redelivered (the US worker logs
   `redelivered held events`), the installation's tenant in the EU board
   only, `https://app.example.com/t/<tenant>/` redirected to the EU host,
   `python3 -I scripts/controls/check.py deploy/terraform/stage6` green,
   and the penetration-test scope updated to include the forwarder and
   `/internal/directory`.

**Scan image in the EU (open).** The scan sandbox's VPC has no route out:
its tasks pull their image through ECR interface endpoints in the
deployment's own region, and its S3 endpoint admits only that region's
image-layer bucket. The images are pushed to the registry in `us-east-1`
only, so in `eu-central-1` scan tasks cannot start until the scan image is
in an `eu-central-1` registry. Every other service runs in the main VPC
and pulls across regions through its NAT gateways. The fix, not built yet:
replicate the registry to `eu-central-1` (ECR replication, with a
repository creation template carrying the pull policy), and have the
deploy action use the replica's address for the same digest when
`aws-region` is not `us-east-1`, after verifying the signature in
`us-east-1`. The same applies to a dedicated cell in `eu-central-1`; a cell
in `us-east-1` is not affected.

Before the first EU customer, decide the four paths Terraform does not
cover (Stage 5 report, Section 8.3): model providers (an EU processing
location, or the planner off for EU tenants), software services
(EU-hosted or scrubbed), e-mail (already SES in `eu-central-1`) and people
(who in the US may support EU tenants: a question for counsel).

## Single sign-on for a GitLab-only customer

A customer with no GitHub installation gets a tenant from the operator, in
the region its contract names (run the migrate task in that region's
account):

```sh
migrate tenant add "Initech"                       # prints the tenant ID
SSO_CLIENT_SECRET=... migrate sso set <tenant> https://login.initech.example <client id> initech.example
```

Its people sign in at `https://<app host>/sso/<tenant>/login`. The first
one joins as a viewer; grant member rights with a GitHub member's session,
or through support. If the customer's provider breaks after they enforce
single sign-on, `migrate sso enforce <tenant> off` is the break-glass; it
is a record in their evidence chain.
