# Bringing up a dedicated cell

Only when a customer has signed for one (S6.8, milestone M16). A dedicated
cell is the whole of production for one customer: `deploy/terraform/stage6`
applied with a cell name `ded-<name>`, in its own AWS account, with its own
state, network, database, keys, buckets, GitHub App and lab. It runs the
same images on the same release train; each release reaches it after
staging and the shared cells. The example in the repository is
`ded-bigco` (`env/ded-bigco.tfvars` and `.hcl`).

Promise four weeks from signature, not a date: the model's median for a
cell ordered on 1 February is 23 February.

In this order:

1. **Name.** `ded-` and 2 to 25 lower-case letters, digits and hyphens,
   e.g. `ded-bigco`. The database, the app (`AUTOPILOT_REGION`) and
   Terraform all check the pattern; the name never changes.
2. **Account.** Create an AWS account for the cell under the organisation:
   add `ded-<name>` to `account_emails` in `deploy/terraform/org` (and to
   `account_regions` with `eu-central-1` for an EU cell) and apply. Apply
   `deploy/terraform/bootstrap` in it with `-var env=ded-<name>` (and
   `-var region=eu-central-1` for an EU cell): its deploy role trusts only
   the `ded-<name>` GitHub environment. Add the account to
   `pull_account_ids` in `deploy/terraform/images` and apply. An EU cell
   also needs the scan image in an `eu-central-1` registry first (the
   scan-image note in `eu-region.md`); a cell in `us-east-1` does not.
3. **Environment files.** Copy `env/ded-bigco.tfvars` and `.hcl` to
   `env/ded-<name>.*` and change, together: `cell`, the state key
   (`selfcheck/ded-<name>/terraform.tfstate`), `region` and `region_code`
   (and `elb_log_account` for the region), and a `vpc_cidr` that overlaps
   no other cell's (the shared cells use `10.20.0.0/16`; `ded-bigco`
   `10.22.0.0/16`). `env` stays `prod`: the cell is production, in its own
   account. Run `python3 -I scripts/controls/check.py deploy/terraform/stage6`:
   RES-1 fails if the file name, the cell and the state key disagree,
   which is the mistake that would merge two customers' infrastructure.
4. **GitHub App.** Register a GitHub App for the cell (`deploy/runbooks/app-setup.md`),
   with its webhook and callback URLs on the cell's own host. A dedicated
   cell is never offered on the shared cells' region page, and a shared
   cell refuses an installation that asks for it; the customer installs
   the cell's App.
5. **GitHub environment.** Create an environment named `ded-<name>`
   (required reviewers; deployments from `main` only) with the variables of
   `production` but this account's `AWS_DEPLOY_ROLE_ARN` and
   `TF_STATE_BUCKET`, the cell's names (`DOMAIN`, `APP_DOMAIN`,
   `RUNNER_DOMAIN`, e.g. `bigco.app.example.com`), the cell's
   `GITHUB_APP_ID` and `GITHUB_CLIENT_ID`, and
   `PEER_HOSTS={"us":"app.example.com","eu":"eu.app.example.com"}`.
6. **The directory key.** Put the shared cells' directory key in
   `autopilot/prod/directory-key` in the cell's account. The directory
   holds installation and tenant IDs with a cell name, nothing else.
7. **First deploy.** Add the cell to the repository variable
   `DEDICATED_CELLS`, e.g. `[{"cell":"ded-bigco","region":"us-east-1"}]`,
   and run the deploy workflow. The `dedicated-cells` job runs after
   `production`, one matrix entry per cell, each with its own approval.
   The migration records the cell as the database's region once; then put
   the App's key and secrets in place as for production
   (`deploy/runbooks/app-key.md`).
8. **Lab.** Apply `deploy/terraform/lab` in the cell's account with
   `lab_cidr = "10.42.0.0/16"` (or the next free range).
9. **Tell the shared cells.** Add the cell to `PEER_HOSTS` of
   `production` and `eu-production`
   (`{"eu":"eu.app.example.com","ded-bigco":"bigco.app.example.com"}`) and
   deploy, so a sign-in link or a request for the cell's tenant that
   reaches a shared host is sent to the cell (421 to API clients).
10. **The customer.** Create the tenant in the cell if it does not come
    from a GitHub installation (`migrate tenant add NAME` as the cell's
    migration task), then single sign-on and SCIM against the cell's host
    (`deploy/runbooks/enterprise.md`).
11. **Restore test.** Restore the cell's database to a new instance from a
    point in time and record it (BAK-2): the cell is one more environment
    in the SOC 2 population.

From then on each release runs `rollout.sh` once more, for `env/ded-<name>.tfvars`.
