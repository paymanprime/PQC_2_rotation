# Stage 6: what was built, what was verified, what is left

Stage 6 follows Stage 5 (Stage 6 report, 10 December 2026). It moves the
product from connections to data: the asymmetric keys that encrypt
customers' data, which a quantum computer can read later from what is
stored today. It also adds what larger customers ask for before they sign
(provisioning from their directory, an audit log they can export, their own
encryption key, a deployment of their own) and the product's own
post-quantum encryption, which the audit exports use. Milestones:

- **M13, version 3.1, 17 December 2027**: every tenant's board lists its
  data-encryption keys and classical ciphertexts, with repository exposure
  marked; the CI check fails a change that adds classical data encryption.
- **M14, version 3.2, 31 March 2028**: SCIM, the audit-log API with
  encrypted exports and customer-managed keys, in use by at least one
  enterprise tenant each, after an outside penetration test.
- **M15, version 4, 30 June 2028**: the SOPS runner job, KMS ML-KEM
  templates, and public MTCs if a CA issues them.
- **M16**: a dedicated cell, when one is ordered.

This branch holds the code, infrastructure and pipeline. Nothing here has
run against a real identity provider's SCIM client, a customer's KMS key or
bucket, a second account for a cell, sops or age binaries, a public MTC log
or a penetration tester; the last section lists what needs them.

![The Data tab](img/stage6-board-data.png)

## Work packages

| Package | What | State |
|---|---|---|
| S6.1 | Second hire | People: `deploy/runbooks/enterprise.md` and `dedicated-cell.md` are handover material |
| S6.2 | Data-key inventory | Built (`internal/datakeys`): SOPS rules and files, age files and recipients, Sealed Secrets, JWKs, KMS keys in Terraform; exposure (repository or run time); the CI rules (`internal/civerify`); the board's Data tab |
| S6.3 | Data-key migrations | The plan, the rotation check and step 2 as a verified pull request are built. The runner job (steps 3 to 5), the KMS ML-KEM libraries and templates, and the lab step with pinned sops and age are not |
| S6.4 | Public MTCs (conditional) | The library is built (`internal/mtc`: log entries, cosignatures, full verification, trust anchor IDs, path selection, ACME alternates) against the drafts; nothing runs it against a real log, because no CA issues yet |
| S6.5 | SCIM | Built (`internal/scim`, `store.SCIMBackend`): users, groups, Okta and Entra shapes, deactivation that ends sessions and revokes tokens in the same request |
| S6.6 | Audit log, API, encrypted exports | Built: the log in PostgreSQL, the API, hourly exports to the customer's bucket, the head anchored in the signed evidence chain |
| S6.7 | Customer-managed keys | Built (`internal/cmk`, `platform.AWSKMS`, `CMKBlobs`): kept repository snapshots sealed under the customer's key, fail closed, rewrap on a key change |
| S6.8 | Dedicated cells (conditional) | Built: the cell in Terraform, the database and the app; `env/ded-bigco` as the example; the deploy job; nothing applied |
| S6.9 | Penetration-test fixes | The test has not run; what was done ahead of it is listed below |
| S6.10 | SOC 2 year two | SUP-1 with its operating test, RES-1 for cells, `migrate support access` |

## Data-encryption keys (S6.2)

The scan adds a collector for keys that protect data rather than
connections (`scanjob.dataKeys`, surface `data`). Each finding says where
the ciphertext lives:

- **repository**: committed ciphertexts and the SOPS rules that make them.
  Every clone, fork and backup holds them, so re-encrypting is not enough:
  the values they protect must change too, and every such finding says so.
- **run time**: keys that encrypt what services produce (KMS RSA and ECDH
  keys in Terraform, Cloud KMS asymmetric decryption keys, JWKs with
  `use: enc`). New data is protected once the key changes.

A SOPS rule is judged on its own: a rule that lists a post-quantum
recipient beside a classical one is still readable through the classical
one (`data.sops.pq-undermined`). An encrypted file is judged by the stanza
in its armor, not by the recipient it lists. A recipient that does not
decode, which sops would refuse, is blocked until fixed; so are sealed
secrets and JWE keys, which have no post-quantum mode to move to.

The CI check (`autopilot-verify`) ranks the ten data rules: a change that
adds a classical recipient, or a classical rule to a clean file, or breaks
a post-quantum recipient, fails; moving a rule to post-quantum recipients
passes. It judges the change, not the repository, so existing pipelines do
not turn red.

The board's **Data** tab lists the findings by exposure, shows the SOPS
order and why blocked findings are blocked.

## Migrating them (S6.3)

`datakeys.SOPSPlan` is five steps, each with a check, split by who can do
it, because the product never decrypts a customer's secrets. Step 2 is the
product's: on the Data tab a member pastes the post-quantum recipients the
customer generated in step 1. The `datakeys.plan` job edits the rule in
`.sops.yaml` line by line (`datakeys.ReplaceRecipients`: classical age and
PGP recipients out, post-quantum ones in, KMS, comments and every other
line kept; key groups, anchors and flow lists refused), scans the
repository again with the edit, and keeps the change only if the rule's
finding is gone and no data finding is new. The pull request (template
`data/sops-recipients`) lists steps 3 to 5, with `sops rotate -i` for each
committed file under the rule. `TestDataTab` follows it to the pull
request on the fake GitHub.

Not built: the runner job that runs steps 3 to 5 and `RotationCheck` where
the plaintext is, the KMS ML-KEM encapsulation libraries and Terraform
template, and the lab step (pinned sops and age in the lab images).

## The product's own post-quantum encryption

Audit exports are encrypted with HPKE (RFC 9180, base mode) with the
MLKEM768-X25519 KEM, HKDF-SHA256 and AES-256-GCM. Production uses the
standard library's `crypto/hpke` (Go 1.27). `internal/pqhpke`, the
starter's implementation for older toolchains, is kept as a second
implementation: `TestAgainstStandardLibrary` checks that the same seed
gives the same public key and that each opens the other's ciphertexts, and
`TestInteropWithPython` checks it against Python's `cryptography` 50 in
both directions. The customer opens a batch with a 22-line script that
needs only `cryptography` (`internal/auditlog/testdata/audit_decrypt.py`).

## SCIM (S6.5)

![The Access page under SCIM](img/stage6-board-access.png)

A member turns SCIM on from the Access page (it needs single sign-on
first) and gets the endpoint and a bearer token, shown once; only its
SHA-256 is stored. The endpoint serves `/Users` and `/Groups` with the
filters, paging and PATCH forms Okta and Entra send (both Boolean forms of
Entra's `active`). Every request is one database transaction: a PATCH that
fails half-way changes nothing, and a duplicate `userName`
(case-insensitive) is a 409.

The directory decides who signs in: with SCIM on, a person must be an
active user to sign in through the provider (`ErrNotProvisioned`, 403,
`auth.signin_failed`), and membership of the members group decides member
or viewer. Both are read on every request, so deactivating someone ends
their open session at its next request (it is sent back to sign in, and
refused), and revokes the API tokens they made, in the same transaction
as the deactivation. Roles are not edited on the board meanwhile.

## The audit log, its API and exports (S6.6)

![The Audit page](img/stage6-board-audit.png)

Every tenant's log is a hash chain in `audit_event`: a trigger refuses a
gap, a wrong previous hash or a wrong hash, and the application's role
cannot update or delete. Events come from the store in the same
transaction as the change they describe (single sign-on, SCIM, roles,
connections, changes opened and closed, keys, exports) and from the board
(sign-ins with the client address, runner tokens, AWS connections, the
planner setting, evidence exports). The action list is closed: an unknown
action is refused.

The API (`GET /api/v1/audit/events`) takes a read-only token (scope
`audit:read`), pages by position (`cursor=v1.<seq>`, up to 1,000 events),
and refuses a malformed cursor or one past the end. `TestAuditLogOnBoard`
appends an event while a client pages through 251 in pages of 40, and the
client reads 252, each once, in order.

Exports: the customer sets a bucket, its region, the owning account and a
post-quantum public key (an `age1pq1…` recipient or the base64 of the
1,216-byte key). The `audit.export` job writes each hour's new events in
batches of up to 1,000 to `autopilot-audit/<tenant>/<from>-<to>.hpke` with
a manifest beside it, naming the customer's account as the bucket's owner
on every PUT. The next hour's run is queued before the work, so a bucket
that refuses writes for a while does not stop the chain.

The report's last S6.6 task is done: signing the day's evidence head first
records the tenant's audit head in its evidence chain (`audit.head`), so
the P-384 and ML-DSA-65 signature covers it and an export's head hash can
be checked against a signed one.

## Customer-managed keys (S6.7)

A tenant names a KMS key in its own account. Kept repository snapshots
(the files a change carries between a scan and its pull request) are then
sealed by `CMKBlobs` under data keys from that key, with the tenant and
purpose in the encryption context and the object's name in the associated
data, through `platform.AWSKMS` (cross-account `GenerateDataKey` and
`Decrypt`). Findings, the inventory and the audit log are not covered:
they are what the board shows.

When the key is disabled, deleted or its policy edited, reads continue for
at most the five-minute cache, then every read and write fails closed;
nothing is written in the clear. The key's state becomes `unavailable`,
`cmk.key_unavailable` is recorded once per outage, and every board page
that shows the queue, the data or the audit log says why. When the key
works again, access returns with `cmk.key_restored`. A request for one
tenant's key with another tenant's context fails at AWS. A key change
queues `cmk.rewrap`, which tries the key, then moves every kept object to
it. `TestCustomerManagedKey` runs all of this through the real adapter
against `fakeaws`, whose keys enforce the customer's policy conditions.

The customer's half is `deploy/customer/cmk-key-policy.json`; the
product's is `enterprise.tf`: the worker may use keys only outside its own
account and only with the tenant and purpose context.

## Dedicated cells (S6.8)

A cell is a deployment: `us`, `eu`, or `ded-<name>` for one customer. The
database's tenant, directory and deployment checks accept the pattern and
refuse a bare `ded-`; `AUTOPILOT_REGION` and `PEER_HOSTS` take cells; the
guard routes to a cell like a region (`TestDedicatedCell`). A dedicated
cell has its own GitHub App: the shared cells never offer it on the region
page and refuse an installation that asks for it (`TestTwoRegions`).
`deploy/terraform/stage6` takes `cell`, tags every resource with it, and
passes it to the app; `env/ded-bigco.*` is the example (own account, own
state key, `10.22.0.0/16`). The deploy workflow's `dedicated-cells` job
deploys each cell in `DEDICATED_CELLS` after production, each with its own
approval. `deploy/runbooks/dedicated-cell.md` is the bring-up order.

## Ahead of the penetration test (S6.9)

The test has not run. What its scope (SCIM, the audit API, exports, keys)
was built to withstand, each with a test:

- SCIM and API tokens are 256-bit, stored as SHA-256, compared in the
  database through a crossing point that returns only the tenant; another
  tenant's resources are 404, a wrong token 401.
- The audit API refuses malformed, non-canonical (`v1.007`) and
  out-of-range cursors and limits; the board pages and the API are
  `no-store`.
- SCIM bodies are limited to 1 MiB and fuzzed (`FuzzPatch`); a refused
  PATCH leaves the user unchanged.
- Customer bucket names with dots are refused (virtual-host TLS), and every
  export PUT carries `x-amz-expected-bucket-owner` inside the signature.
- Export keys must be valid MLKEM768-X25519 keys; classical age recipients
  and random bytes are refused.
- Key ARNs only, never aliases, which can be re-pointed unseen.
- Client addresses in the log are the load balancer's last
  `X-Forwarded-For` entry, not the client's claim.

## SOC 2 year two (S6.10)

- **SUP-1**: every access by the company's staff to a tenant's data is in
  that tenant's audit log with a ticket. `migrate support access TENANT
  TICKET PERSON REASON` records it (actor `support staff:<person>`), and
  `controls.Operate` matches every support session in the company's access
  logs to such an event by the same person, for the same tenant, made at
  most an hour before; a session without one is an exception.
- **RES-1** for cells: a dedicated cell's environment file, `cell` and
  state key must agree. `check.py` passes all 74 checks of
  `deploy/terraform/stage6`, and the controls test checks that three broken
  copies of `ded-bigco` each fail RES-1.
- The system description must add the SCIM endpoint, the audit log, the
  keyring, any cells, and the customer's new responsibilities (key policy,
  bucket policy, identity provider, private export key) before the second
  period starts on 1 January 2028.

## Terraform

`deploy/terraform/stage6` is Stage 5's directory with the `cell` variable
and `local.cell`, tags `stage = 6` and `cell`, `AUTOPILOT_REGION` and the
peer hosts keyed by cell, `cell = ""` in the shared environments,
`env/ded-bigco.*`, and `enterprise.tf`: the worker's two cross-account
grants (KMS with the tenant and purpose context, `PutObject` under
`autopilot-audit/`), each excluding the product's own account, and the
worker role's ARN as an output for customers' policies.
`scripts/rollout.sh` and the deploy action apply `stage6`; CI adds it to
the Terraform matrix and runs the controls check on it.

## Departures from the report and the starter

- The migration is `008_stage6.sql` (`007` is Stage 5's).
- Exports use `crypto/hpke`; `pqhpke` stays as the cross-check.
- SCIM sits on the database through an interface (`scim.Backend`), one
  transaction per request; the starter's in-memory directory is kept for
  the package's own tests (`scim.Memory`).
- API tokens are per person (scope `audit:read`), so deactivation knows
  whose tokens to revoke; the report does not say who owns a token.
- The customer's policy templates name the worker role as Terraform names
  it, `autopilot-cloud-scanner-<env>`.
- A dedicated cell keeps `env = "prod"` and runs in its own account, as
  the EU does; the starter's `env = "ded-bigco"` would have made names too
  long for load balancers. RES-1 checks the environment file's name.
- A dedicated cell has its own GitHub App and is never offered to another
  customer's installation.
- The starter's `lab_cidr` lives in `deploy/terraform/lab`, as in Stages 4
  and 5.
- Step 2 of the SOPS plan is built as a verified pull request; the report
  counts it in S6.3's runner work.
- Data findings with a recipient that does not decode are `blocked` (the
  collector says `fail`, which the finding table does not take).

## Verification

On a fresh clone of this branch: `go vet ./...`, `gofmt`, and
`go test -race -count=1 ./...` with a scratch PostgreSQL 16
(`PGTEST_REQUIRED=1`) and Python's cryptography 50: 333 top-level tests
and fuzz targets, 34 more than Stage 5; 328 pass and 5 skip (the
screenshot writers, which run only with `BOARD_SNAPSHOT_DIR`). Statement
coverage of the new packages: `datakeys` 91.4%, `cmk` 89.1%, `auditlog`
86.0%, `pqhpke` 82.2%, `scim` 80.1%; `mtc` 87.0% with the S6.4 code. The
four new fuzz targets ran 15 to 45 seconds each; the `.sops.yaml` edit's
first run found a file it edited wrongly, fixed below. `check.py` passes Stage 6's 74 checks and Stage 5's 70.
`scripts/ci/newest-stage.sh` passes, `scripts/release/test_release.sh`
passes, and `scripts/rollout.sh` takes `env/ded-bigco.tfvars` with its
backend file and refuses an `AWS_REGION` other than the cell's. All of
this was run again on a fresh clone of the branch before pushing, the race
suite included. Terraform itself was not run (no
Terraform binary here): the configuration was parsed with python-hcl2 and
checked for references and formatting by script; CI's `terraform (stage6)`
job validates it.

```sh
go vet ./...
eval "$(scripts/pgtest.sh start)"
go test -race -count=1 ./...
scripts/pgtest.sh stop
python3 -I scripts/controls/check.py deploy/terraform/stage6
scripts/ci/newest-stage.sh
```

New tests: `internal/platform` (`TestSCIMOnBoard`, `TestAuditLogOnBoard`,
`TestCustomerManagedKey`, `TestDataTab`, `TestS3CustomerBucketsOwner`, the
dedicated cell in `TestTwoRegions`), `internal/store` (`TestAuditLogStore`,
`TestSCIMStore`, `TestCellsAndKeys`), `internal/datakeys`
(`TestReplaceRecipients`, `FuzzReplaceRecipients`), `internal/pqhpke`
(`TestAgainstStandardLibrary`), `internal/auditlog` (`TestLineAndOpen`),
`internal/scim` (`TestAuditEvents`, group paging and atomic patches),
`internal/controls` (SUP-1, RES-1 for cells), `cmd/migrate` (`support
access`), `cmd/app` (cells), and the starter's tests for `datakeys`,
`pqhpke`, `scim`, `auditlog`, `cmk`, `mtc`, `civerify` and `region`. CI
fuzzes four new targets: age recipients, MTC properties, SCIM PATCH, and
the `.sops.yaml` edit (whose first find, a file with no `creation_rules`,
is kept as a seed: the edit now refuses such a file, and refuses any edit
that leaves a classical recipient in the rule).

## What is left

- **The SOPS runner job** (steps 3 to 5 and `RotationCheck` on the
  customer's runner), **the KMS ML-KEM libraries and template**, and pinned
  **sops and age** in the lab images; then checking an `age-keygen -pq`
  identity against the export script.
- **Okta and Entra** developer tenants sending SCIM to a staging host.
- **A customer's key and bucket** in a second company account: the
  cross-account grants, the key policy and the bucket policy for real.
- **The penetration test** (booked for March) and its fixes.
- **Public MTCs** when a CA issues them: the real log, ACME alternates and
  trust-anchor selection in a TLS server.
- **A dedicated cell** when one is ordered; the shared cells' system
  description for year two.
- **Retention** of audit events (the contract's period) and a streaming
  endpoint for systems that pull.

## Final check before deployment

Run on 11 December 2026 over all seven stages (branch `pre-deploy`). On a
fresh clone: `gofmt`, `go vet`, the race suite with PostgreSQL (68
packages), the Python tests, the controls check (74 of 74), the release
test, `newest-stage.sh`, `third-party.sh verify` against upstream, and
every Terraform and environment file parsed. The built `migrate` applied
migrations 001 to 008 to an empty database, set the application role,
created a tenant and recorded a support access; the built `app web` then
passed `smoke-app.sh`. All 74 routes were listed: every page behind a
session, every change behind a member's form with its CSRF token, and the
rest public by design with their own checks (webhooks, SCIM and the audit
API's bearer tokens, the signed directory, the sign-in callbacks).

Found and fixed:

- **Two repositories with the same file shared one finding** (the Stage 2
  limitation): the second repository's scan overwrote the first's. A
  GitHub finding's identifier now carries its repository's ID
  (`r<repo>-…`), as GitLab's carries the project's; branches follow.
  Fixed before any data exists, so nothing needs migrating
  (`TestSameFileInTwoRepositories`).
- **The EU and dedicated cells could not be set up**: the organisation's
  guardrail allowed only `us-east-1`, `bootstrap` knew only prod, staging
  and lab (so no deploy role trusted `eu-production` or a cell's
  environment, and the state bucket could not be in the EU), and the
  registry let only staging pull. Fixed in `org`, `bootstrap` and
  `images`.
- **Operator scripts read Stage 1's outputs** (`sweep.sh`, `optout.sh`);
  they read `stage6`'s, and `newest-stage.sh` now checks every script.
- The App smoke test checks that SCIM and the audit API refuse a request
  without a valid token; docs, runbooks and Dependabot point at `stage6`;
  `app-setup.md` names the optional Administration permission.

Found and not fixed: in `eu-central-1` the scan sandbox, which has no
route out, cannot pull its image from the registry in `us-east-1`. The EU
needs the registry replicated first (`deploy/runbooks/eu-region.md`).
Production and staging in `us-east-1`, and dedicated cells there, are not
affected.

Not run here, so first run in CI or AWS: `terraform fmt` and `validate`
(no Terraform binary), `govulncheck` and the image builds (no network to
their sources), `helm lint`, and anything against AWS or GitHub.
