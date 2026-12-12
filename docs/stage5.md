# Stage 5: what was built, what was verified, what is left

Stage 5 follows Gate 3 (Stage 5 report, 10 December 2026). It widens the
product to GitLab, single sign-on and a check in the customer's own CI,
adds Google Cloud and an EU region when a contract needs them, moves the
lab into microVMs, recognises Merkle Tree Certificates, re-signs releases
with ML-DSA, and turns the SOC 2 Type I report into a Type II. Milestones:

- **M9, version 2.1, 1 October 2027**: a GitLab customer has merged a
  verified change opened by the product; one tenant signs in only through
  its own identity provider; the CI check is published for GitHub Actions
  and GitLab CI.
- **M10, Google Cloud and the EU region**, within eleven weeks of a signed
  order that needs them.
- **M11, version 3, 17 December 2027**: rehearsals in Firecracker microVMs;
  a customer's release re-signed with ECDSA and ML-DSA with the verifier
  matrix recorded; MTC inclusion proofs checked.
- **M12, SOC 2 Type II, 28 February 2028**, covering 1 July to 31 December
  2027.

This branch holds the code, infrastructure and pipeline. Nothing here has
run against a real GitLab, identity provider, Google Cloud project, KVM
host, second region or auditor; the last section lists what needs them.

## Work packages

| Package | What | State |
|---|---|---|
| S5.1 | Hire handover | People: the runbooks below are the handover material |
| S5.2a | GitLab client, fake GitLab, change flow | Built (`internal/gitlab`, `internal/fakegl`) and wired: `mr.open` opens merge requests from the product's branch with a commit status |
| S5.2b | GitLab onboarding | Built: group and project access tokens, discovery with subgroups, webhooks the product registers itself, signed and legacy deliveries, self-managed instances with a private CA. OAuth applications and the Community Edition acceptance test are not built |
| S5.3 | Single sign-on | Built: OpenID Connect with PKCE, nonce and a browser-bound, single-use state; viewers and members; enforcement; every access change in the evidence chain. SAML is not built |
| S5.4 | The verifier as a CI check | Built (`cmd/autopilot-verify`, `internal/civerify`, `ci/github/verify`, `ci/gitlab/templates`); the release workflow builds its archives |
| S5.5 | Google Cloud (conditional) | Terraform collectors and the key-exchange edit run in every scan; the live connector is not built |
| S5.6 | EU region (conditional) | Built and tested with two deployments in one test; `deploy/terraform/stage5` takes the region as a variable and passes RES-1; nothing applied |
| S5.7 | MicroVM lab | The plan builder and result frames (`internal/microvm`); the lab Terraform moves to c8i with nested virtualization and Firecracker v1.15.1. The host-side runner is not built |
| S5.8 | MTC readiness | Built (`internal/mtc`; the inventory names the MTC algorithm) |
| S5.9 | Release re-signing | Built: DSSE dual signing and the verifier matrix (`internal/resign`), run by the worker on a release submitted on the board |
| S5.10 | Type II operating tests | Built (`internal/controls/operating.go`, `cmd/operating`); the exports that feed it are not |

## GitLab

A member connects a group (or one project) on the GitLab page with a group
or project access token. The web tier seals the token (see *Data keys*)
and queues `gitlab.connect`. The worker reads the token's expiry, lists
the projects under the namespace (subgroups included, archived and empty
ones left out, at most 2,000), and registers its webhook on each project:
push and merge request events, TLS verification on, and a secret token
generated for that connection. A token without the Maintainer role cannot
manage webhooks; the connection still works and says pushes are not seen.

Each project is scanned at its default branch's tip, through the same
sandbox as GitHub repositories. Findings are stored with source `gitlab`;
their identifiers carry the project's ID (`p1000-fe3e9fbe`), so two
projects with the same file stay two findings, and the branch is
`autopilot/p1000-fe3e9fbe`. Asking for a change queues `mr.open`, which
commits to the product's branch, opens a merge request and posts a commit
status with the verification. The change flow refuses the default branch,
CI configuration and a branch a person has committed to.

The webhook endpoint is `/gitlab/webhook/<connection>`. A delivery must
prove itself before anything is read from it: with a signing token the
customer set on the hooks, only a valid `webhook-signature` within five
minutes is accepted (a legacy token alone is refused); otherwise the
`X-Gitlab-Token` must match. Deliveries are deduplicated by `webhook-id`
or `X-Gitlab-Event-UUID`. A push to the default branch queues a scan; a
merged merge request from the product's branch marks the change merged
and closes its evidence, as a merged pull request does. Removing a
connection discards its token; its webhooks then fail with 404.

`TestGitLabEndToEnd` runs this against the fake GitLab over TLS: connect,
two projects with webhooks, a certbot finding, merge request `!1` with a
`success` status, the merge event closing the evidence record with the
merge commit, a redelivery answered `duplicate`, wrong and missing tokens
refused, pushes to another branch or from another project ignored, and
the removed connection's webhook refused.

![The GitLab page](img/stage5-board-gitlab.png)

## Single sign-on

On the Access page a member sets the tenant's OpenID Connect provider:
issuer, client, secret (sealed) and the e-mail domains that may sign in.
The sign-in link is `/sso/<tenant>/login`. The state, nonce and PKCE
verifier are kept server-side, hashed, bound to a cookie of the browser
that started the sign-in, usable once and for ten minutes
(`sso_take_pending`). The ID token is verified by `internal/sso` with an
algorithm allow-list tied to the key type. A person is (issuer, subject),
never an e-mail address alone. A first sign-in joins as a **viewer**, who
can read the board and change nothing; a member grants member rights.
The role is read from the database on every change a session makes, so a
role taken back applies at once. A sign-in through the provider lasts at
most 12 hours.

**Enforcement** turns GitHub sign-in off for the tenant: `tenants_for_user`
no longer returns it, and a GitHub session issued before is refused on the
next page. Enforcement is turned on or off only from a session signed in
through the current provider, so a provider that does not work cannot lock
everyone out; replacing the provider turns it off. If the provider breaks
after enforcement, the operator's break-glass is
`migrate sso enforce <tenant> off`. Setting the provider, enforcement and
every role change are `access.change` records in the evidence chain
(ACC-2's population).

`TestSingleSignOn` covers the http issuer refused, a first sign-in as a
viewer refused a change, a foreign domain refused, a callback without a
pending sign-in refused, enforcement refused from a GitHub session, a
grant applying to an open session, GitHub sign-in refused after
enforcement, a demotion applying at once, and four chain records.
`internal/sso`'s own tests accept the two valid tokens and refuse the
thirteen attacks in their table, from `alg: none` and an HS256 token keyed
with the public key to a state from another browser and a provider mix-up.

![The Access page, signed in through the provider](img/stage5-board-access.png)

**A GitLab-only customer** has no GitHub installation. The operator creates
its tenant (`migrate tenant add NAME`, in this deployment's region) and
its provider (`migrate sso set TENANT ISSUER CLIENT_ID DOMAINS`, the
secret from `SSO_CLIENT_SECRET`); its people sign in through the provider,
and the first member is granted by the operator or by a GitHub member.

## The CI check

`autopilot-verify` judges a change in the customer's CI by scanning the
base and head trees: a setting made weaker, post-quantum protection lost or
a file that stops parsing fails; a fix passes; a change that leaves the
finding in place (a wrong algorithm name) is neutral. It writes SARIF for GitHub code scanning
and a Code Quality report for GitLab's merge request widget. The GitHub
Action (`ci/github/verify`, used as
`paymanprime/rotation_pqc/ci/github/verify@<commit>`) and the GitLab
component (`ci/gitlab/templates/verify.yml`, to be mirrored into a GitLab
project) download the binary from this repository's releases and check it
against the SHA-256 the user pins; inputs reach scripts only as
variables, and both check the version and checksum's shape first. The
release build now adds `autopilot-verify_<version>_linux_{amd64,arm64}.tar.gz`
to `SHA256SUMS` (so to its ML-DSA-65 signature and Sigstore bundle), and
`scripts/release/test_release.sh` checks an archive and runs it as the
templates do. CodeQL's upload action is pinned to v4.39.6's commit.

## The EU region

Each region is a full deployment: its own account, database, buckets,
keys and workers. The database records which region it serves, once
(`migrate`, from `AUTOPILOT_REGION`; a database serving `eu` refuses `us`),
and every tenant created there takes that region, which a trigger keeps
fixed. With `PEER_HOSTS` naming more than one region:

- **A guard** in front of every route looks up a tenant in the path in the
  region directory. A browser for another region's tenant is sent there
  (307); anything else gets 421 with the right URL.
- **A forwarder** in front of `/github/webhook` reads only the installation
  ID. An event for another region is forwarded byte for byte and verified
  again there; a forwarded event is never forwarded again. An unknown
  installation, or a directory that cannot be read, gets 503: nothing is
  handled in the wrong region.
- **The setup page.** GitHub sends a person to `/github/setup` after they
  install the App. They sign in with GitHub, and if GitHub says they can
  see the installation, they choose its region. The region is recorded,
  and a `region.redeliver` job tells the other regions and asks GitHub to
  deliver again the events held with 503 meanwhile (each failed event
  once, its newest attempt).
- **The directory** holds keys (`github:<installation>`, `tenant:<id>`,
  `gitlab:<connection>`) and region names, nothing else. Regions tell each
  other through `/internal/directory`, signed with `DIRECTORY_KEY`
  (HMAC-SHA256 over a timestamp and the body, five minutes); the first
  record stands. The report asks for mutual TLS here; behind the load
  balancer the shared key is what this build does.
- GitHub sign-in at the wrong host sends the person to the host of the
  region where their installations are.
- Every installation and tenant is recorded in its own region's directory
  when it is created, even with one region, and the migration records the
  ones that already exist, so turning a second region on holds no existing
  installation's events. Tenants created before then are not announced to
  the new region; its guard and sign-in simply do not redirect for them.

`TestTwoRegions` runs a US and an EU deployment, each with its own
database: the held event (503), the region page, a forged choice refused,
the redelivery of exactly the two failed deliveries of the installation
(not the successful one of another), the EU learning the installation, the
redelivered event forwarded and stored only in the EU (with region `eu`),
a forged forwarded event refused by the EU, the EU's tenant announced to
the US, the guard's 307 and 421, sign-in redirected, and the directory
endpoint's six cases.

**Terraform.** `deploy/terraform/stage5` is Stage 4's configuration with
the region a variable (`us-east-1` or `eu-central-1`), every ARN built from
the partition, and the state's region moved into each environment's
backend file (`env/prod.hcl`, `env/staging.hcl`, `env/eu-prod.hcl`).
`env/eu-prod.tfvars` is EU production. `stage5.tf` adds the data keys,
the directory key and the region settings the web, worker and migrate
tasks read. The load balancer's log-delivery account is per environment.
The deploy workflow's `eu-production` job runs only when the repository
variable `EU_PRODUCTION` is `true`; `deploy/runbooks/eu-region.md` is the
bring-up order.

**RES-1** (`scripts/controls/check.py`) fails on any region or `arn:aws:`
written into a Terraform file other than the region variable, and on an
environment whose region, region code and state region disagree. Stage 5
passes all 70 checks (one exemption, as before); Stage 4 fails 14, all
RES-1, which is why it stays in CI. ACC-2 and RES-1 are in the catalogue.

## Data keys

GitLab tokens, webhook secrets and identity-provider secrets are stored in
the database sealed with AES-256-GCM (`internal/seal`) under `DATA_KEYS`,
with what they belong to (`gitlab-token:<tenant>:<connection>`,
`sso:<tenant>`, ...) as associated data, so a sealed value moved to another
row does not open. The report keeps such secrets in Secrets Manager; this
build seals them in the database because the web tier, which receives
them, has no AWS role by design (Stage 2), and giving it one to write
secrets would undo that. Terraform creates the first key; rotation puts a
new key first and keeps the old one until nothing sealed under it remains.

## Google Cloud

Every scan reads Terraform for Google Cloud: KMS signing keys,
Certificate Authority Service CAs and Certificate Manager keys with
classical algorithms become `sign` findings (`gcp-terraform`), and SSL
policies that defer post-quantum key exchange
become a verified change where the provider allows `ENABLED` (7.34 and
later), otherwise a finding that says to upgrade the provider. The live
connector, for what Terraform does not hold, waits for a customer that
needs it (M10).

## The microVM lab

`internal/microvm` builds and checks a Firecracker job: started by the
jailer as an unprivileged user in its own PID namespace with cgroup
limits, `--no-api`, a read-only root and at most one writable scratch
disk, no network interface, no SMT, results over vsock in length-prefixed
frames, and a guest panic that stops the VM. `Check` runs on every job and
refuses 11 weakened configurations. The
lab's Terraform (`deploy/terraform/lab`) moves to c8i.large with nested
virtualization (AWS provider ≥ 6.33) and installs Firecracker v1.15.1 and
its jailer, checked against the published SHA-256; `lab_isolation =
"gvisor"` keeps the old runtime for the cut-over. `CheckVersion` refuses
releases with the two 2026 advisories, and `TestPinnedRelease` reads the
pinned release from the lab Terraform. The host-side runner that boots a
job is not built: there is no `/dev/kvm` here.

## Merkle Tree Certificates

`internal/mtc` reads MTC proofs and checks subtree inclusion: in trees of
up to 40 leaves, all 16,776 inclusion proofs verify and all 31,912 tampered
or truncated ones are refused.
The certificate inventory names the MTC algorithm (`1.3.6.1.5.5.7.6.67`).
No CA issues MTCs yet, so nothing here has met a real log.

## Release re-signing

On the Releases page a member submits a release's DSSE envelope and the
public keys its consumers trust (ECDSA P-256 and ML-DSA-65). The worker's
`resign.matrix` job runs it through the verifiers the matrix models: the
product's own in each roll-out phase, a keyid-bound verifier with a
classical key and threshold one (securesystemslib 1.3.1's behaviour, as
`TestVerifierMatrix` measures it), and a strict verifier that requires
every signature to verify under its keyid's key. A signature no trusted key
verifies raises an alert. The result is a `resign.matrix` record in the
evidence chain. ML-DSA is verified with Go 1.27's `crypto/mldsa`;
`TestMatrixInGo` reproduces the Python-measured verdicts for the same
seven envelopes.

![A release whose ML-DSA signature was altered](img/stage5-board-release.png)

## Type II

`controls.Operate` tests every occurrence of eight controls over a period
and draws the deterministic sample the auditor will draw from the same
seed. `cmd/operating` runs it over an exported population and writes the
weekly report, exiting 1 on any exception. The exports from GitHub, the
evidence chain and the HR record are not built; the report lists them as
open too.

## Departures from the report and the starter

- The migration is `007_stage5.sql` (`006` is Stage 4's). It also adds the
  deployment's region (`deployment`, set once), GitLab projects, pending
  sign-ins, job kinds for connecting and redelivery, and lets
  `region.redeliver` jobs have no tenant (the installation has none yet).
- Secrets are sealed in the database, not kept in Secrets Manager (above).
- The region settings are `AUTOPILOT_REGION`, `PEER_HOSTS`
  (`us=https://...,eu=https://...`) and `DIRECTORY_KEY`.
- The lab stays in the lab account's Terraform (`deploy/terraform/lab`),
  as in Stage 4; the starter's `stage5/lab.tf` is folded into it.
- The CI templates point at this repository's releases.
- The report's directory endpoint is mutually authenticated; this one is
  signed with a shared key.
- The starter's `rollout.sh` took a `STAGE`; this repository's takes the
  environment file and finds its backend file beside it.

## Verification

On a fresh clone of this branch: `go vet ./...`, `gofmt`, and
`go test -race -count=1 ./...` with a scratch PostgreSQL 16
(`PGTEST_REQUIRED=1`), Python's cryptography 50, securesystemslib 1.3.1,
jsonschema and PyYAML: 299 top-level tests and fuzz targets, 44 more than
Stage 4; 295 pass and 4 skip (the screenshot writers, which run only with
`BOARD_SNAPSHOT_DIR`). Statement coverage of the new packages: `seal`
93.5%, `microvm` 93.5%, `mtc` 90.6%, `resign` 90.4%, `gcp` 90.3%,
`civerify` 87.1%, `sso` 85.8%, `gitlab` 83.5%, `region` 78.4%. The three
new fuzz targets ran 15 seconds each with no failure.
`scripts/release/test_release.sh` builds, checks and runs an
`autopilot-verify` archive; `check.py` passes Stage 5's 70 checks;
`scripts/rollout.sh` picks each environment's backend file and refuses an
`AWS_REGION` that is not the environment's. Terraform itself was not run
(no Terraform binary here): the configuration was checked for references
and formatting by script, and CI's `terraform (stage5)` job validates it.

```sh
go vet ./...
eval "$(scripts/pgtest.sh start)"
go test -race -count=1 ./...
scripts/pgtest.sh stop
python3 -I scripts/controls/check.py deploy/terraform/stage5
scripts/release/test_release.sh
scripts/ci/newest-stage.sh
```

New tests: `internal/store` (`TestRegionAndDirectory`, `TestSSOStore`,
`TestGitLabStore`, `TestReleaseStore`), `internal/platform`
(`TestGitLabEndToEnd`, `TestSingleSignOn`, `TestReleaseMatrixOnBoard`,
`TestTwoRegions`), `internal/gitlab` (`TestDiscoverAndHooks`,
`TestTokenExpiry`, `TestParseEvent`), `internal/seal`, `internal/resign`
(`TestMatrixInGo`), `cmd/app` (`TestLoadStage5`), `cmd/migrate` (region,
`tenant add`, `sso set`, `sso enforce`), `cmd/operating`, and the
starter's tests for `civerify`, `gcp`, `gitlab`, `microvm`, `mtc`,
`region`, `resign`, `sso`, `kex` (Google Cloud) and `controls`
(operating). CI adds `stage5` to the Terraform matrix, runs the controls
check on it, and fuzzes three new parsers (GitLab's webhook headers, the
microVM result frames, MTC proofs).

## What is left

- **A real GitLab**: GitLab.com and a self-managed instance (Community
  Edition in the lab is S5.2b's acceptance test); OAuth applications.
- **A real identity provider**, and SAML through a maintained library.
- **Google Cloud**: the live connector, when a contract needs it.
- **The EU**: the account, state bucket, App key import, DNS and
  certificates, the shared directory key, then `eu-prod`
  (`deploy/runbooks/eu-region.md`); the four non-Terraform paths of the
  report's Section 8.3 (model providers, software services, e-mail,
  people) need decisions first.
- **The microVM host runner** and a guest image, on a c8i host.
- **MTCs** from a real CA and log.
- **Re-signing a customer's release** with KMS ML-DSA, and our own releases
  as a DSSE envelope.
- **Type II**: the exports, the weekly run through the observation period,
  and the auditor.
- **Known limitation carried from Stage 2**: a GitHub finding's identifier
  does not name its repository, so two repositories with the same file at
  the same path share one finding. GitLab findings carry the project.
