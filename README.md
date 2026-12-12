# Rotation Autopilot

The Classical-Crypto Triage and Rotation Autopilot, built stage by stage
from the plans of December 2026. This repository holds the product's code,
its infrastructure and its delivery pipeline.

**Current stage: Stage 6 (versions 3.1, 3.2 and 4: data keys, enterprise, dedicated cells).**
Stage 1 was the certificate wedge: from 15 March 2027 Chrome stops trusting
certificate chains that include a CA certificate with an ECDSA P-256 key,
and Stage 1 gave design partners a command-line tool, e-mail alerts and
deadline-day tooling around the public self-check of Stage 0. Stage 2
added:

- **A GitHub App** (`cmd/app`): organisations install it; it scans their
  repositories in a sandbox with no credentials and no route out, keeps a
  per-tenant deadline queue on a board behind GitHub sign-in, and opens pull
  requests with verified changes and a check run. After a merge it keeps an
  evidence record and re-checks the host the change names.
- **Key exchange** (`internal/kex`): hybrid post-quantum TLS for nginx, AWS
  load balancers and Go, and SSH for OpenSSH, each change backed by a lab
  run of its template on the server version it depends on
  (`internal/lab`, `cmd/labrun`, `internal/labruns`).
- **An AWS connector** (`internal/awsconn`): a read-only role in the
  customer's account, with an external identifier per connection, scanned
  daily for ACM certificates and load-balancer policies.

Stage 3 adds the changes that need a staged rollout, because a mistake
locks people out or breaks every client at once:

- **A customer-side runner** (`cmd/runner`, `deploy/helm/autopilot-runner`):
  outbound only, it probes and reads only what its allow-list names and
  sends back counts, over TLS 1.3 with X25519MLKEM768 and ML-DSA-65
  certificates from a CA whose key stays in KMS (`app runner-control`).
- **Canaries** (`internal/canary`, `internal/logtap`): a two-arm sequential
  test on handshake failures, window by window, from nginx, sshd or
  load-balancer connection logs, with a soak when traffic is thin. It
  recommends promote or roll back on the pull request and the board; the
  customer's deployment moves the traffic.
- **Staged rotations**: SSH host keys that wait until every known client has
  the new key, token-signing keys on a schedule that rejects no valid
  token, and deploy keys replaced only after the pipeline works with the
  new one (`internal/hostkey`, `tokenkey`, `deploykey`).
- **V4** (downgrade resistance) in every lab run, a monthly rollback
  rehearsal, more server stacks, and a CycloneDX 1.6 CBOM per tenant.

Stage 4 adds post-quantum signatures where a customer can deploy them now,
a tamper-evident record of everything the product does, and assurance:

- **Internal PKI** (`internal/pki`): collectors for AWS Private CA and Vault
  in Terraform, cert-manager, step-ca, trust bundles and relying parties,
  and a five-step move to a new root whose gates keep every valid
  certificate accepted: each step a pull request, each gate cleared by a
  re-scan or a recorded acceptance. ML-DSA where every relying party has
  shown it can take it, P-384 as the interim otherwise; the ML-DSA lab
  measures who can (`internal/lab`), Go 1.27 included.
- **An evidence chain** (`internal/evidence`): every closed change,
  rotation stage, canary decision, PKI step and planner attempt is a record
  in one hash chain per tenant that PostgreSQL checks on insert and the
  services cannot change; heads signed daily with ECDSA P-384 and
  ML-DSA-65 in KMS; exports with a verifier anyone can run.
- **The planner** (`internal/planner`): for a finding no template covers, a
  model's one-file diff, offered only if it applies exactly and a re-scan
  clears the finding, labelled *Written by an agent*; off until a tenant
  turns it on.
- **SOC 2 controls in code** (`internal/controls`, `scripts/controls`), an
  audit trail kept 400 days under Object Lock, and ML-DSA tokens.

Stage 5 widens where the product works and who can use it:

- **GitLab** (`internal/gitlab`): a group or project connected with an
  access token, webhooks the product registers itself, scans on push, and
  merge requests from its own branch with a commit status.
- **Single sign-on** (`internal/sso`): a tenant's OpenID Connect provider,
  viewers and members, and enforcement that turns GitHub sign-in off; every
  access change is an evidence record.
- **The CI check** (`cmd/autopilot-verify`, `ci/`): the verifier in the
  customer's own GitHub Actions or GitLab CI, with SARIF and Code Quality
  reports.
- **The EU region** (`internal/region`, `deploy/terraform/stage5`): one
  deployment per region, a guard and a webhook forwarder, a region
  directory, and a residency control (RES-1) on the Terraform.
- **Release re-signing** (`internal/resign`): DSSE envelopes with ECDSA and
  ML-DSA checked against the verifiers consumers run; **Merkle Tree
  Certificates** (`internal/mtc`); **Google Cloud** in Terraform
  (`internal/gcp`); a **Firecracker microVM lab** (`internal/microvm`); and
  the **Type II operating tests** (`cmd/operating`).

Stage 6 moves from connections to data, and adds what larger customers
ask for:

- **Data-encryption keys** (`internal/datakeys`): SOPS rules and files, age
  files and recipients, Sealed Secrets, JWKs and KMS encryption keys, with
  committed ciphertexts marked (their values must change too), a Data tab,
  CI rules that fail a change adding classical data encryption, and step 2
  of the SOPS move as a verified pull request.
- **SCIM** (`internal/scim`): the customer's directory decides who signs in
  and with which role; deactivation ends sessions and revokes tokens at
  once.
- **The audit log** (`internal/auditlog`): a hash chain per tenant, an API,
  and hourly exports to the customer's bucket encrypted with HPKE
  (MLKEM768-X25519) to the customer's key; its head is in the signed
  evidence chain.
- **Customer-managed keys** (`internal/cmk`): kept repository snapshots
  sealed under the customer's own KMS key, failing closed when it is
  withdrawn.
- **Dedicated cells** (`deploy/terraform/stage6`, `env/ded-*`): one
  customer's own deployment; **public MTC** verification, trust anchor IDs
  and ACME alternates (`internal/mtc`); **SUP-1**, support access in the
  tenant's own log.

## Layout

| Path | What |
|---|---|
| `cmd/autopilot` | The command-line tool: `scan`, `fix`, `verify`, `evidence`, `rollback`, `sweep`, `deadline` |
| `cmd/selfcheck` | The self-check service (with alert sign-up when `DATABASE_URL` is set) |
| `cmd/alerts` | The alerts service: re-checks, alerts, the outbox, retention |
| `cmd/migrate` | Database migrations, the application role, opt-outs |
| `cmd/sweeptask` | The scheduled deadline-day sweep |
| `cmd/app` | The GitHub App: `app web` (webhooks, board), `app worker` (jobs; `-once evidence-sign` is the daily head signing) and `app runner-control` (the runners' endpoint) |
| `cmd/runner` | The customer-side runner: `enrol`, `run`, `version` |
| `cmd/scantask` | The scan sandbox task: one archive in, one result out, through presigned links |
| `cmd/labrun` | Runs the key-exchange templates in the lab and writes lab runs |
| `cmd/validate`, `cmd/ccadb-pem` | Stage 0 validation and the known-intermediates bundle |
| `internal/collect`, `deadline`, `catalogue`, `queue`, `template`, `verify`, `evidence`, `yamlite` | The tool: collectors, deadline model, chain catalogue, ranking, changes, V1/V7/V8, evidence |
| `internal/selfcheck` | The self-check's server, pages, sign-up and internal API |
| `internal/alerts`, `alertsvc` | Alert scheduling and links; the alerts service's work |
| `internal/schema`, `pgstore`, `pgtest` | Migrations; the PostgreSQL store; test databases |
| `internal/awssig`, `sesmail`, `s3obj` | SigV4 signing and the two AWS calls we make (SES, S3), standard library only |
| `internal/probe`, `chain`, `check`, `guard`, `limit`, `sweep` | Handshakes, verdicts, one check, the address guard, limits, the sweep |
| `internal/ghapp`, `fakegh` | GitHub: App tokens signed in KMS, the token broker, webhooks, OAuth, commits and pull requests; a fake GitHub for tests |
| `internal/platform`, `store` | The App: events, jobs, the board, evidence, lifecycle; tenant-scoped PostgreSQL access |
| `internal/scanjob`, `scantask`, `fetch`, `redact` | What the sandbox runs: archive extraction with limits, collectors, templates, checks, redaction |
| `internal/kex`, `lab`, `labrun`, `labruns`, `corpus` | Key-exchange collectors and templates; the lab matrix and its runner; recorded lab runs; the accuracy corpus |
| `internal/awsconn`, `fakeaws` | The AWS connector (and KMS, S3 log reads) and a fake AWS for tests |
| `internal/runner`, `canary`, `logtap`, `rollout` | The runner and its control endpoint; the canary controller; log taps; rollout plans |
| `internal/hostkey`, `tokenkey`, `deploykey`, `cbom` | Host-key, token-key and deploy-key rotation; the CBOM |
| `internal/pki`, `evidence`, `planner`, `controls` | Stage 4: the PKI graph and playbook; canonical JSON, the hash chain, signed heads and exports; the model gateway and planner; the SOC 2 control catalogue |
| `cmd/plannereval` | The planner's first-attempt pass rate on the evaluation suite, per provider |
| `internal/gitlab`, `fakegl`, `sso`, `seal`, `region` | Stage 5: the GitLab connector and a fake GitLab; OpenID Connect sign-in; secrets sealed under the data keys; regions, the guard and the forwarder |
| `internal/civerify`, `cmd/autopilot-verify`, `ci/` | Stage 5: the verifier as a CI check, the GitHub Action and the GitLab component |
| `internal/resign`, `mtc`, `gcp`, `microvm` | Stage 5: release re-signing and the verifier matrix; Merkle Tree Certificates; Google Cloud in Terraform; the microVM lab's jobs |
| `cmd/operating` | Stage 5: the SOC 2 Type II operating tests over an exported population (SUP-1 from Stage 6) |
| `internal/datakeys`, `scim`, `auditlog`, `cmk`, `pqhpke` | Stage 6: data-encryption keys and the SOPS plan; SCIM; the tenant audit log and its exports; customer-managed keys; HPKE with MLKEM768-X25519, the cross-check for `crypto/hpke` |
| `deploy/customer` | Stage 6: the key policy and bucket policy a customer applies |
| `third_party/pq` | `github.com/lib/pq` v1.12.3, copied unchanged (see its README) |
| `deploy/terraform/` | `org`, `bootstrap`, `images` (registries, release key), `stage0` to `stage5`, `stage6` (the service now, per cell), `lab` (the lab account) |
| `deploy/lab`, `deploy/runbooks`, `deploy/helm` | The lab runner image and the monthly rehearsal; runbooks for the App's setup, key and operations, the EU region, enterprise features and dedicated cells; the runner's Helm chart |
| `scripts/` | Rollout, smoke test, sweep, opt-outs, releases, root store and third-party checks, scratch PostgreSQL |
| `docs/` | Bootstrap, runbooks, deadline day, launch checklist, notes on each stage |

The only third-party Go code is the PostgreSQL driver, imported by the
programs and the tests; library code uses `database/sql`.

## Run it

Needs Go 1.27; the database tests need PostgreSQL 16's server binaries and a
user other than root.

```sh
go vet ./...
eval "$(scripts/pgtest.sh start)"      # a scratch PostgreSQL; without it, database tests skip
go test -race -count=1 ./...
scripts/pgtest.sh stop
scripts/release/test_release.sh        # needs Python cryptography >= 50
python3 -I scripts/controls/check.py deploy/terraform/stage6   # SOC 2 controls in code, RES-1 included
```

From Stage 4 the ML-DSA lab, evidence and token tests call real peers and
skip, saying so, where one is missing: Python with the packages in
`scripts/ci/requirements.txt` (cryptography with ML-DSA and OpenSSL 4.0,
pyOpenSSL, rfc8785, python-hcl2; from Stage 5 securesystemslib, jsonschema
and PyYAML), Node 22 and Java 21. CI installs them.

The lab tests that start nginx, sshd, HAProxy and Apache need root and skip
without it; CI runs them as root in the `lab` job. To record lab runs on
this machine (the monthly rehearsal does this with `-prune -strict`):

```sh
sudo go run ./cmd/labrun -out /tmp/runs     # Go templates on this toolchain, sshd on this OpenSSH
```

The tool, on the test repository:

```sh
go build -o autopilot ./cmd/autopilot
./autopilot scan -now 2026-12-17 internal/collect/testdata/repo
```

The self-check, without a database (Stage 0 behaviour):

```sh
go run ./cmd/selfcheck            # listens on :8080
curl 'localhost:8080/api/v0/check?host=www.example.com'
```

## Configuration of the self-check

Read from the environment at start-up; bad values stop the process.

| Variable | Default | Meaning |
|---|---|---|
| `DEADLINE` | `2027-03-15T00:00:00Z` | Chrome's enforcement date, shown on every page |
| `TRUST_XFF` | `0` | `1` behind the load balancer: the client is the rightmost `X-Forwarded-For` entry |
| `OPT_OUT_DOMAINS` | | Domains (and subdomains) never checked; the database list adds to it |
| `CLIENT_PER_MIN`, `CLIENT_BURST` | 10, 5 | Checks and sign-ups per client address |
| `HOST_PER_MIN`, `HOST_BURST` | 2, 2 | Fresh checks per hostname |
| `TARGET_PER_MIN`, `TARGET_BURST` | 60, 30 | Handshakes per target address, across all names |
| `MAX_INFLIGHT` | 64 | Concurrent checks per task |
| `CACHE_TTL` | `5m` | Result cache; `0s` disables it (load tests only) |
| `CHECK_TIMEOUT` | `8s` | Hard limit for one check |
| `PROBE_IPV6` | `0` | `1` to probe IPv6 addresses (Stage 1, with the egress-only gateway) |
| `INTERNAL_ADDR` | | Address of the internal check API for the alerts service (`:9090`) |
| `DATABASE_URL` | | `postgres://...`: enables sign-up, shared limits and the database opt-out list |
| `BASE_URL`, `LINK_KEY` | | Required with `DATABASE_URL`: the site's origin, and the key that signs links (32+ characters) |
| `CONFIRM_PER_HOUR` | 200 | Confirmation e-mails per hour, for the whole service |
| `USE_KNOWN_INTERMEDIATES` | `0` | Load the embedded CCADB intermediates (after the data terms review) |
| `PROBE_EGRESS_IP`, `PROBE_EGRESS_NAME`, `PROBE_EGRESS_IPV6`, `ABUSE_EMAIL`, `SITE_NAME` | | Text for the public pages; the IPv6 prefix is also refused as a target |
| `LISTEN_ADDR` | `:8080` | |

## Deploying

[`docs/bootstrap-aws.md`](docs/bootstrap-aws.md) goes from nothing to a
running staging and production service. Until its last step sets the
repository variable `DEPLOY_ENABLED`, the deploy workflow does nothing.
After that, every merge to `main` builds six signed images (runner control
runs in the App's), rolls them out
to staging (infrastructure, then migrations, then the new images), runs the
smoke tests, waits for a person's approval and does the same in production.
The App starts once its GitHub secrets and key are in place
([`deploy/runbooks/app-setup.md`](deploy/runbooks/app-setup.md)).
Releases of the tool, the runner (binaries, and a signed image on the
GitHub Container Registry) and the CI check's archives are made by pushing
a `v*` tag, once `RELEASE_ENABLED` is set. From Stage 5 the same workflow
can deploy an EU region after production
([`deploy/runbooks/eu-region.md`](deploy/runbooks/eu-region.md)).

Operations: [`docs/runbooks.md`](docs/runbooks.md),
[`docs/deadline-day.md`](docs/deadline-day.md) and, for the App,
[`deploy/runbooks/app-operations.md`](deploy/runbooks/app-operations.md).
From Stage 6, [`deploy/runbooks/enterprise.md`](deploy/runbooks/enterprise.md)
covers SCIM, the audit log and its exports, customer-managed keys and
support access, and [`deploy/runbooks/dedicated-cell.md`](deploy/runbooks/dedicated-cell.md)
brings up a dedicated cell.

## Status

[`docs/stage6.md`](docs/stage6.md) records what Stage 6 built, how it was
verified, where it departs from the Stage 6 report and the starter code, and
what still needs a real directory, a customer's key and bucket, sops and
age, a public MTC log or a penetration tester.
[`docs/stage5.md`](docs/stage5.md) does the same for Stage 5,
[`docs/stage4.md`](docs/stage4.md) for Stage 4,
[`docs/stage3.md`](docs/stage3.md) for Stage 3,
[`docs/stage2.md`](docs/stage2.md) for Stage 2, and
[`docs/stage1.md`](docs/stage1.md) for Stage 1. [`docs/stage0.md`](docs/stage0.md)
does the same for Stage 0.
