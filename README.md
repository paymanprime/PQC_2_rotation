# Rotation Autopilot

The Classical-Crypto Triage and Rotation Autopilot, built stage by stage
from the plans of December 2026. This repository holds the product's code,
its infrastructure and its delivery pipeline.

**Current stage: Stage 2, the App beta and version 1.** Stage 1 was the
certificate wedge: from 15 March 2027 Chrome stops trusting certificate
chains that include a CA certificate with an ECDSA P-256 key, and Stage 1
gave design partners a command-line tool, e-mail alerts and deadline-day
tooling around the public self-check of Stage 0. Stage 2 adds:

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

## Layout

| Path | What |
|---|---|
| `cmd/autopilot` | The command-line tool: `scan`, `fix`, `verify`, `evidence`, `rollback`, `sweep`, `deadline` |
| `cmd/selfcheck` | The self-check service (with alert sign-up when `DATABASE_URL` is set) |
| `cmd/alerts` | The alerts service: re-checks, alerts, the outbox, retention |
| `cmd/migrate` | Database migrations, the application role, opt-outs |
| `cmd/sweeptask` | The scheduled deadline-day sweep |
| `cmd/app` | The GitHub App: `app web` (webhooks, board) and `app worker` (jobs) |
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
| `internal/awsconn`, `fakeaws` | The AWS connector and a fake AWS for tests |
| `third_party/pq` | `github.com/lib/pq` v1.12.3, copied unchanged (see its README) |
| `deploy/terraform/` | `org`, `bootstrap`, `images` (registries, release key), `stage0`, `stage1`, `stage2` (the service now), `lab` (the lab account) |
| `deploy/lab`, `deploy/runbooks` | The lab runner image; runbooks for the App's setup, key and operations |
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
```

The lab tests that start nginx and sshd need root and skip without it; CI
runs them as root in the `lab` job. To record lab runs on this machine:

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
After that, every merge to `main` builds six signed images, rolls them out
to staging (infrastructure, then migrations, then the new images), runs the
smoke tests, waits for a person's approval and does the same in production.
The App starts once its GitHub secrets and key are in place
([`deploy/runbooks/app-setup.md`](deploy/runbooks/app-setup.md)).
Releases of the tool are made by pushing a `v*` tag, once
`RELEASE_ENABLED` is set.

Operations: [`docs/runbooks.md`](docs/runbooks.md),
[`docs/deadline-day.md`](docs/deadline-day.md) and, for the App,
[`deploy/runbooks/app-operations.md`](deploy/runbooks/app-operations.md).

## Status

[`docs/stage2.md`](docs/stage2.md) records what Stage 2 built, how it was
verified, where it departs from the Stage 2 plan and the starter code, and
what still needs GitHub, the AWS accounts, the network or people.
[`docs/stage1.md`](docs/stage1.md) does the same for Stage 1. [`docs/stage0.md`](docs/stage0.md)
does the same for Stage 0.
