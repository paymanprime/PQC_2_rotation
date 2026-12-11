# Rotation Autopilot

The Classical-Crypto Triage and Rotation Autopilot, built stage by stage
from the plans of December 2026. This repository holds the product's code,
its infrastructure and its delivery pipeline.

**Current stage: Stage 1, the certificate wedge.** From 15 March 2027
Chrome stops trusting certificate chains that include a CA certificate with
an ECDSA P-256 key. Stage 1 adds, to the public self-check of Stage 0:

- **`autopilot`**, a command-line tool design partners run on their own
  repositories. It finds every certificate whose issuance a file controls
  (certbot, acme.sh, lego, Caddy, Traefik, cert-manager, Terraform and
  CloudFormation ACM, `aws acm describe-certificate`), dates each against the
  deadline, writes the change, verifies it, rolls it back exactly, and keeps
  an evidence record. Releases are signed with ML-DSA-65 and Sigstore.
- **E-mail alerts** on the self-check: double opt-in, an hourly re-check of
  each watched name, a message when its result changes and reminders while
  it is not passing.
- **Deadline-day tooling**: a scheduled sweep of every design partner's
  names that reports what got worse.

## Layout

| Path | What |
|---|---|
| `cmd/autopilot` | The command-line tool: `scan`, `fix`, `verify`, `evidence`, `rollback`, `sweep`, `deadline` |
| `cmd/selfcheck` | The self-check service (with alert sign-up when `DATABASE_URL` is set) |
| `cmd/alerts` | The alerts service: re-checks, alerts, the outbox, retention |
| `cmd/migrate` | Database migrations, the application role, opt-outs |
| `cmd/sweeptask` | The scheduled deadline-day sweep |
| `cmd/validate`, `cmd/ccadb-pem` | Stage 0 validation and the known-intermediates bundle |
| `internal/collect`, `deadline`, `catalogue`, `queue`, `template`, `verify`, `evidence`, `yamlite` | The tool: collectors, deadline model, chain catalogue, ranking, changes, V1/V7/V8, evidence |
| `internal/selfcheck` | The self-check's server, pages, sign-up and internal API |
| `internal/alerts`, `alertsvc` | Alert scheduling and links; the alerts service's work |
| `internal/schema`, `pgstore`, `pgtest` | Migrations; the PostgreSQL store; test databases |
| `internal/awssig`, `sesmail`, `s3obj` | SigV4 signing and the two AWS calls we make (SES, S3), standard library only |
| `internal/probe`, `chain`, `check`, `guard`, `limit`, `sweep` | Handshakes, verdicts, one check, the address guard, limits, the sweep |
| `third_party/pq` | `github.com/lib/pq` v1.12.3, copied unchanged (see its README) |
| `deploy/terraform/` | `org`, `bootstrap`, `images` (registries, release key), `stage0`, `stage1` (the service now) |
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
After that, every merge to `main` builds four signed images, rolls them out
to staging (infrastructure, then migrations, then the new images), runs the
smoke test, waits for a person's approval and does the same in production.
Releases of the tool are made by pushing a `v*` tag, once
`RELEASE_ENABLED` is set.

Operations: [`docs/runbooks.md`](docs/runbooks.md) and
[`docs/deadline-day.md`](docs/deadline-day.md).

## Status

[`docs/stage1.md`](docs/stage1.md) records what Stage 1 built, how it was
verified, where it departs from the Stage 1 plan and what still needs the
AWS accounts, the network or people. [`docs/stage0.md`](docs/stage0.md)
does the same for Stage 0.
