# Rotation Autopilot

The Classical-Crypto Triage and Rotation Autopilot, built stage by stage
from the plans of December 2026. This repository holds the product's code,
its infrastructure and its delivery pipeline.

**Current stage: Stage 0, the public self-check.** A page and a JSON
endpoint that say, in a few seconds and without signing in, whether a site's
certificate chain will survive Chrome's distrust of CA certificates with
ECDSA P-256 keys on 15 March 2027, and whether the server negotiates
post-quantum key exchange. Stage 0 also lays the platform every later stage
stands on: the repository, CI, the AWS accounts and guardrails, and the
deploy path.

## What the check does

For a hostname it resolves the name, makes up to six TLS handshakes (three
key-exchange offers to each of up to two IPv4 addresses) from one published
egress address, rebuilds every certificate path to the Chrome Root Store,
and gives one of six verdicts:

| Verdict | Meaning on the deadline |
|---|---|
| pass | Chrome will accept the chain |
| pass-with-warning | A compliant path exists, but the server also sends a certificate that forms a P-256 path |
| at-risk | A compliant path exists only through a certificate the server does not send |
| incomplete | The served certificates do not reach a Chrome root |
| fail | No compliant path; Chrome will reject the site |
| not-valid-now | The chain already fails for another reason |

The rules are in `internal/chain/analyze.go` and follow Section 3.3 of the
Stage 0 plan; every page also lists what the check cannot know.

## Layout

| Path | What |
|---|---|
| `cmd/selfcheck` | The web service: routes, limits, cache, pages, configuration |
| `internal/probe` | One TLS handshake per offer, read from the wire and cross-checked with `crypto/tls` |
| `internal/chain` | Verdicts; P-256 detection; the Chrome Root Store loader and its pinned copy |
| `internal/guard` | Input normalisation and the address guard that keeps probes off private networks |
| `internal/check` | One check end to end |
| `internal/limit` | Keyed token buckets |
| `cmd/validate` | Staging validation: fixtures, the 1,000-name breadth run, the load test |
| `cmd/ccadb-pem` | Builds the known-intermediates bundle from a CCADB report |
| `scripts/` | Root store pin and verify, the post-deploy smoke test, the independent agreement check |
| `deploy/terraform/` | `org` (organisation, guardrails, trail, staff access), `bootstrap` (per-account state and CI roles), `images` (registry), `stage0` (the service) |
| `.github/` | CI, deploy, the daily root store watch, Dependabot |
| `docs/` | AWS bootstrap, launch checklist, runbooks, notes on this stage |

The service uses only the Go standard library: `go.mod` has no
requirements.

## Run it

Needs Go 1.27.

```sh
go vet ./...
go test -race -count=1 ./...
go run ./cmd/selfcheck            # listens on :8080
curl 'localhost:8080/api/v0/check?host=www.example.com'
```

The Python agreement check has its own tests:

```sh
pip install -r scripts/validate/requirements.txt
python3 -m unittest discover -s scripts/validate
```

## Configuration

Everything is read from the environment at start-up; bad values stop the
process. Defaults are the production values of the Stage 0 plan.

| Variable | Default | Meaning |
|---|---|---|
| `DEADLINE` | `2027-03-15T00:00:00Z` | Chrome's enforcement date, shown on every page |
| `TRUST_XFF` | `0` | `1` behind the load balancer: the client is the rightmost `X-Forwarded-For` entry |
| `OPT_OUT_DOMAINS` | | Domains (and subdomains) never checked |
| `CLIENT_PER_MIN`, `CLIENT_BURST` | 10, 5 | Checks per client address |
| `HOST_PER_MIN`, `HOST_BURST` | 2, 2 | Fresh checks per hostname |
| `TARGET_PER_MIN`, `TARGET_BURST` | 60, 30 | Handshakes per target address, across all names |
| `MAX_INFLIGHT` | 64 | Concurrent checks per task |
| `CACHE_TTL` | `5m` | Result cache; `0s` disables it and the sharing of concurrent checks of one name (load tests only) |
| `CHECK_TIMEOUT` | `8s` | Hard limit for one check |
| `USE_KNOWN_INTERMEDIATES` | `0` | Load the embedded CCADB intermediates (after the data terms review) |
| `PROBE_EGRESS_IP`, `PROBE_EGRESS_NAME`, `ABUSE_EMAIL`, `SITE_NAME` | | Text for the public pages |
| `LISTEN_ADDR` | `:8080` | |

## Deploying

Deployment needs an AWS organisation, which does not exist yet.
[`docs/bootstrap-aws.md`](docs/bootstrap-aws.md) goes from nothing to a
running staging and production service; until its last step sets the
repository variable `DEPLOY_ENABLED`, the deploy workflow does nothing.
After that, every merge to `main` builds one signed image, deploys it to
staging, runs the smoke test, waits for a person's approval and deploys the
same digest to production.

Before the public launch, work through
[`docs/launch-checklist.md`](docs/launch-checklist.md): the exit criteria
for milestone M1 and how to show each is met. Operations are in
[`docs/runbooks.md`](docs/runbooks.md).

## Status

[`docs/stage0.md`](docs/stage0.md) records what Stage 0 built, what was
verified and how, what needs the AWS accounts, and where the code departs
from the Stage 0 plan.
