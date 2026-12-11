# Stage 3: what was built, what was verified, what is left

Stage 3 is keys, tokens and staged rollout (Stage 3 report, 10 December
2026): the changes that need a staged rollout, because a mistake locks
people out or breaks every client at once, made as safely as the changes a
lab can check. Milestone **M6, version 1.5, 28 May**: ten canary decisions
on customer traffic with the false-alarm count reported; host-key, deploy-key
and token-key rotations completed at two customers each; the runner at two
customers with signed releases and ML-DSA-65 on its channel; every template
through the monthly rollback rehearsal; the penetration test started.

This branch holds the code, infrastructure and pipeline. Nothing here has
run against customers, GitHub or AWS; the last section lists what needs
them.

## Work packages

| Package | What | State |
|---|---|---|
| S3.4 | Customer-side runner: binary, image, chart, signed releases | Built (`internal/runner`, `cmd/runner`, `deploy/helm/autopilot-runner`, the `runner` image target, `scripts/release`); runner control in `cmd/app` |
| S3.3 | Canary controller: two-arm sequential test, classes, soak | Built (`internal/canary`, `internal/rollout`) and run by the worker (`internal/platform/canary.go`) |
| S3.5 | Log taps: nginx, load-balancer connection logs, sshd | Built (`internal/logtap`); nginx and sshd through the runner, connection logs through the AWS connector |
| S3.1 | SSH host-key rotation in three stages; host certificates | Built (`internal/hostkey`, `internal/platform/rotation.go`); host certificates as commands and a trust line |
| S3.2 | Deploy-key inventory and replacement | Built (`internal/deploykey`, the `deploykey.replace` job) |
| S3.6 | Token collectors and key-rotation templates | Built (`internal/tokenkey`, token findings in scans, the `rotation.stage` job) |
| S2.3 | Downgrade and fallback tests (V4) | Built (`internal/lab/tamper.go`, `v4.go`); V4 in every lab run |
| S2.7b, S2.5b | HAProxy, Apache, Caddy, Envoy | Collectors and edits built; lab launchers for HAProxy and Apache; their runs need OpenSSL 3.5 (CI artifact) |
| S3.8 | Monthly rollback rehearsal, automated | Built: a GitHub workflow and the lab host's schedule; runs older than 35 days stop standing behind a template |
| S3.10 | CBOM export (CycloneDX 1.6) | Built (`internal/cbom`); `/t/<tenant>/cbom.json` from the stored findings |
| S3.9 | Hardening before the penetration test | Six fuzz targets in CI; limits and refusals as the report lists them |

## The runner and its endpoint

The runner is installed by the customer (Helm chart, or the binary) with a
one-time enrolment token from the board's Runners page. It generates an
ML-DSA-65 key, sends a certificate request with the token, and from then on
polls `RUNNER_DOMAIN` for jobs with its client certificate. It never listens
on a port; it probes only the endpoints and reads only the logs its
allow-list names, refuses link-local and metadata addresses, symbolic links
and unclean paths, reads whole lines only, and sends back counts and, for
sshd, client identities (user and key fingerprint) and times. No log line
leaves it.

Runner control (`app runner-control`) ends TLS 1.3 itself behind a network
load balancer, prefers X25519MLKEM768, and requires certificates from the
runner CA. The CA's key is an `ML_DSA_65` key in KMS, used only for RAW
`ML_DSA_SHAKE_256` signatures; the service's own certificate is a
short-lived ML-DSA-65 certificate from the same CA, renewed in the
background. Enrolment tokens are stored as SHA-256 hashes and redeemed once
through a security-definer function; a revoked runner, or a certificate
replaced by a renewal, gets 401 on its next request. Jobs are queued in
PostgreSQL per tenant and per runner, leased for two minutes, retried at
most three times.

## Canaries

A canary watches one change while the customer's deployment widens it, one
step at a time (a host of a pool, a listener, a region). For each step the
customer names a canary arm (hosts with the change) and a control arm (hosts
without it): nginx access and error logs or sshd's log on a runner, or a
load balancer's connection logs in their bucket, read by the worker through
their AWS connection with a policy the canary form shows.

Every five minutes the worker asks the runner for the lines since its
cursor, pairs the two arms' counts per client class, stores the window, and
replays the controller over every window of the step, so each decision
follows from the stored windows alone. Decisions:

- **Roll back** when the canary's failures exceed `k = 2` times the
  control's, conditional on the traffic each arm carried (the two-arm test
  of Section 5), or when a class is locked out or missing from the canary.
- **Promote** when the evidence says the change is harmless; the customer
  widens to the next step and says so on the board.
- **Insufficient** after 288 windows without a decision: a soak then tests
  the canary against the control's failure rate (Laplace-smoothed) with the
  one-sample test, and a soak that reaches its limit without evidence
  against the change promotes it: the lab result stands.

Each decision is stored with its counts and posted on the change's pull
request; a person can mark it right or unnecessary, which is the
false-alarm count M6 asks for. A runner that misses a window costs that
window; an hour of silence stops the canary with a note. The platform never
moves traffic.

![A canary that rolled back](img/stage3-board-canary.png)

## Rotations

| Rotation | Stages | What lets it go on |
|---|---|---|
| SSH host key | (1) a pull request adds the new `HostKey` line; (2) wait; (3) a pull request removes the old one | The removal opens by itself when every client seen in the 90 days before stage 1 has connected since; forcing it lists the clients that will fail |
| Token key | (1) a pull request publishes the new key; (2) signers switch, optionally by pull request; (3) a pull request removes the old key | Switching is refused before `t1 = t0 + C`; removal opens by itself at `max(t1 + W, switch confirmed) + L + S` |
| Deploy key | (1) the App adds the new key with the old one's access; (2) the pipeline runs with it; (3) the App deletes the old key | Deletion waits for the person's confirmation that the pipeline worked |

Host-key readiness comes from the server's log: the runner reads sshd's
log hourly from a cursor (the first read takes it from its start, as far as
the log goes back) and the platform keeps, per client identity, only the
last session before stage 1 and the first since. Token keys come from scans:
JSON Web Key Sets in repositories are findings (`weak` for RSA under 2048
bits or symmetric keys, `quantum-vulnerable` otherwise). Deploy keys need
the App's optional administration permission, which only their jobs ask
for; without it the inventory stays empty and a replacement stops with a
note saying so.

![A host-key rotation waiting for one client](img/stage3-board-hostkey.png)

![A token-key rotation between t0 and t1](img/stage3-board-token.png)

## Lab: V4 and the rehearsal

Every lab run now includes **V4**: each peer of the matrix connects through
the downgrade intermediary in front of the candidate under four attacks on
TLS (strip the hybrid, strip only its key share, strip
`supported_versions`, drop a large first flight) and one on SSH (strip the
post-quantum methods from KEXINIT). A peer that negotiates the hybrid
directly and connects without it under an attack fails V4 by name. V4 is
advisory: the change is still an improvement for every other client, so
the failure is cited on the board and the pull request (the check run is
neutral) and withholds nothing.

The embedded runs were made again with V4 (four Go templates on Go 1.27,
sshd on OpenSSH 9.6): all pass, each peer that negotiates the hybrid refused
under every attack that applied to it.

The **monthly rehearsal** is the lab matrix run again: baseline, candidate
and rollback servers for every template, V8 checking that the rollback
restores every peer's result exactly. `.github/workflows/rehearsal.yml` runs
it on the first Tuesday of each month (Debian 13 for Go, sshd and nginx on
OpenSSL 3.5, Ubuntu 24.04 for sshd on OpenSSH 9.6) and opens a pull request
with the new runs; the lab host runs it with `-where lab` on its own
schedule. A run stands behind its template for 35 days: a template whose
rehearsal failed is withdrawn when that run is merged, and one whose runs
are not refreshed is withdrawn when they age out. The change says which.

## Verified here

- `go vet ./...` and `go test -count=1 ./...` with a scratch PostgreSQL 16
  (`PGTEST_REQUIRED=1`), as root so the lab tests with nginx 1.24, OpenSSH
  9.6, HAProxy 2.8 and Apache 2.4 ran; `-race` on every package Stage 3
  touched, including the platform and the lab. 223 top-level tests and fuzz
  targets, 77 of them new.
- `TestCanaryRollsBackAHarmfulChange`: a canary host whose nginx refuses the
  P-256 clients (failures in its error log, without a class) is rolled back
  after two windows, log-likelihood ratio 5.75 against a bound of 2.89; the
  decision is on the pull request with its counts, replaying the stored
  windows gives the same decision, and a person judges it.
- `TestCanaryThinTrafficSoaksThenWidens`: no failures on either arm, so the
  two-arm test cannot decide; the soak promotes, the customer deploys the
  next step with no control arm, and the rollout completes.
- `TestCanaryRunnerSilent`: a missed mark is made up at the next window; an
  hour of silence stops the canary.
- `TestCanaryOnConnectionLogs`: a load-balancer canary on two listeners read
  from the customer's bucket through their role, with no runner job; a
  bucket the role cannot list stops the canary with the policy to add.
- `TestHostKeyRotation`: three clients in sshd's log, one older than 90
  days; the removal does not open while one known client has not connected
  since stage 1, and opens by itself when it has; no job holds a log line.
  `TestHostKeyForced`: the forced removal names the client that will fail.
- `TestTokenKeyRotation`: with C = 6 h, W = 2 h, L = 12 h and S = 5 min, the
  switch is refused before t1; signers that take three hours move t2 to
  21 h 05 min after t0; the removal job run an hour early opens nothing and
  opens the pull request at t2.
- `TestDeployKeyReplacement`: no inventory without the administration
  permission; with it, a 1024-bit key with write access ranks first and is
  replaced with its access kept, and the old key goes only after
  confirmation.
- `TestBoardRollouts`: the pages through HTTP, including another tenant's
  404s, a refused early step, and the CBOM (certificates, protocols, token
  keys and algorithms); `TestPurgeStage3`: a tenant purge removes every
  Stage 3 row.
- `TestRunnerControlOnPostgres`: enrolment, jobs and results through
  PostgreSQL and the fake KMS's ML-DSA-65 key; revocation and renewal.
- V4: `TestV4TLS`, `TestV4SSH` and `TestV4Property` against Go, OpenSSL 3.0
  and OpenSSH 9.6 peers; the retrying client fails V4 and is named.
- Fuzzing: the six targets for a minute or less each. `FuzzRewriteClientHello`
  found a ClientHello whose compression-methods length runs past the
  message, which the recorder's parser sliced without checking; fixed, and
  the input kept as a seed.
- `scripts/release/test_release.sh` builds the runner and verifies it
  against the ML-DSA-65 signed checksums, with tampering.
- Terraform: every reference, variable and local in `stage3` and `lab`
  resolves; alignment as `terraform fmt` writes it. No `terraform validate`
  or `helm lint` here (no provider or Helm download), so CI runs both.

## Departures from the report and the starter code

- **ML-DSA-65 on the runner channel now.** The starter used ECDSA P-384 for
  the runner CA because its sandbox lacked Go 1.27; this build has it, so
  the runners' keys, the service's certificate and the CA are ML-DSA-65,
  and the CA's key is `ML_DSA_65` in KMS. A P-384 CA still works (the signer
  follows the key's type), for an account where KMS lacks ML-DSA.
- **Migration 005, not 004**, because Stage 2 already used 004. The
  enrolment token table enables row-level security without forcing it on
  its owner, as `tenant`, `installation` and `membership` do: the
  security-definer function writes it as the owner, which on RDS is not a
  superuser (the fault class found in Stage 2).
- **No rehearsal table and no `lab.rehearse` or `cbom.export` jobs.** The
  rehearsal's results are lab runs, reviewed and committed like code and
  embedded in the build; the CBOM is built from the stored findings when
  asked for, so it is never stale. The job kinds are `runner.job`,
  `canary.window`, `rotation.stage` and `deploykey.replace`.
- **Freshness.** The report withdraws a template whose rollback has not
  passed the month's rehearsal; here that is a 35-day limit on the run that
  stands behind it, so the rule needs no state outside the runs.
- **The token removal time** uses the later of `t1 + W` and the confirmed end
  of the switch: the schedule theorem assumes the signers finish within W,
  and a slower switch issues old-key tokens for longer.
- **Load-balancer canaries pool their listeners** under one class (`alb`):
  connection logs carry no user agent, and per-port classes would trip the
  missing-class rule on two listeners.
- **The rehearsal schedule is in the lab account** (`deploy/terraform/lab`),
  not in `stage3`, because the lab host is there.
- **HAProxy and Apache runs are not yet in the rehearsal.** Their launchers
  and runs are built and tested here against OpenSSL 3.0, where there is
  nothing to run; CI makes their first OpenSSL 3.5 runs as artifacts. Add
  them to the rehearsal once a person has read those runs.

## Not done: needs customers, the accounts, the network or people

- Apply `deploy/terraform/stage3` (it replaces stage2 in the same state)
  with `RUNNER_DOMAIN` set, and `deploy/terraform/lab` (on an existing lab
  host, clone the repository to `/opt/autopilot` once by hand: user data
  runs only at first boot). Check that KMS in the account offers
  `ML_DSA_65`.
- A release (`v0.3.0`) to publish the runner's binaries and image, then
  runners at two customers (M6 point 3).
- Real customer traffic for ten canary decisions, and the false-alarm count
  from their judgements (M6 point 1); rotations at two customers each, with
  real GitHub deploy keys and real verifier caches (point 2).
- The first rehearsal pull request reviewed and merged, then a release
  within 35 days, every month (point 4).
- OpenSSH 10.6 for the hybrid host key and its log line, Envoy, and the
  customers' own token libraries in the lab; Google Cloud load balancers
  (no connector yet).
- The penetration test on the hardened build (point 5).
