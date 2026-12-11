# Stage 2: what was built, what was verified, what is left

Stage 2 is the App beta and version 1 (Stage 2 plan, 10 December 2026): a
GitHub App that scans a customer's repositories in a sandbox, keeps a
per-tenant deadline queue, opens pull requests with verified changes, and
from version 1 also changes TLS and SSH key exchange, backed by lab runs.
Milestones: **M4** (the App beta: install, scan, board, a pull request,
a merge) and **M5, 26 March** (version 1: key-exchange templates with lab
runs cited from each pull request, the accuracy gate, three customers).

This branch holds the code, infrastructure and pipeline. Nothing here has
run against GitHub or AWS; the last section lists what needs the accounts,
the network or people.

## Work packages

| Package | What | State |
|---|---|---|
| S1.1 | GitHub App: registration, webhooks, installation lifecycle, token broker | Built (`internal/ghapp`, `internal/platform/events.go`); registration is a runbook |
| S1.3 | Data model, tenant isolation, findings, board | Built (`internal/schema` 003 and 004, `internal/store`, `internal/platform/board.go`) |
| S1.2 | Sandboxed repository fetcher with redaction | Built (`internal/fetch`, `internal/redact`, `internal/scanjob`, `cmd/scantask`, `deploy/terraform/stage2/sandbox.tf`) |
| S1.8 | Pull-request bot, commits, check runs, diff-scope check | Built (`internal/ghapp/gitdata.go`, `internal/platform/worker.go`) |
| S1.5 | AWS connector: cross-account role, ACM, ELB, CloudFront | Built (`internal/awsconn`); daily rescans |
| S2.1a | Lab hosts: gVisor runtime, isolated network | Written (`deploy/terraform/lab`), not applied |
| S2.1, S2.5 | Peers and server adapters | Built for what runs without the lab account: crypto/tls, OpenSSL s_client and OpenSSH clients; Go, nginx and sshd servers (`internal/lab`) |
| S2.2 | Matrix runner; V2, V3, V5, V6, V8; bytes, round trips, retries | Built for TLS and SSH (`internal/lab`, `internal/labrun`, `cmd/labrun`); runs recorded in `internal/labruns` |
| S2.7 | TLS templates: nginx, ALB, Go | Built (`internal/kex`); lab runs for the four Go templates; nginx and ALB runs need OpenSSL 3.5 and the twin |
| S2.8 | SSH collectors and key-exchange templates | Built; lab run on OpenSSH 9.6 |
| S2.6 | Load-balancer policy twin | Written (`deploy/terraform/lab`, 23 listeners), runner built; not applied |
| S2.10 | Accuracy corpus and metrics in CI | Built (`internal/corpus`): 18 cases, precision 1.000, recall 1.000; the 95% gate runs in CI |

## How a repository goes through the App

1. **Install.** GitHub's signed `installation` webhook registers the tenant
   through a security-definer function and queues one scan per repository,
   keyed `<repo>/initial`; a redelivery adds nothing.
2. **Scan.** The worker gets a token for that one repository with
   `contents:read`, resolves the default branch, downloads the tarball and
   hands the bytes to a scan task: in production a Fargate task with no
   role, no route out and a DNS firewall, reached through presigned links.
   Answers people gave on the board (OpenSSL, OpenSSH or Go version) go in
   with it. The result is findings and changes, each change checked for V1
   and V8, with redacted diffs; the new file contents go to S3 for a day.
3. **Verify.** A certificate change is verified by its offline checks. A
   key-exchange change also needs a lab run for its template on the server
   version it depends on (`openssl 3.5`, `openssh 9.6`, `go 1.27`, or the
   load-balancer policy pair). Without a passing run it is **unverified**
   and cannot be opened; the board says which run is missing and, when the
   version itself is unknown or only a lower bound, asks for it.
4. **Ask.** A signed-in member opens a finding and asks for a pull request
   (CSRF-checked, in the tenant's database scope).
5. **Open.** The worker gets a token with contents, pull requests and checks
   write for that one repository, checks that the files still match the
   scan, writes blobs, a tree and a commit, moves the `autopilot/` branch,
   opens or updates the pull request and posts a check run. The body and the
   check run cite the lab run.
6. **Merge.** The `pull_request` webhook marks the change merged and opens
   the evidence record (`autopilot.evidence.app/1`, sealed by a SHA-256
   digest). If the finding names a public host, the Stage 1 checker looks at
   it an hour later and daily for two weeks, from the published probe
   addresses, and closes the record when the host serves the change; SSH
   and nameless findings close at once as `not-probeable`. A pull request
   closed without merging marks the change closed; the next scan offers it
   again.

Rescans never undo this history: a merged change stays merged, and an open
one stays open while its plan is unchanged and still verified.

**Lifecycle.** Suspending the App stops its jobs (GitHub refuses the tokens
anyway) and hides the tenant from sign-in; unsuspending rescans every
repository. Uninstalling marks the installation deleted and purges the
tenant's data 30 days later unless the App is installed again. Repositories
taken out of the installation have their findings resolved and are never
fetched again. AWS connections are scanned daily by a job that queues the
next day's before it runs, so a failing scan does not end the chain;
removing a connection ends it.

**Board.** Queue with counts, repositories and AWS accounts; a finding page
with the reason, the one command that settles an assisted finding and a
form for its answer, the checks, the lab run, the pull request and the
evidence record (downloadable); AWS connection pages with the trust policy,
scan-now and remove; sign-out; switching between the tenants a person may
open. No scripts; one inline style sheet under the existing CSP.

![The deadline queue](img/stage2-board-queue.png)

![A finding with an open pull request and its lab run](img/stage2-board-finding.png)

## Lab runs

`cmd/labrun` makes the baseline server, applies the template's own edit to
get the candidate, restores the file for the rollback, connects every peer
to all three through the recorder, and checks V2, V3, V5, V6 and V8 from the
wire. Go servers are built and run as separate processes so that go lines,
`godebug` lines, `//go:debug` directives and `GODEBUG` take effect as in
production. The SSH properties read both KEXINITs, the key-exchange messages
and the bytes before NEWKEYS from the wire.

Runs embedded in this build, all made here and labelled `sandbox`:

| Template | Server | Peers | Result |
|---|---|---|---|
| `kex/go-source@1` | go 1.27 | 7 (Go 1.27.5 with five offers; OpenSSL 3.0.13 s_client with two) | pass |
| `kex/go-godebug@1` | go 1.27 | 7 | pass |
| `kex/go-mod@1` | go 1.27 | 7 | pass |
| `kex/go-env@1` | go 1.27 | 7 | pass |
| `kex/sshd@1` | openssh 9.6 | 4 offers of the OpenSSH 9.6p1 client | pass |

What the runs show, for instance for `go-source`: the Go client with its
default offer moves from X25519 to X25519MLKEM768; clients offering only
classical groups keep exactly what they had; a hybrid-only client, refused
before, now connects; the rollback restores every peer's result. For sshd
the default client moves from `curve25519-sha256` to
`sntrup761x25519-sha512@openssh.com`, and the server's clear-text flight
grows from 1,099 to 2,171 bytes, within the 14,600-byte budget.

So in this build a Go change verifies only when the module is known to
build with Go 1.27, and an sshd change only on OpenSSH 9.6. nginx and
load-balancer changes stay unverified until their runs exist: the nginx
template needs OpenSSL 3.5 (this machine has 3.0.13, and the runner refuses
to record a run there), and the policy pairs need the twin.
`deploy/lab/Dockerfile` runs the matrix on Debian 13, whose nginx and
OpenSSH use OpenSSL 3.5; the CI job `lab-matrix` runs it on every push and
keeps the runs as an artifact for a person to review and commit.

## Verified here

- `go vet ./...` and `go test -race -count=1 ./...` with a scratch
  PostgreSQL 16 (`PGTEST_REQUIRED=1`): all pass, run as root so the lab
  tests with nginx 1.24 and OpenSSH 9.6 ran rather than skipped.
- `TestAppBeta` (M4): two installations, a redelivery, scans, sign-in through
  the OAuth redirect, the isolation checks, a pull request with a successful
  check run, the merge, an AWS connection through the board, a stale change.
- `TestOperations`: an answer unblocking assisted nginx findings; a change
  unverified with no run, still unverified with a failing run, verified and
  cited with a passing one; a pull request kept open across a rescan, closed
  without merging and offered again; the merge, the probe an hour later that
  sees a classical group, the one a day later that sees the hybrid and closes
  the record with a valid digest; an added repository's sshd finding through
  to a `not-probeable` record; a removed repository never fetched again;
  suspension and unsuspension; the daily AWS chain and its end; uninstall,
  the 30-day purge, and a tenant installed again that keeps its data.
- `TestTwoTenantIsolation` now also checks the catalogue: every table with a
  `tenant_id` has row-level security with a policy, and all but the three
  that the crossing points write force it on their owner.
- The App's web binary against a real database migrated by `cmd/migrate`:
  `scripts/smoke-app.sh` passes.
- `deploy/runbooks/wrap_app_key.sh` unwrapped as KMS reads it (RSA-OAEP-SHA-256,
  then AES key wrap with padding) gives back the PKCS#8 key.
- The board's pages, screenshotted with Chrome (`TestBoardSnapshots`).
- Terraform: every file parses; every reference, variable and local resolves;
  alignment as `terraform fmt` writes it. No `terraform validate` here (no
  provider download), so CI runs it.

## Departures from the plan and the starter code

- **Two faults that would have stopped the App on RDS.** RDS's master user
  is not a superuser. The starter's `SetAppRole` ran `ALTER ROLE ...
  NOSUPERUSER`, which a non-superuser may not do; it now creates the role
  with default attributes and checks afterwards that it has no superuser,
  create-database, create-role or bypass-RLS attribute. And the starter
  forced row-level security on `membership`, which the sign-in function
  writes as the owner; with a non-superuser owner every sign-in failed. The
  three tables the crossing points write (`tenant`, `installation`,
  `membership`) enable row-level security without forcing it on their owner;
  the application role is filtered either way. The tests now run as a
  non-superuser owner, as on RDS, which is how both were found.
- **One AWS signer.** The starter carried a second SigV4 implementation;
  the App uses Stage 1's (`internal/awssig`), checked against botocore's
  vectors, with presigning moved there.
- **The lab is its own Terraform root in the lab account**
  (`deploy/terraform/lab`), not part of the service's state, so nothing in
  the service's account can reach it.
- **The App key's Sign alarm** uses KMS's API usage metric (`AWS/Usage`)
  instead of a CloudTrail metric filter: the organisation trail writes to S3
  only, so the starter's log group would not exist.
- **The worker may not assume roles in its own account**, by an explicit
  deny next to the broad customer-role grant.
- **REST API version 2026-03-10** by default (configurable,
  `GITHUB_API_VERSION`). Its breaking changes remove fields the App does not
  read (`merge_commit_sha` from pull request objects, old repository fields)
  and change submodule entries in directory listings, which it does not
  list; 2022-11-28 remains supported for at least 24 months from March 2026.
  The fake GitHub refuses versions GitHub does not know.
- **Go changes are gated on the toolchain**: exact from the module's image
  or a person's answer, a lower bound from `go.mod`. Below 1.24 a change is
  blocked, unknown is assisted, and a lower bound cannot cite a lab run
  for one exact version.
- **Sandbox runs count.** The registry accepts runs from any machine; each
  is labelled with where it ran and reviewed before it is committed.

## Not done: needs the accounts, the network or people

- Register the staging and production Apps, put their secrets and import
  their keys (`deploy/runbooks/app-setup.md`, `app-key.md`).
- Apply `deploy/terraform/stage2` (it replaces stage1 in the same state)
  and `deploy/terraform/lab`; check the sandbox has no route out (VPC
  Reachability Analyzer) and that non-AWS names get NXDOMAIN there.
- Lab runs for nginx on OpenSSL 3.5 (CI's `lab-matrix` artifact, or the lab
  host), for Go versions other than 1.27, for OpenSSH other than 9.6, and
  for the policy pairs on the twin; browser-family peers (BoringSSL, NSS,
  Java) on the lab host.
- The accuracy corpus on real customer repositories, and three customers
  merging an App pull request (M5).
- The penetration test is Stage 3 in the build plan.
