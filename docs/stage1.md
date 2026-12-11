# Stage 1: what was built, what was verified, what is left

Stage 1 is the certificate wedge (Stage 1 plan, 10 December 2026): the
`autopilot` command-line tool that design partners run on their own
repositories, e-mail alerts for the public self-check, and the tooling for
deadline day. Milestones: **M2, 15 January** (a change written by the tool
merged by a design partner, a signed release, measured catalogue entries)
and **M3, 29 January** (the sweep runs from its schedule; alerts live).

This branch holds the code, infrastructure and pipeline for both. Nothing
here has run against AWS; the last section lists what needs the accounts,
the network or people.

## Work packages

| Package | What | State |
|---|---|---|
| S1.4 | Collectors: certbot, acme.sh, lego, Caddy, Traefik, cert-manager, certificate files | Built (`internal/collect`) |
| S1.4b | ACM collectors: Terraform, CloudFormation, `aws acm describe-certificate` | Built (`internal/collect`) |
| S1.6, S1.6b | Templates that edit configuration, line-preserving | Built (`internal/template`) |
| S1.7 | Verifier: V1 applies cleanly, V7 chain policy holds (in-process lab), V8 rolls back exactly | Built (`internal/verify`) |
| S1.7a | Real-client lab on step-ca | **Not built**: needs the lab account and pinned client images |
| S1.10 | Deadline engine and e-mail alerts | Built: `internal/deadline`, `internal/alerts`, sign-up in `internal/selfcheck`, the alerts service (`cmd/alerts`) |
| S1.11 | Command-line tool and signed releases | Built: `cmd/autopilot`, `scripts/release/`, `release.yml`, the KMS key in `deploy/terraform/images` |
| S3.7 | Deadline-day tooling | Built: `autopilot sweep`, the scheduled sweep task (`cmd/sweeptask`), schedules and alarms, [`deadline-day.md`](deadline-day.md) |
| Infrastructure | Dual stack, second NAT gateway, PostgreSQL 16, SES, alerts service, migrations, sweep | Written (`deploy/terraform/stage1`), not applied |

## The pieces

**Command-line tool** (`cmd/autopilot`): `scan`, `fix`, `verify`,
`evidence` (with `-closure` to close a record with the post-merge
self-check), `rollback`, `sweep`, `deadline`, `version`. Every
date-dependent command takes `-now`. State lives in `.autopilot/<id>/`.
`fix` refuses unknown and compliant findings, and refuses a second change
over one that exists; `rollback` refuses to overwrite a file edited since
`fix` (unless `-force`) and removes the change's state.

**Self-check** (`internal/selfcheck`, `cmd/selfcheck`). The Stage 0
service moved into a package so that the program can add the database. With
`DATABASE_URL` set it also:

- takes alert sign-ups (`POST /watch`): refused unless `Origin` (or
  `Referer`) is our own site; at most one confirmation per address per day
  and `CONFIRM_PER_HOUR` (200) for the whole service; the same answer
  whether or not anything was sent; opt-outs apply;
- serves confirmation and unsubscribe links as a page with a button
  (`GET`), acting only on `POST`, and accepts one-click unsubscribe
  (RFC 8058) from mail providers;
- shares its per-client and per-name limits with every task through
  `take_token`, on top of each task's own limits; the shared limit fails
  open, the confirmation limits fail closed;
- reloads the opt-out list from the database every minute, keeping the last
  good list if a reload fails;
- serves the internal check API on `:9090` for the alerts service (per-name
  limit, cache, guard and opt-outs apply; per-client limit does not).

It probes IPv6 addresses when `PROBE_IPV6=1`, and refuses its own IPv6
network as a target (`PROBE_EGRESS_IPV6`), since those addresses are global
unicast and would otherwise pass the guard.

**Alerts service** (`cmd/alerts`, `internal/alertsvc`): every five minutes
it claims the watched names due for their hourly re-check from a queue
(`FOR UPDATE SKIP LOCKED`, with the next check moved forward in the same
statement), re-checks them through the internal API, stores the results,
computes the alerts due (`internal/alerts`: a change of verdict; reminders
30, 14, 7 and 1 days before 8 March while a name is not passing), records
each in the ledger whose primary key makes a duplicate impossible, and
writes one message per address to the outbox. Every ten seconds it sends
the outbox through SES. A failed send is retried after 1, 5, 30 minutes
and 2 hours, and dropped after five attempts or at once on a permanent
refusal, so one bad message never blocks the rest. Each message carries a
stop link per name and `List-Unsubscribe` headers. It purges unconfirmed
watches after 7 days, stopped ones after 30, check results older than 30
days (keeping each name's latest) and idle rate buckets. Two copies can
run at once, as they do for a minute during a deploy.

**Database** (`internal/schema`, `internal/pgstore`, `cmd/migrate`):
migrations are embedded in the binaries and applied by `cmd/migrate`, each
in one transaction under an advisory lock, recorded with its checksum; an
edited or unknown migration stops the run. The same program sets the
application role's password and grants (read and write tables, take
tokens; no DDL, no rewriting the migration history), and manages opt-outs
(`scripts/optout.sh`).

**Sweep** (`cmd/sweeptask`): reads `targets.csv` and the previous run from
the sweep bucket, checks every name (32 at a time; 600 handshakes a minute
per address), and writes `rows.json`, `summary.json` and `report.csv` under
`runs/<kind>-<time>/`, then `runs/latest/`. The summary lists every name
that got worse; an alarm fires when there is one.

**Releases** (`scripts/release/`, `.github/workflows/release.yml`): five
platform binaries and an SBOM, `SHA256SUMS` signed with ML-DSA-65 by a KMS
key (RAW message, `ML_DSA_SHAKE_256`) and with Sigstore. The workflow
checks that the signing key is the one published in `keys/`, verifies both
signatures and every checksum as a user would, and only then publishes.

## How it was verified

On Go 1.27.5 (the newest 1.27 release) and PostgreSQL 16.15:

- `gofmt` and `go vet` are clean.
- `go test -race -count=1 ./...` passes: **103 top-level tests**, none
  skipped (`PGTEST_REQUIRED=1` makes a missing database a failure). Each
  package's own tests cover 77% of statements overall, from 27% for
  `internal/verify` (which the template and session tests exercise) to
  100%.
- **Against a real PostgreSQL 16 server** (`scripts/pgtest.sh`): the
  watch lifecycle; the plan's alert season (reminders on 6 and 22 February
  and on 1 and 7 March, one change message on 10 March, nothing twice);
  200 concurrent token takes from a bucket of 20 granting exactly 20;
  outbox and re-check claims by two workers without overlap; retries,
  drops and the poison-message case; opt-outs covering subdomains but not
  `notexample.net`; retention; migrations (rerun, concurrent runs, edited
  and unknown versions); the application role's grants, its login with the
  password, and a password reset locking out the old one.
- The SCRAM-SHA-256 verifier that `cmd/migrate` sends equals the one
  PostgreSQL computes for the same password and salt.
- Request signing equals **botocore 1.44.22**'s for the SES v2
  `SendEmail` call (with and without a session token), an STS form post, a
  query GET with escaped values, and S3 `GET` and `PUT`
  (`internal/awssig/testdata`, `internal/s3obj/testdata`, with the scripts
  that generated them).
- **In a real browser** (Chrome, driven by Playwright), against the built
  program logged in to PostgreSQL as the application role: the result page
  shows the sign-up form; the form post passes the cross-site check (the
  first design's `Referrer-Policy: no-referrer` would have made Chrome send
  `Origin: null`); the confirmation lands in the outbox; the link shows a
  button and confirms on click; an opt-out added to the database is applied
  within a minute, on the public and the internal API. SIGTERM shuts down
  cleanly.
- The release test signs with a local ML-DSA-65 key (cryptography 50.0.1):
  public key 1,974 bytes DER, signature 3,309 bytes; a good release
  verifies, and a wrong key, a tampered file, a tampered `SHA256SUMS` and an
  altered signature are each refused.
- `scripts/third-party.sh verify`: the copy of `lib/pq` matches upstream
  v1.12.3 file for file.
- The four programs build with the image's flags from a context holding only
  what `.dockerignore` admits.
- Every Terraform file parses, and matches `terraform fmt`'s alignment and
  indentation rules (an approximation; CI runs the real `terraform fmt` and
  `validate`). Every workflow parses.

Not run here: Docker, Terraform itself, AWS, the internet (no probe left the
sandbox), real ACME clients and CAs.

## Where the code departs from the Stage 1 plan

1. **No separate `adapters` module.** The plan put the database and SES
   code in a second module using pgx and the AWS SDK, which could not be
   fetched or compiled where it was written. Here the store uses
   `database/sql` with `lib/pq` v1.12.3 copied unchanged under
   `third_party/` (MIT, verified against upstream, no dependencies of its
   own), and SES and S3 requests are signed by our own SigV4 code, checked
   against botocore. Everything compiles and is tested against PostgreSQL,
   and builds fetch nothing. Stage 2's plan adopts the same driver.
2. **Migrations in Go**, not a `psql` script on a `postgres` image. The
   plan's script set the password with `\gexec`, which sends it to the
   server in the statement text; `cmd/migrate` sends a SCRAM verifier
   instead. It also adds checksums and a lock, and the migration image is
   distroless like the others.
3. **Schema.** Dropped `sweep_runs`, `sweep_rows` and
   `catalogue_measurements`, which nothing used (the sweep keeps its results
   in S3, as the plan's task did; measurements belong in the catalogue).
   Added retry columns to the outbox, a problem column and a `pq` check to
   results, and an ordering column to the alert ledger. The re-check queue
   is now used, by the alerts service.
4. **Links act on POST**, not GET: mail scanners fetch links before people
   do, which would confirm watches nobody asked for.
5. **Referrer policy `same-origin`** instead of `no-referrer`, for the
   reason above; other sites still receive no referrer.
6. **Sign-up repeats.** A repeated request for an unconfirmed watch sends
   the confirmation again, within the one-a-day limit per address (the
   first message may have been lost); a stopped watch asked for again starts
   over, unconfirmed. Neither lets anyone send more mail than a new request
   already could. A service-wide hourly cap was added.
7. **Alerts go through the outbox**, so an SES refusal or outage is
   retried; the plan's sender stopped at the first failure, which would
   have blocked every later message behind a bad one.
8. **One-click unsubscribe** headers are implemented (the plan left them
   for the adapters' first ticket).
9. **Shared limits are added to the in-process limits** rather than
   replacing them.
10. **The sweep task is one container** that reads and writes S3 itself.
    The plan's three containers needed an AWS CLI image, and its claim that
    the middle container had no credentials could not hold: ECS offers the
    task role to every container in a task. The task role can read only the
    target list and the latest run, and write runs.
11. **Images**: self-check, alerts, migrate and sweep, each in its own
    repository. The command-line tool ships as signed release binaries, not
    as an image.
12. **Terraform state.** `stage1` uses the same state as `stage0`, so
    applying it changes the running service in place (with `moved` blocks
    for the resources that gained a count); the key is now
    `selfcheck/terraform.tfstate`, which is safe to change because nothing
    has been deployed. The AWS provider is `~> 6.73`: ML-DSA keys need
    6.2 or later, and 6.71 and 6.72 had a TLS problem behind inspecting
    proxies.
13. **Own network refused.** The guard and the network ACL refuse the VPC's
    own IPv6 range.
14. **Release key** lives in the production account with the registry
    (`deploy/terraform/images`), with a role only the `release`
    environment can assume, allowed `kms:Sign` with `ML_DSA_SHAKE_256` only.
15. **Command-line tool guards**: no second `fix` over a change; no
    `rollback` over an edited file.
16. **SES** requires TLS to receiving servers (the configuration set's
    TLS policy), since alert messages carry links that act on a watch.

## Not done here

These need the AWS accounts, the network or people:

- **Deploy.** `terraform validate`, plan and apply of `stage1` and the
  updated `images` and `bootstrap`; the first rollout (`scripts/rollout.sh`
  keeps the Stage 0 image through the migration, and starts the alerts
  service only after it).
- **The RDS certificate bundle.** `scripts/rds-ca.sh fetch` downloads it in
  CI before the images are built; its host was not reachable from here.
- **SES**: verify the identity (automatic once the DKIM records resolve),
  then request production access ([`runbooks.md`](runbooks.md)).
- **Release key**: apply `deploy/terraform/images`, commit
  `keys/release-mldsa65.der`, create the `release` environment, set
  `RELEASE_ENABLED` and `AWS_RELEASE_ROLE_ARN`, tag `v0.1.0`
  (M2, criterion 2). The release test shows the format and the verifier are
  right, not that KMS signs this way; the first release run is that test,
  and it verifies its own output before publishing.
- **S1.7a, the step-ca lab**, and the **catalogue measurements** of Google
  Trust Services RSA and ZeroSSL (M2, criterion 3). Until then V7 uses the
  in-process lab, and every change is closed only by a passing self-check
  after deployment.
- **Design-partner sessions** (M2, criterion 1) and the external review of
  templates and deploy (11 January).
- **M3**: the staging sweep against at least 500 names from its schedule
  (`staging-dry-run`, 27 January; run one by hand first so there is a
  previous run to compare with), the on-call names and partner contacts in
  [`deadline-day.md`](deadline-day.md), and the status page.

## Exit criteria and how to show them

**M2, 15 January**

1. *A change written by `autopilot fix` has passed V1, V7 and V8, been
   reviewed by a design partner's engineer and merged, and its evidence
   record closed by a passing self-check after deployment.* In the session:
   `scan`, `fix -finding <id>`, `verify`, `evidence -o evidence.json`; after
   their deploy and forced renewal, save
   `/api/v0/check?host=<name>` as `check.json` and run
   `evidence -closure check.json -o evidence.json`. Keep the closed bundle.
2. *A signed release is published and verified by `verify_release.py` on a
   machine outside our accounts.* Tag `v0.1.0`; on a laptop, download the
   release files and run the commands in [`keys/README.md`](../keys/README.md).
3. *The catalogue has measured entries for Google Trust Services RSA and
   ZeroSSL ECDSA and RSA.* Needs the lab (S1.7a) or issuance from those CAs
   to a name we control, then an entry in `internal/catalogue` with its
   measurement as the source.

**M3, 29 January**

1. *The sweep has run in staging from its schedule against at least 500
   names, produced rows, a summary and a per-tenant CSV, and compared with a
   previous run.* Upload `targets.csv`, run `scripts/sweep.sh manual` once,
   then let `staging-dry-run` run on 27 January; check
   `runs/latest/summary.json` shows `changed` computed against the manual run.
2. *The three production schedules exist; the runbook names the on-call
   people and every design partner's contact; the status page exists.*
   `aws scheduler list-schedules --name-prefix selfcheck-sweep-prod`; fill in
   the tables in [`deadline-day.md`](deadline-day.md).
3. *Under plan C: sign-up is live in production, a test watch has received
   its confirmation, and SES is out of the sandbox.* Sign up an address of
   ours on the production page, confirm it, and check the alerts log for the
   first cycle with it; SES console shows production access.

## Decisions to confirm (Stage 1 plan, Appendix B)

Unchanged: the contractor (Gate 1, 4 January); RSA 3072 when the ECDSA
chain is affected (4096 where a client has nothing between); ACM target
P-384; "apply fixes now"; forced replacements due 8 March; retention of 7
and 30 days; single-AZ database until Stage 2; sweep times 1 and 8 March
09:00 and 15 March 00:30 UTC (now in `env/prod.tfvars`). Added by this
implementation: the service-wide confirmation cap (200 an hour,
`confirm_per_hour`) and SES's TLS requirement.
