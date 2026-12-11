# Stage 0: what was built, what was verified, what is left

> From Stage 1 the self-check's server code is in `internal/selfcheck`
> (it was `cmd/selfcheck`), and `deploy/terraform/stage1` replaces
> `stage0` on the same state. See [`stage1.md`](stage1.md).

Stage 0 of the build plan (Section 9) and the Stage 0 plan of 10 December
2026: the public self-check and the platform skeleton, milestone M1 on
22 December 2026.

## Work packages

| ID | Package | State |
|---|---|---|
| S0.1 | Repository, Go toolchain, CI with tests, vet, vulnerability scan and SBOM | Built. CI also checks the root store pin, validates every Terraform root, builds and starts the image, and runs the Python tests |
| S0.2 | AWS organisation, three accounts, single sign-on, Terraform state | Written as Terraform (`org`, `bootstrap`); needs the management account to apply ([bootstrap guide](bootstrap-aws.md)) |
| S0.3 | Deploy path: image, ECS service, post-quantum load balancer policy, P-384 certificate | Written (`images`, `stage0`, `deploy.yml`); runs once the accounts and GitHub variables exist |
| S0.4 | Probe library | Built and tested |
| S0.5 | Self-check service | Built and tested |
| S0.6 | Production, validation, launch | Tooling built (`cmd/validate`, `scripts/validate/agreement.py`, fixtures, [launch checklist](launch-checklist.md)); the runs need the deployed service |

## How it was verified

- **Go tests** pass with and without the race detector on Go 1.27.5, the
  production toolchain: 44 top-level tests across eight packages, with
  statement coverage between 88% and 96% in the probe, chain, guard, check and limit
  packages. Every handshake test runs against local TLS servers.
- **The result page** was rendered for every verdict and looked at in a
  browser; a test renders each one on every build.
- **The root store** in the repository was compared byte for byte with the
  Chromium tree at the pinned commit (version 45, 95 anchors, 3 on P-256),
  and CI repeats that on every change.
- **The independent agreement check** has its own tests on a synthetic PKI
  and the real root store.
- **The smoke test** was run against a local build up to the steps that need
  the internet.
- **Terraform** was parsed, not validated: there is no Terraform binary
  where this was built. CI runs `terraform validate` on all four roots.
- **The image** was not built here (no Docker); CI builds it, starts it
  read-only and checks that it serves the page and refuses an internal name.
- **No real server has been probed.** The staging validation exists for that.

## Where the code departs from the Stage 0 plan

Building it found these; each is fixed and tested.

1. **Go 1.27 changed what the probe offers.** The plan's code was tested on
   Go 1.24 and expected to behave the same on 1.27. It does not: from Go
   1.27, `crypto/tls` puts P-384 first among classical groups and sends a
   P-384 key share, so the "classical" offer no longer looked like a client
   without ML-KEM, and three probe tests failed. `go.mod` now sets
   `godebug tlsdemote256ecc=0`, which restores the X25519 key share.
2. **Go 1.26 servers offer the P-384 hybrid by default.** The CNSA offer now
   negotiates SecP384r1MLKEM1024 with a default Go server, as the plan
   predicted for Go 1.26 and later; the negotiation matrix test says so and
   gains a P-384-only row.
3. **The wire parser is cross-checked.** With Go 1.27, each successful
   handshake compares the group and the retry flag read from the wire with
   `ConnectionState.CurveID` and `HelloRetryRequest`; a disagreement is
   recorded on the result, and the tests require none.
4. **The result page broke for "incomplete" and "not valid now".** Its
   template read the first served path unconditionally, and those verdicts
   have none. Pages are now rendered to a buffer, every verdict is tested,
   and the page shows every path, the compliant path, the advice for the
   verdict and the full list of what the check cannot know.
5. **The probe page said twelve handshakes**; a check makes at most six.
   On Go 1.27 the CNSA ClientHello is about 2 KB, which the page now says.
6. **DNS errors showed our resolver's address** on the public page. They are
   now reported as "no such host", "timed out" or "failed".
7. **The deadline and every limit were compiled in.** They are now
   configuration, validated at start-up, as the plan intended ("the deadline
   is configuration, not code").
8. **Concurrent checks of one name** each ran their own handshakes. They now
   share one check, and the later visitors do not spend the name's budget.
9. **Graceful shutdown**: in-flight checks finish when ECS stops a task.
10. **JSON field order**: the verdict now comes first, because the uptime
    health check reads only the first 5,120 bytes. A `deadline` field was
    added. No field was renamed.
11. **Infrastructure gaps.** The plan's Terraform did not pass the opt-out
    list to the task, had no image registry, no CI roles, no state buckets,
    no reverse DNS for the egress address, no probe-error or uptime alarm,
    no alarm subscription and no fixtures, and its deploy workflow pointed
    at environment files that did not exist. All are now written. The
    organisation's account e-mails and bucket names are variables instead of
    examples.
12. **Images.** `golang:1.27-bookworm` became `golang:1.27-trixie`, and the
    runtime image is `distroless/static-debian13`. The commit is stamped
    with `-ldflags`, because the image build context has no `.git`.

## Decisions still open (Stage 0 plan, Appendix B)

| Decision | Default in the code |
|---|---|
| CCADB intermediates in the public service | Off; the bundle is empty until the data terms are reviewed ([runbook](runbooks.md#turning-on-known-intermediates-ccadb)) |
| One NAT gateway and one egress address | Yes; a second comes in Stage 1 |
| IPv6 targets | Reported, not probed |
| Rate limits | As in the plan; all are configuration |
| Shareable result URLs | Yes; robots excluded |
| Launch dates | Design partners 21 December, public 22 December |

## Not in Stage 0

As the plan says: no database, accounts or stored results (Stages 1–2), no
IPv6 probing or second egress address (Stage 1), no ports other than 443 or
IP literals, no fetching of intermediates named in certificates, no QUIC,
no revocation checks, and no conversion of internationalised names (they
must be entered in their `xn--` form).
