# Runbooks

Operations for the Stage 0 self-check (Stage 0 plan, Section 19). The
service keeps no state, so a restart or a rollback loses nothing.

## Alarms

Every alarm notifies the account's `selfcheck-alerts-<env>` topic.

| Alarm | Condition | First action |
|---|---|---|
| `alb-5xx` | More than 10 load balancer 5xx a minute in 3 of 5 minutes | Check task health; roll back if a deploy is involved |
| `unhealthy-targets` | Any unhealthy target in 3 of 5 minutes | Read the task logs; ECS replaces failing tasks |
| `nat-port-allocation` | Any NAT port allocation error | Find the destination in the logs; tighten `TARGET_PER_MIN` |
| `probe-errors` | Over 30% of handshakes fail for network reasons for 10 minutes (with at least 20 handshakes in a period) | Check the NAT gateway and DNS before blaming targets; check whether our egress address is on a block list |
| `uptime` | Route 53's check of our own name does not pass for 3 minutes | Treat as an outage |

Logs are in CloudWatch Logs, group `/selfcheck/<env>`, one JSON line per
fresh check (`msg = "check"`) with the hostname, verdict, key-exchange
result, duration and handshake counts. No line carries a client address.
Load balancer access and connection logs are in
`s3://selfcheck-lb-logs-<env>-<account>/`, kept 30 days.

## Abuse complaint

1. Reply within one working day.
2. Add the domain to `opt_out_domains` in `deploy/terraform/stage0/env/prod.tfvars`
   (and `staging.tfvars`), open a pull request, merge and let the deploy
   run. The domain and all its subdomains are refused from then on.
3. If our egress address is on a block list, ask for its removal, citing
   `/about-probes`.

## A wrong verdict is reported

1. Reproduce: `curl "$PROD/api/v0/check?host=<name>"`.
2. Capture the chain: `openssl s_client -connect <name>:443 -servername <name> -showcerts </dev/null`.
3. Run `scripts/validate/agreement.py` for that one name to get the
   independent derivation.
4. Add the chain as a test case in `internal/chain/analyze_test.go`, fix,
   and reply with the explanation. If the page told someone to change
   something they should not have, say so plainly.

## The root store changed upstream

The daily **rootstore-watch** workflow opens a pull request with the new
files and the result of the chain tests, which fail on purpose when anchors
change.

1. Read the diff of `root_store.textproto`: which anchors were added or
   removed, and whether any is on P-256.
2. Update the golden numbers in `TestChromeRootStore`
   (`internal/chain/store_test.go`).
3. If a P-256 anchor was added or removed, say so on the page.
4. Merge; the deploy ships it.

To update by hand: `scripts/rootstore.sh update` (or `update <commit>`),
then `go test ./internal/chain/`.

## The deadline changes

1. Set `deadline` (RFC 3339, UTC) in both tfvars files, for example
   `deadline = "2027-03-01T00:00:00Z"`, and open a pull request.
2. Deploy. Every page and every JSON result shows the date it used.
3. Update the launch post and anything else that names the date.

## Turning on known intermediates (CCADB)

Only after the CCADB data usage terms have been read and accepted for a
public service.

1. Download the CCADB report of intermediate certificates with PEM data.
2. `go run ./cmd/ccadb-pem -in <report>.csv -out internal/chain/known/intermediates.pem`
3. Add `USE_KNOWN_INTERMEDIATES = "1"` to `app_env`, open a pull request,
   review the bundle's diff, merge.

The start-up log line reports `known_intermediates`. Verdicts can then move
from fail or incomplete towards at risk, never away from pass.

## Our certificate comes from an unexpected intermediate

ACM picks the intermediate itself. If the smoke test or the uptime check
fails because our own chain includes a P-256 CA:

1. Confirm with `openssl s_client` which intermediate is served.
2. Taint and re-request the certificate:
   `terraform apply -replace=aws_acm_certificate.site ...` from a break-glass
   session, or a pull request that changes its tags.
3. If it repeats, import a certificate from a CA with a P-384 or RSA chain.

## Outage

Roll back first, diagnose second.

- **Automatic.** A deploy whose tasks fail their health checks is rolled
  back by the ECS circuit breaker.
- **Manual.** Run the deploy workflow on the previous good commit of `main`;
  it applies that commit's image digest in about five minutes.
- **Configuration only.** Revert the tfvars change and deploy.

## Holiday cover (22 December to 3 January)

Engineers alternate on call in two-day blocks. Only fixes are deployed, and
only with both engineers' agreement. The service needs nothing day to day;
the risks are a traffic spike (autoscaling and the cache absorb it) and an
abuse report (above).
