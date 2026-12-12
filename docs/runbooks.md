# Runbooks

Operations for the self-check, its alerts and the database (Stage 0 plan,
Section 19; Stage 1 plan, Sections 10 to 12). Deadline day has its own
runbook: [`deadline-day.md`](deadline-day.md). The GitHub App's are in
`deploy/runbooks`: [`app-setup.md`](../deploy/runbooks/app-setup.md),
[`app-key.md`](../deploy/runbooks/app-key.md) and
[`app-operations.md`](../deploy/runbooks/app-operations.md).

The self-check tasks keep nothing that matters in memory, so a restart or a
rollback loses nothing. From Stage 1 the database holds alert sign-ups, the
alert ledger, the outbox, shared limits and opt-outs; it has 7 days of
backups and point-in-time recovery.

Commands below that start with `scripts/` run from the repository root
after `terraform init` in `deploy/terraform/stage6` (with
`-backend-config=env/<env>.hcl -backend-config="bucket=<state bucket>"`),
with credentials for the account and `AWS_REGION` set to the
environment's region.

## Alarms

Every alarm notifies the account's `selfcheck-alerts-<env>` topic.

| Alarm | Condition | First action |
|---|---|---|
| `alb-5xx` | More than 10 load balancer 5xx a minute in 3 of 5 minutes | Check task health; roll back if a deploy is involved |
| `unhealthy-targets` | Any unhealthy target in 3 of 5 minutes | Read the task logs; ECS replaces failing tasks |
| `nat-port-allocation` | Any NAT port allocation error | Find the destination in the logs; tighten `TARGET_PER_MIN` |
| `probe-errors` | Over 30% of handshakes fail for network reasons for 10 minutes (with at least 20 handshakes in a period) | Check the NAT gateway and DNS before blaming targets; check whether our egress address is on a block list |
| `uptime` | Route 53's check of our own name does not pass for 3 minutes | Treat as an outage |
| `nat-port-allocation-<n>` | One per NAT gateway (two in production) | As `nat-port-allocation` |
| `db-cpu` | Database CPU above 80% in 3 of 5 minutes | Look for a sign-up flood or a slow query (statements over 500 ms are logged) |
| `db-free-storage` | Under 2 GB free | Storage grows to 100 GB by itself; find what is growing (`check_results`, `outbox`) |
| `alerts-stalled` | No alerts cycle for two hours | [The alerts service has stopped](#the-alerts-service-has-stopped) |
| `outbox-dropped` | A message was dropped after repeated or permanent refusals | [Messages are being dropped](#messages-are-being-dropped) |
| `ses-bounce-rate`, `ses-complaint-rate` | Bounces above 3%, complaints above 0.05% | [Sign-up abuse](#sign-up-abuse) |
| `sweep-worsened`, `sweep-failed` | A sweep found a name that got worse, or did not finish | [`deadline-day.md`](deadline-day.md) |

Logs are in CloudWatch Logs, group `/selfcheck/<env>`, one JSON line per
fresh check (`msg = "check"`) with the hostname, verdict, key-exchange
result, duration and handshake counts. No line carries a client address,
and none carries an e-mail address: sign-ups and alerts are logged by watch
or message number. Streams are prefixed `app` (self-check), `alerts`,
`migrate` and `sweep`.
Load balancer access and connection logs are in
`s3://selfcheck-lb-logs-<env>-<account>/`, kept 30 days.

## Abuse complaint

1. Reply within one working day.
2. Add the domain to the opt-out list in production (and staging):

       scripts/optout.sh add example.com "owner asked by e-mail on 20 Jan, ticket 12"

   The domain and all its subdomains are refused within a minute, on the
   page, the API, sign-ups and re-checks, and alerts for those names stop.
   `scripts/optout.sh list` shows the list; `remove` undoes an entry.
   (`opt_out_domains` in `env/*.tfvars` still works, through a deploy.)
3. If an egress address is on a block list, ask for its removal, citing
   `/about-probes`.

## SES production access

New SES accounts are in the sandbox: they send only to verified addresses,
at most 200 a day. Sign-up is not announced until production access is
granted.

1. After the first Stage 1 deploy, check that the domain identity is
   verified (SES console, Identities; DKIM needs the three CNAME records,
   which Terraform created) and that the MAIL FROM domain shows as verified.
2. Request production access (SES console, Account dashboard): transactional
   mail; the use case is double opt-in alerts about a named website; say
   how addresses are collected (a form, confirmed by link), that every
   message has one-click unsubscribe, that bounces and complaints are
   suppressed automatically, and the expected volume (a few hundred a day).
3. If refused, answer the questions in the reply and resubmit. Fallback for
   confirmations only: a transactional provider, which needs a code change
   in `internal/sesmail`.

## The alerts service has stopped

1. ECS console, cluster `selfcheck-<env>`, service `alerts`: is a task
   running? If not, the stopped task's reason says why (image, secrets).
2. Read the `alerts` log stream: each cycle logs `alerts cycle` with what it
   checked and sent, and `err` if it failed. Database errors usually mean
   the database is down or a migration did not run.
3. The service catches up by itself when it starts again: reminders have
   windows of several days, and nothing is sent twice.

## Messages are being dropped

The `outbox` log lines list the dropped message numbers and SES's error
codes (never addresses). `MessageRejected` for one address is normal (a bad
address); for every message it means the identity, the configuration set or
the task role's permission is wrong. `AccountSendingPausedException` means
SES paused the account: see [Sign-up abuse](#sign-up-abuse). The rows'
`last_error` in the `outbox` table holds the last error of messages still
being retried.

## Sign-up abuse

Someone is using the form to send confirmations to people who did not ask.
The limits hold it to one message a day per address and
`confirm_per_hour` (200) for the service, but bounces and complaints can
still hurt our sending reputation.

1. Lower `confirm_per_hour` in the tfvars and deploy (or, faster, block the
   sources in the WAF: the rate rule already covers `/watch`).
2. Look in the load balancer's access logs for the sources of `POST /watch`.
3. Watch the SES reputation metrics until they recover; SES reviews accounts
   above 5% bounces or 0.1% complaints.

## A migration failed

The deploy stops after `step 1` and prints the log stream of the migration
task. Each migration runs in one transaction, so a failed one leaves
nothing half done, and the services still run the images they ran before.
Fix the migration in a new commit (never edit one that has been applied
anywhere: `cmd/migrate` refuses), and deploy again.

## Restoring the database

RDS keeps 7 days of automated backups with point-in-time recovery. Restore
to a new instance (`aws rds restore-db-instance-to-point-in-time`), check
it, then point Terraform at it by importing it in place of the old one, or
copy the rows back. The alert ledger makes it safe to restore an older copy:
at worst a reminder is sent again. Losing the database loses sign-ups and
the opt-out list; keep the opt-out list's entries in the abuse tickets too.

## Rotating the link key

The key in `selfcheck/<env>/link-key` signs every confirmation and
unsubscribe link. Rotate it only if it leaked: replacing it
(`terraform apply -replace=random_password.link_key`) invalidates every link
already sent, including unsubscribe links, so send each active watcher a
message with new links afterwards.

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
  it applies that commit's image digests in about ten minutes. Migrations
  are additive, so older code runs against the newer schema.
- **Configuration only.** Revert the tfvars change and deploy.
- **Database down.** The self-check keeps checking (its shared limits fail
  open, its own limits and the WAF still apply, the last opt-out list stays
  in force); sign-ups answer "try again later"; alerts wait.

## Holiday cover (22 December to 3 January)

Engineers alternate on call in two-day blocks. Only fixes are deployed, and
only with both engineers' agreement. The service needs nothing day to day;
the risks are a traffic spike (autoscaling and the cache absorb it) and an
abuse report (above).
