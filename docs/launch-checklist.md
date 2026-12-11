# Launch checklist: milestone M1

The exit criteria of the Stage 0 plan (Section 17), each with how to show it
is met. The page is announced only when every box is ticked. Record the
evidence (output, screenshots, the reviewer's report) in the launch issue.

Throughout, `PROD=https://check.example.com`,
`STAGING=https://staging.check.example.com` and
`FIXTURES=staging.check.example.com`.

## 1. The service passes its own check

- [ ] The deploy workflow's smoke test passed on production. It runs after
      every deploy: health, refusals, security headers, and our own name
      with `"verdict":"pass"` and `"post_quantum":"yes"`.
- [ ] The uptime alarm (`selfcheck-prod-uptime`) is OK: Route 53 health
      checkers run the same check every 30 seconds.

If our own name does not pass, ACM may have issued the certificate through
an unexpected intermediate: see the runbook.

## 2. Every fixture gets its expected verdict

The fixtures live in staging; production checks them like any other name.

```sh
go run ./cmd/validate fixtures -base $PROD -domain $FIXTURES -expect deploy/validation/fixtures.json
```

- [ ] 5 of 5 fixtures as expected.

## 3. Agreement with an independent derivation

```sh
pip install -r scripts/validate/requirements.txt
python3 scripts/validate/agreement.py --base $PROD \
  --names scripts/validate/agreement-sites.txt --out agreement.md
```

The script fetches each chain with OpenSSL, parses it with `cryptography`
and builds paths to the Chrome roots without any of the service's code. It
waits 7 seconds between names to stay inside the public per-client limit
(about 6 minutes for 50 names).

- [ ] Every row says `agree`, or a person has written why it differs (an
      `explain:` row) and accepted the difference.

## 4. Breadth: 1,000 popular names

Run from staging with the validation profile (the public per-client limit
would refuse one check a second from one address):

1. Run the **deploy** workflow by hand with *validation profile* checked and
   *continue to production* unchecked.
2. Download a current ranked list, for example the Tranco top list, to
   `top1m.csv`.
3. Run:

   ```sh
   go run ./cmd/validate breadth -base $STAGING -names top1m.csv -limit 1000 -rate 1 -out breadth.csv
   ```

- [ ] The 95th percentile of completed checks is under 3 seconds.
- [ ] Under 2% of names time out entirely.
- [ ] The verdict mix and `breadth.csv` are attached to the launch issue.

At one check a second this takes about 17 minutes and touches each site
once.

## 5. Load: 20 checks a second for ten minutes

With the validation profile still applied:

```sh
go run ./cmd/validate load -base $STAGING -rate 20 -duration 10m \
  -hosts p384.fixtures.$FIXTURES,rsa.fixtures.$FIXTURES,p256.fixtures.$FIXTURES,classical.fixtures.$FIXTURES
```

Only our own fixtures are used, never third parties. Then read the task CPU
for the run's window:

```sh
aws cloudwatch get-metric-statistics --namespace AWS/ECS --metric-name CPUUtilization \
  --dimensions Name=ClusterName,Value=selfcheck-staging Name=ServiceName,Value=selfcheck \
  --start-time <start> --end-time <end> --period 60 --statistics Maximum
```

- [ ] Under 1% errors.
- [ ] Task CPU under 70% (autoscaling may add tasks; the figure is per task).

Afterwards run the deploy workflow normally to remove the validation profile.

## 6. External review of the address guard

A reviewer spends a day against staging trying to reach, through the
service: any private or internal address, any port other than 443, the VPC
resolver, the load balancer from inside, and both metadata endpoints
(`169.254.169.254`, `169.254.170.2`). Useful starting points: names that
resolve to private addresses, DNS rebinding, IPv4-mapped and NAT64 IPv6
forms, decimal and octal IP spellings, very long names.

- [ ] The report finds no way through. A finding blocks the launch.

## 7. Drills

- [ ] **Alarm drill.** Force an alarm into the alarm state and check that
      the on-call engineer is paged:
      `aws cloudwatch set-alarm-state --alarm-name selfcheck-prod-unhealthy-targets --state-value ALARM --state-reason drill`.
      Then stop a production task
      (`aws ecs stop-task --cluster selfcheck-prod --task <id>`) and check
      that ECS replaces it and the page keeps answering. (A stopped task is
      drained from the load balancer rather than marked unhealthy, so
      stopping one does not by itself raise the alarm.)
- [ ] **Rollback drill (staging).** Apply staging with a task that never
      becomes healthy, for example
      `-var 'app_env={LISTEN_ADDR=":9999"}'`. The deployment circuit breaker
      rolls back to the previous task definition without help. Then deploy
      normally.

## 8. Identity and texts

- [ ] `dig -x <egress ip>` returns `probe.check.example.com`, and that name
      resolves back to the address (`terraform output egress_ip` in
      production).
- [ ] `/about-probes` shows the egress address, its name and the abuse
      address. `/privacy` is live.
- [ ] The abuse mailbox is staffed, and someone has sent it a test message.

## 9. The page states what it cannot know

- [ ] A result page lists the six limits (path choice, fetched
      intermediates, changes before the deadline, root constraints, IPv6
      front ends, other browsers). A test checks this on every build; look
      at one live page as well.

## Launch

- Monday 21 December: the URL to design partners only. Watch the
  dashboards and the alarms.
- Tuesday 22 December: public, with a short post that links the Chrome
  announcement and states what the check cannot know. Both engineers watch
  for the first four hours.
