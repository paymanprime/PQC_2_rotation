# Runbook: operating the GitHub App

The App's alarms go to the same topic as the self-check's. Each says what
to look at here.

## autopilot-job-failures: more than 20 failed jobs in 15 minutes

Jobs retry with backoff (30 s, doubling, eight attempts) and a single
failure is normal: a customer's AWS role not created yet, a GitHub rate
limit, a repository deleted mid-scan. Many at once are not.

1. Logs Insights on `/autopilot/<env>`, stream prefix `worker`:

       fields @timestamp, kind, err | filter msg = "job failed" | stats count() by kind, err | sort count() desc

2. By cause:
   - `token broader than requested` or 401/403 from GitHub on every job:
     the App's permissions changed on GitHub, or the key in KMS is not the
     App's (compare digests, `app-key.md` step 6).
   - `kms` errors: the key is disabled or its material was deleted.
   - `rate limited`: GitHub's secondary limits; the client already waits and
     retries; if it persists, reduce the worker to one task.
   - S3 or ECS errors from scans: the sandbox (below).
3. Jobs that gave up keep `last_error` in the `job` table; a person can make
   one run again with `UPDATE job SET done_at = NULL, attempts = 0,
   run_after = now() WHERE id = ...` (owner credentials, change record).

## autopilot-sandbox-rejects: a scan task tried to connect somewhere

The scan sandbox has no route out; its tasks can reach S3 and three AWS
endpoints, and nothing else. A rejected flow means a scan task tried
anyway, which the program never does. Treat it as a possible exploited
parser bug in a customer's repository.

1. Find the task: the flow log names the network interface; ECS's stopped
   tasks in `autopilot-scan-<env>` name theirs.
2. Set the worker service to zero tasks (scans stop, webhooks queue).
3. The scan job's payload names the tenant and repository; keep the archive
   (it expires from the scan bucket after a day: copy it to the incident
   bucket now) and open an incident.

## autopilot-app-key-signs: Sign calls above the expected rate

Installation tokens are cached for about 50 minutes, so Sign calls per hour
track the number of installations. A sustained rise means the cache is not
working (many worker restarts) or something else is signing.
CloudTrail's `kms:Sign` events name the caller; anything but the worker role
is an incident: disable the key, rotate it (`app-key.md`, rotation).

## autopilot-app-key-signs, from Stage 3

Runner control signs too: each runner enrolment and renewal (a runner
renews when a third of its 30-day certificate is left) and the service's
own certificate are KMS Sign calls with the runner CA key. In CloudTrail
they come from the `autopilot-runner-control-<env>` role with the runner
CA's key; anything else signing with that key is an incident.

## Runner control (Stage 3)

Runners connect out to `RUNNER_DOMAIN` (a network load balancer passing TCP
to the `autopilot-runner-control` service, which ends TLS itself).

- **A runner shows "never" or an old "last seen" on the Runners page.** It
  polls every few seconds when it can reach us. On the customer's side:
  `kubectl logs deploy/autopilot-runner` (or the service's journal) shows
  `started` with its allow-list, or the error. A 401 means its certificate
  was revoked or replaced: enrol it again with a new token.
- **A runner's certificate expires.** Runners renew when a third of the
  lifetime is left; one that was off for more than 20 days needs a new
  enrolment token.
- **Revoking.** The Runners page revokes a runner at once: the next request
  with its certificate gets 401. Revocation is per runner, not per
  certificate.
- **The runner CA.** Its ML-DSA-65 key is in KMS (`terraform output
  runner_ca_key`) and never leaves it. The CA certificate is created once,
  stored in the database, and served at `/runner-ca.pem`; runners pin it.
  Replacing the key means a new CA: every runner must enrol again, so do it
  only after a compromise, with the customers told first.
- **Runner control will not start.** Its log says why: `RUNNER_CA_KMS_KEY`
  unset, or a stored CA made by another key (the service refuses to serve a
  CA whose key it cannot use).

## A canary or rotation looks stuck

- **Canary "watching" with no windows.** The runner has not answered: the
  canary page lists missed windows, and an hour of silence stops the
  canary with a note. Check the runner (above) and that the logs are in
  its allow-list; then start a new canary from the finding.
- **Host-key rotation waiting at stage 2.** The rotation page lists the
  clients not seen since stage 1. They connect rarely, or never learn keys
  (CI jobs with a pinned known-hosts file). The customer updates them or
  forces the removal, which lists them in the pull request.
- **Token-key rotation refuses a step.** That is the schedule: the page
  shows t1 and t2. Do not edit the plan in the database to go faster.
- **Deploy-key replacement stopped.** The note says the App lacks the
  administration permission, or GitHub refused the key (already in use on
  another repository).

## The monthly rehearsal failed

The rehearsal workflow's pull request says which side failed. Read the
failing run: a V8 failure means the template's rollback no longer restores
the baseline, and merging the run withdraws the template (no new pull
requests offer it) until it is fixed. An error before any run was written
(a server that did not start) withdraws nothing by itself, but the runs age
out after 35 days: fix the lab and run the workflow again by hand.

## A customer asks for their data to be deleted

Uninstalling the App deletes it 30 days later. To delete it now:
`UPDATE job SET run_after = now() WHERE kind = 'tenant.purge' AND tenant_id = ...`
once the installation is deleted. A purge does nothing if the App was
installed again.

## Post-merge probes

After a merge, the worker checks the host the finding names an hour later,
then daily for two weeks, from the published probe addresses. A record that
ends as `gave-up` means the change was merged but the host never served it:
usually not deployed. The board shows it; the customer decides.
