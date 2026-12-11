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
