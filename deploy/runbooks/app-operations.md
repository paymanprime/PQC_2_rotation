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

From Stage 4 the purge also removes the tenant's evidence chain, through
`purge_evidence`, the one way the services' role can delete evidence (it
refuses while any installation of the tenant is live). Exports already in
the evidence bucket are kept by Object Lock in governance mode: a person
with `s3:BypassGovernanceRetention` deletes them, which CloudTrail records.

    aws s3api list-object-versions --bucket autopilot-evidence-prod-<account> --prefix exports/<tenant>/
    aws s3api delete-object --bucket ... --key exports/<tenant>/<file> --version-id <id> --bypass-governance-retention

Record the request and the deletion in the tenant's support ticket: the
audit trail shows who bypassed the lock, not why.

## Evidence heads (Stage 4)

At 00:10 UTC EventBridge Scheduler starts the worker task as
`worker -once evidence-sign`. It signs each tenant's chain head with the
ECDSA P-384 and ML-DSA-65 keys in KMS, checks both signatures against the
public keys before storing the head, and exits non-zero if any tenant
failed; failed tenants stay queued and the long-running worker retries
them. The run's log lines are under the `worker` stream prefix.

- **A day without heads**: look for the task in the cluster's stopped tasks
  (the scheduler's role may lack `iam:PassRole` after a role rename) and
  for `evidence heads signed` in the logs. Run it by hand with the same
  override: `aws ecs run-task ... --overrides '{"containerOverrides":[{"name":"worker","command":["worker","-once","evidence-sign"]}]}'`.
  A missed day is not a gap in the chain, only in the heads; the next
  head covers every record.
- **"the signed head does not verify with the recorded keys"**: the key
  ARN in the task definition no longer names the key whose public key was
  recorded, or KMS signed with another algorithm. Do not store heads by
  hand. Check `EVIDENCE_P384_KEY` and `EVIDENCE_MLDSA_KEY` against
  `terraform output evidence_keys`.
- **Publishing the keys**: after the first apply, publish the SHA-256 of
  each public key on the trust page. The board's Evidence page shows them;
  from the command line:
  `aws kms get-public-key --key-id <arn> --query PublicKey --output text | base64 -d | sha256sum`.
  Check one head from a machine outside AWS: download an export from the
  board, unpack it, run `python3 verify.py <directory>` and compare the
  fingerprints it prints.
- **Rotating a head key**: create a new key, change the ARN, deploy. Old
  heads keep naming the key that signed them (`evidence_key` keeps every
  public key), so old exports still verify. Publish the new fingerprint
  before the first head it signs.

## The planner (Stage 4)

The planner is off for every tenant until a person of the tenant turns it
on from the Evidence page (recorded in the chain with their login). It uses
the providers named in `var.model_provider_a` and `_b`
(`anthropic:MODEL` or `openai:MODEL[@https://host]`); put each key in its
Secrets Manager secret (`autopilot/<env>/model-provider-a`, `-b`) before
naming the model, since the task definition references the secret only
once the model is named. Use only providers whose terms exclude training
on customer data, and list them as subprocessors.

- **Templates only on the board**: every provider refused more than half of
  at least ten calls in seven days. Look at `planner_call` for the
  provider's errors and refusals; the prompt version is in each row.
- **A provider's key leaked**: rotate it at the provider, put the new key in
  the secret, and redeploy the worker (secrets are read at task start).
- **M8 counts**: attempts and first-attempt passes by provider and prompt
  version are on the Evidence page, from the `planner.plan` records; merged
  agent changes are counted from the changes labelled *Written by an
  agent*. The two must agree: no agent change is offered without passing.

## A PKI move looks stuck (Stage 4)

The move's page names what its gate waits for. Step 2 clears per channel
when a scan after the merge sees both anchors (push to the default branch,
or a re-scan); a channel the repository cannot show needs a person to
record what they checked. Step 3 needs an acceptance through the running
process, recorded after the last distribution, for every relying party.
Step 4 opens W + L + S after issuance switched (the switch pull request's
merge, or the board's button). Nothing in a move changes a customer
system except through a pull request they merge.

## Post-merge probes

After a merge, the worker checks the host the finding names an hour later,
then daily for two weeks, from the published probe addresses. A record that
ends as `gave-up` means the change was merged but the host never served it:
usually not deployed. The board shows it; the customer decides.

## GitLab connections (Stage 5)

The GitLab page shows each connection's state and note. `failed` with
"GitLab refused the token" means the token was revoked, expired or lacks
the `api` scope: the customer makes a new one and connects again (the old
connection can be removed). "cannot manage webhooks" means the token lacks
the Maintainer role on some projects: scans still run on connect and on
"Look again", but pushes there are not seen. Tokens expire; the page warns
30 days ahead. Webhook deliveries that fail verification are answered 401
and logged by GitLab on the project's webhook page; a 404 means the
connection was removed.

## Single sign-on (Stage 5)

A tenant locked out by its own identity provider after enforcing single
sign-on: confirm the request through the customer's contract contact,
then run the migrate task with `sso enforce <tenant> off`. It is recorded
in their evidence chain as an operator change. A person who signs in and
sees "your e-mail address is not in a domain this organisation allows"
needs the tenant's member to add the domain on the Access page.

## Regions (Stage 5)

With `PEER_HOSTS` set, the US answers 503 to webhooks for installations
whose region is unknown, and GitHub records them as failed until the setup
page records the region and the `region.redeliver` job asks for them
again. Jobs that failed are in the worker's log (`job failed`,
`kind=region.redeliver`). If the directory endpoint between regions
refuses with 401, the two accounts' `directory-key` secrets differ; a 409
means the other region already recorded the key in another region, which
a person resolves (the first record stands by design).

## Release matrices (Stage 5)

A release with an alert on the Releases page has a signature that no
trusted key verifies: a corrupted signature, or a key missing from the
list the customer submitted. Strict consumers will refuse that release.
The customer re-signs or adds the key; the matrix is recomputed on a new
submission.

