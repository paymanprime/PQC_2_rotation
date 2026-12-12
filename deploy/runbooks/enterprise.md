# Enterprise features: SCIM, the audit log, customer-managed keys, support access

Stage 6's features for larger customers. Each is per tenant and off until
the customer turns it on, except the audit log, which records every
tenant's events from the day migration 008 runs, so a tenant that starts
exporting later has its history.

## SCIM provisioning (S6.5)

Needs single sign-on first (`deploy/runbooks/app-operations.md`). A member
turns it on from the Access page, naming the group whose people are
members (default *Autopilot members*). The board shows the endpoint
(`https://<app host>/scim/v2`) and a bearer token, once; only the token's
SHA-256 is kept.

- **Okta**: the app's Provisioning tab, SCIM connector base URL = the
  endpoint, unique identifier `userName`, HTTP header authentication with
  the token; enable Create, Update and Deactivate Users; push the members
  group.
- **Microsoft Entra ID**: the enterprise application's Provisioning,
  Automatic, tenant URL = the endpoint, secret token = the token. Entra
  sends Booleans as strings unless the `aadOptscim062020` flag is set; both
  are accepted.

From the moment SCIM is on, only people the directory lists as active sign
in through the provider, and the directory's group decides the role; the
board's role buttons are hidden. Deactivating or deleting a person ends
their board sessions at their next request and revokes the API tokens they
made, in the same request. Every SCIM change is an audit event
(`scim.user_created`, `scim.user_deactivated`, `member.role_changed`, ...).

If a token leaks: *Revoke the SCIM tokens* on the Access page, then issue a
new one and give it to the directory. Revoking stops the directory's
changes; it does not remove anyone.

## The audit log and its API (S6.6)

Every tenant's Audit page lists its latest events. The log is a hash chain
per tenant: PostgreSQL refuses a record that leaves a gap or breaks the
link, and the application's role cannot update or delete records. The
day's signed evidence head (P-384 and ML-DSA-65) includes the audit log's
head (`audit.head` records), so an exported head can be checked against a
signed one.

API: a member makes a read-only token on the Audit page (scope
`audit:read`, shown once). Then

    curl -H "Authorization: Bearer apt_…" 'https://<app host>/api/v1/audit/events?cursor=v1.0&limit=1000'

returns up to 1,000 canonical JSON lines, `next_cursor` (a position in the
chain: give it back to read on), `more` and `head_seq`. A malformed cursor
or one past the end is a 400; an unknown or revoked token a 401. Poll with
the last `next_cursor`: new events are read once each.

## Encrypted exports to the customer's bucket (S6.6)

The customer applies `deploy/customer/audit-bucket-policy.json` to its
bucket, then sets the bucket, its region, the owning account and a
post-quantum public key on the Audit page. The worker writes each hour's
new events, in batches of up to 1,000, as
`autopilot-audit/<tenant>/<from>-<to>.hpke` (HPKE MLKEM768-X25519,
HKDF-SHA256, AES-256-GCM, the info string naming the tenant and the range)
and a manifest `.json` beside it. Every PUT names the customer's account as
the bucket's owner. *Export new events now* queues a run at once.

When exports stop: the job retries, and the hourly chain carries on; the
board shows *N of M exported*. The usual causes are a bucket policy that
does not name the worker role (the role ARN is on the Audit page) and a
bucket in another account than the one given.

## Customer-managed keys (S6.7)

The customer adds the statement in `deploy/customer/cmk-key-policy.json` to
a symmetric KMS key's policy, with its tenant ID and the worker role, then
saves the key's ARN (not an alias) on the Audit page. The worker tries the
key at once and re-encrypts every kept repository snapshot under it; from
then on it seals them with data keys from that key, cached for five
minutes. Every use is in the customer's CloudTrail with the tenant ID in
the encryption context.

If the key stops working (disabled, deleted, policy edited): within five
minutes reads stop and nothing new is prepared; the tenant's board shows a
banner saying why and since when, and the log has `cmk.key_unavailable`,
once. When the key works again, access returns at the next use and the log
has `cmk.key_restored`. Nothing is lost. Do not touch the customer's key;
tell them which of the three it is (the worker's log has the KMS error).

Moving to a new key: the customer adds the statement to the new key and
saves its ARN; the board shows `ok` once the worker has re-encrypted every
object; only then should the old key be disabled.

## Support access (SUP-1)

Every time one of the company's staff opens a tenant's data (a database
query, a look at a kept object, a session as the tenant), it is recorded
in that tenant's audit log first, with a ticket:

    migrate support access <tenant> <ticket> <staff sign-in name> <reason...>

run as the migration task (it has the database owner's credentials and
nothing else). The event's actor is `support staff:<name>`, so the
customer sees it through the API and its exports. The weekly operating
test (`cmd/operating`, control SUP-1) matches every support session in the
company's own access logs to a `support.access` event of the same person
and tenant, made no more than an hour before the session; a session
without one is an exception.

## Data-encryption keys (S6.2, S6.3)

The Data tab lists each tenant's SOPS and age recipients, encrypted files,
sealed secrets, JWKs and KMS encryption keys, with committed ciphertexts
marked: their values must change, not only their keys. For a SOPS creation
rule with classical recipients, a member pastes the post-quantum
recipients the customer generated (step 1, `age-keygen -pq`); the worker
edits `.sops.yaml`, scans the repository again with the edit, and keeps
the change only if the rule's finding is gone and nothing new appears. The
pull request lists steps 3 to 5 (`sops rotate -i` on each file under the
rule, replacing the values at their source, removing the old identities),
which run where the plaintext is.
