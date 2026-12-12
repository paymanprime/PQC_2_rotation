# Customer-side setup

The product acts in a customer's own AWS account only where the customer's
own policy lets it, and only for that customer's tenant. These are the two
policies a customer applies (Stage 6). Replace the placeholders:

| Placeholder | Value |
|---|---|
| `${AUTOPILOT_ACCOUNT_ID}`, `${ENV}` | Shown on the Audit page as the worker role, `arn:aws:iam::<account>:role/autopilot-cloud-scanner-<env>` (the `worker_role_arn` output of `deploy/terraform/stage6`) |
| `${TENANT_ID}` | The organisation's ID, shown on the Audit page |
| `${CUSTOMER_ACCOUNT_ID}` | The customer's own account |
| `${BUCKET}` | The bucket the audit exports go to |

## Customer-managed key: `cmk-key-policy.json`

The key policy for the symmetric KMS key that protects the customer's
repository snapshots in the product. The second statement lets the
product's worker role generate and unwrap data keys only with the
customer's own tenant ID in the encryption context, and with no other
context keys than `tenant` and `purpose`, so the key cannot be used for any
other tenant even by a bug in the product: the request fails at AWS. Every
use appears in the customer's CloudTrail.

Disabling the key, or deleting the second statement, ends the product's
access within five minutes (the data-key cache): reads stop, nothing new is
prepared, and the board says why. Re-enabling it restores access; nothing
is lost. To move to a new key, add the statement to it, save its ARN on the
Audit page, wait for the board to show the key as `ok`, and only then
disable the old one: the product re-encrypts every kept object under the
new key first.

The product's half is `deploy/terraform/stage6/enterprise.tf`: the worker
may call `kms:GenerateDataKey` and `kms:Decrypt` only on keys outside the
product's own account, and only with the tenant and purpose context.

## Audit exports: `audit-bucket-policy.json`

The bucket policy statement that lets the worker role write the
organisation's audit batches under `autopilot-audit/<tenant>/` and nowhere
else. Every write names the customer's account as the bucket's owner
(`x-amz-expected-bucket-owner`), so a bucket name someone else holds is
refused by S3 rather than written to. Batches are encrypted to the
customer's post-quantum public key (HPKE with MLKEM768-X25519, HKDF-SHA256,
AES-256-GCM); the product never holds the private key. Open one with:

    python3 internal/auditlog/testdata/audit_decrypt.py SEED_HEX BATCH.json BATCH.hpke

which needs only the `cryptography` library (50 or later), checks the
plaintext hash and every link of the chain to the manifest's head, and
prints `OK <n> events <from>..<to>`. `SEED_HEX` is the 32-byte seed the
MLKEM768-X25519 private key is derived from (SHAKE256 to 96 bytes: the
ML-KEM-768 seed, then the X25519 key). Keep it where the security team
keeps other long-lived secrets: whoever holds it can read every export.

The board takes the public key either as the base64 of the 1,216-byte
MLKEM768-X25519 public key (any HPKE implementation of that KEM, Python's
`cryptography` included, produces one) or as an age post-quantum recipient
(`age1pq1…`), which carries the same 1,216 bytes. Whether an identity from
`age-keygen -pq` opens the batches with the script above has not been
tested here (no age binary in the build); generate the key with
`cryptography` until it has.
