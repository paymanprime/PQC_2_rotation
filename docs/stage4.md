# Stage 4: what was built, what was verified, what is left

Stage 4 is internal PKI, evidence and assurance (Stage 4 report, 10
December 2026): post-quantum signatures where a customer can deploy them
now, in their own PKI; a tamper-evident record of every change the product
makes; and the controls a SOC 2 Type I report rests on. Milestones: **M7,
the Type I report, 30 June**, and **M8, version 2, 16 July**: a design
partner has moved an internal PKI with every relying party's acceptance
recorded, the evidence export passes the CBOM minimum elements or lists the
gaps, and the planner's first-attempt pass rate is reported with no agent
change merged without passing.

This branch holds the code, infrastructure and pipeline. Nothing here has
run against customers, GitHub, AWS or a model provider; the last section
lists what needs them.

## Work packages

| Package | What | State |
|---|---|---|
| S4.1 | Internal PKI collectors: AWS Private CA and Vault in Terraform, cert-manager, step-ca, PEM files, trust-manager, ClusterTrustBundle, Dockerfiles, go.mod | Built (`internal/pki`); run by every repository scan; the graph is stored per repository and merged on the PKI page; a CA whose key is classical is a `pki` finding |
| S4.3 | ML-DSA in the lab | Built (`internal/lab/mldsa*.go`): five relying parties against four hierarchies, flight sizes, and the Go 1.27 peer measured both ways |
| S4.2a | Playbook engine, gates, lab | Built (`internal/pki/playbook.go`) and run by the worker (`internal/platform/pki.go`, the `pki.step` job) |
| S4.2b | Trust-distribution edits | Built: PEM bundles, image sources, ClusterTrustBundle, trust-manager (add); PEM and ClusterTrustBundle (remove); cert-manager issuer switch |
| S4.8 | ML-DSA tokens; public certificates as a watch | Built: `AKP` keys in key sets, ML-DSA JWTs verified in Go, the token-key rotation takes an ML-DSA key and says where its tokens fit |
| S4.4 | Evidence chain, signed heads, export, CBOM | Built (`internal/evidence`, migration 006, `internal/store/chain.go`, `internal/platform/chain.go`); the worker's one-shot signing run; exports to a locked bucket and from the board |
| S2.9 | Model gateway and planner | Built (`internal/planner`): two provider adapters, the worker's `planner.plan` job through the scan sandbox, `cmd/plannereval` for the M8 rate |
| S4.5 | SOC 2 controls in code | Built (`internal/controls`, `scripts/controls/check.py`): 16 controls, 8 checked on every pull request against `deploy/terraform/stage4` |
| S4.6 | Penetration-test fixes | Waits for the test |

## The ML-DSA lab

Five relying parties run real handshakes against four hierarchies:
`ec` (P-384 root and issuer, P-256 leaf), `pq` (ML-DSA-87 root, ML-DSA-65
issuer and leaf), `mixed` (the ML-DSA CAs, a P-256 leaf) and `pq44`
(ML-DSA-65 root, ML-DSA-44 issuer and leaf). The server is OpenSSL 4.0
(through pyOpenSSL).

| Server / client's bundle | Go 1.27.5 | OpenSSL 3.0 | Java 21 | Node 22 (OpenSSL 3.5) | OpenSSL 4.0 |
|---|---|---|---|---|---|
| ec / both anchors | yes | yes | yes | yes | yes |
| pq / both anchors | no | no | no | yes | yes |
| mixed / both anchors | no | no | no | yes | yes |
| pq / old anchor only | no | no | no | no | no |
| pq leaf only / issuer as anchor | no | no | no | no | only with partial chains |

Adding the ML-DSA root to a bundle breaks no one (row 1): step 2 is safe
for every relying party. First flights, against the 14,600-byte budget:
P-384 CAs 2,337 bytes; an ML-DSA-65 issuer under a P-256 leaf 11,928;
ML-DSA-44 issuer and leaf 12,680; ML-DSA-65 throughout 17,050, over.

**Go 1.27.** The report could not run a Go peer with ML-DSA; this build
has Go 1.27.5, and `TestGo127MLDSA` settles it. Go 1.27 parses, verifies
and signs ML-DSA, and lists ML-DSA-44/65/87 in `signature_algorithms`, but
the `signature_algorithms_cert` it sends (read from the raw ClientHello)
holds no ML-DSA scheme: `crypto/tls` drops them there on purpose, citing
middleboxes (go.dev/issue/82536). So:

- Go client, Go server with an ML-DSA-65 chain: **accepted** (Go's server
  does not consult `signature_algorithms_cert` when choosing a chain).
- Go client, OpenSSL 4.0 server: **handshake failure**: OpenSSL has no
  chain the client listed.
- OpenSSL 4.0 and Node 22 clients against the Go server: accepted; Java 21
  and OpenSSL 3.0: refused, as against OpenSSL.

The reported Go–OpenSSL failure is real, and its cause is the client's
extension, not its verifier. `pki` keeps a Go 1.27 workload `unknown` (not
`no`: it depends on the server) with this as its basis, and step 3 proves
each pair. The main lab test now asserts the Go result instead of
recording it; if a later Go sends ML-DSA again, `TestGo127MLDSA` says so.

## The PKI page and a move

The scan collects each repository's PKI; the page merges them, with IDs
prefixed by the repository. The proposed algorithm follows the build
plan's rule: ML-DSA only when every relying party can be shown to take
it, otherwise P-384 as an interim. No runtime is `yes` on its version
alone, so a person records acceptance tests against a test ML-DSA
hierarchy per relying party (`pki.readiness`, in the chain with their
login); a passing test makes the workload `yes`.

A move is the five-step playbook, run by the worker:

| Step | What the platform does | What opens the gate |
|---|---|---|
| 1 Create | Takes the new CA's certificate, checks it is a CA, valid now, and at least as strong as the plan's algorithm | The certificate recorded |
| 2 Distribute | One pull request per repository: the new anchor merged into PEM bundles and image sources, added to ClusterTrustBundles and as an inline source of trust-manager Bundles; edits are idempotent | A scan after the merge sees each channel carry both anchors; for a channel the repository cannot show (a Bundle fed from the cluster, an image copying a file kept elsewhere) a person records what they checked |
| 3 Prove | Records each relying party's acceptance of a certificate from the new hierarchy | Every relying party accepted through its **running process**, after the last distribution |
| 4 Switch | The cert-manager issuer switch as a pull request; its merge is the switch time (or a person records it) | `ts + W + L + S` has passed |
| 5 Retire | Pull requests that remove the old anchor from PEM bundles, image sources and ClusterTrustBundles (refusing to remove the last anchor); trust-manager sources are listed for a person | A scan sees no channel carry the old anchor |

Every step, observation, acceptance, pull request and merge is a
`playbook.step` record. `TestPKIMove` runs all five steps on the fixture
through the board, the worker and the fake GitHub: a P-256 CA is refused
for a P-384 plan, each gate refuses with its reason until its evidence
exists (a fresh-process acceptance does not count; retirement waits 97
days and 5 minutes after the switch with L = 90 days), and the move ends
with 22 records.

![A move in step 3](img/stage4-board-move.png)

![The PKI page](img/stage4-board-pki.png)

## The evidence chain

Each tenant has one hash chain in PostgreSQL. A record is the RFC 8785
canonical JSON of `{seq, tenant, kind, at, prev, body}` and its hash is
`SHA-256(prev ‖ record)`; the database's trigger recomputes every link on
insert and refuses a record that skips a number, links to the wrong
record or carries a wrong hash. The services' role may insert records,
heads, keys and export rows but never update or delete them; the migration
runner revokes both after every run.

Records are written **in the same transaction** as the state change they
describe: a closed change (`change.closed`, the Stage 1 bundle with its
digest), a rotation's new stage or end (`rotation.stage`), a canary
decision (`canary.decision`), a PKI step (`playbook.step`), a readiness
test (`pki.readiness`), a planner attempt (`planner.plan`) and the planner
setting (`planner.setting`). Each record has a `ref` naming what it is
about, unique per tenant, so a retried job finds its record written. A
transaction-scoped advisory lock serialises a tenant's writers (it needs no
table privilege, so the append-only grants stand), with a savepoint retry
behind it. The first record of every chain (`chain.start`) lists the
digests of the bundles written before the chain began.

At 00:10 UTC EventBridge Scheduler starts the worker task as
`worker -once evidence-sign`. It queues one job per tenant for the day,
signs each head with ECDSA P-384 (`ECDSA_SHA_384`, DER over SHA-384 of the
canonical head) and ML-DSA-65 (RAW, `ML_DSA_SHAKE_256`, 3,309 bytes) in KMS,
verifies both signatures before storing the head, and exits non-zero if a
tenant failed. The public keys are stored once (`evidence_key`), so old
heads still verify after a key change, and the web tier, which has no AWS
credentials, can build exports.

An export is a zip of `records.jsonl`, `head.json`, both public keys,
`keys.txt` (fingerprints and KMS ARNs), `cbom.json`, `verify.py` and a
README. The worker writes one to the evidence bucket (Object Lock,
governance mode, 400 days; every PUT carries Content-MD5) under a freshly
signed head on request; the board serves one for any signed head, built
from the database, and refuses to hand out one that does not verify.
`evidence.Verify` now checks the ML-DSA-65 signature in Go as well, so an
export is verified by two independent ML-DSA implementations.

![The Evidence page](img/stage4-board-evidence.png)

## The planner

A person asks for the planner on a finding no template covers. The worker
fetches the archive and has **the scan sandbox** return the finding's file
(`Input.Extract`): the worker still never unpacks an archive. The gateway
redacts the file and the finding, asks the providers in order (two
adapters: the Anthropic Messages API, and any OpenAI-compatible Chat
Completions API), and records every call (provider, prompt version,
tokens, latency, refusal, redactions; never the prompt or the answer).
The answer's diff must touch only that file, change at most 12 lines and
apply exactly; the sandbox then scans the archive with the file replaced
(`Input.Overrides`), and the finding must be gone with nothing new. A
change that passes is stored like a template's; a person opens it as a
pull request, which is titled and labelled *Written by an agent* and
carries the provider and prompt version in its check run and body. Every
attempt is a `planner.plan` record.

The planner is off for every tenant until a person of the tenant turns it
on from the Evidence page, ticking that files may go to the listed
providers; the setting is a chain record with their login. When every
provider refused more than half of at least ten calls in seven days, the
worker stops asking and the board says *templates only*.
`cmd/plannereval` runs the evaluation suite against the configured
providers, one at a time, for the M8 rate.

## Tokens and the CBOM

JSON Web Key Sets may hold `AKP` keys (`ML-DSA-44/65/87`, member `pub`):
the collector reports them as post-quantum (and the finding as
compliant), `tokenkey.Verify` checks pure ML-DSA JWS signatures in Go,
and the token-key rotation takes an ML-DSA public key and notes where its
tokens fit: ML-DSA-44 tokens fit a browser cookie, ML-DSA-65 and -87 do
not; all fit an Authorization header behind nginx's defaults. The note
also warns that some JOSE libraries reject a whole key set with an
unknown key type. The CBOM has ML-DSA-44, -65 and -87 as signature
primitives (NIST categories 2, 3 and 5) and lists the CAs the
repositories configure.

## SOC 2 controls in code

`scripts/controls/check.py` checks eight automated controls (encryption
at rest, key rotation, ingress, listener policies, the audit trail, log
retention, database backups and deletion protection, IAM wildcards)
against a Terraform directory. A value that is a variable is read from
`env/prod.tfvars`, since production is the system the report covers.
`deploy/terraform/stage4` passes all 46 checks; `stage3` fails the two
audit-trail checks; staging's values fail deletion protection, as they
should. One exemption is recorded with its reason: the staging fixture's
deliberately classical listener, which production never creates. CI runs
the check on every pull request and keeps its JSON as control evidence.

## Infrastructure

`deploy/terraform/stage4` is Stage 3's configuration plus:

- `audit.tf`: a multi-region CloudTrail with log-file validation into a
  KMS-encrypted bucket under Object Lock in **compliance** mode for 400
  days, with a TLS-only policy;
- `evidence.tf`: the `ECC_NIST_P384` and `ML_DSA_65` signing keys, a worker
  policy allowing `kms:Sign` on each only with its algorithm (and
  `kms:GetPublicKey`), the evidence bucket under Object Lock in
  **governance** mode for 400 days, and the 00:10 UTC schedule;
- `gateway.tf`: the two model-provider secrets, readable by the App's
  execution role, referenced by the worker only once a model is named
  (`var.model_provider_a`, `_b`);
- the worker's `EVIDENCE_*` variables.

`scripts/rollout.sh` and the deploy action apply `stage4`, and CI fails if
they name any but the newest stage directory. CI also validates `stage4`,
installs the Python packages, Node 22 and Java 21 so the lab, evidence and
token tests run, and fuzzes the three new targets.

## Verified here

- `go vet ./...` and `go test -race -count=1 ./...` with a scratch
  PostgreSQL 16 (`PGTEST_REQUIRED=1`), as root so the lab tests ran with
  OpenSSL 3.0, Java 21, Node 22.23 (OpenSSL 3.5.9) and Python's
  cryptography 50 (OpenSSL 4.0.2): 255 top-level tests and fuzz targets,
  all passing. Coverage: `pki` 83.9%, `planner` 86.1%, `evidence` 80.0%.
- `TestMLDSARelyingParties`, `TestMLDSAFlightSizes`, `TestPlaybookOnGoTLS`
  and `TestGo127MLDSA`: the tables above.
- `TestChain` and `TestChainSignedInGo`: a 25-record export verified by Go
  and by `verify.py` in both directions (Python signs, Go verifies; Go
  signs, Python verifies); the four attacks give the same message in both.
  `TestCanonicalAgainstReference`: 3,000 random documents, 0 differences
  from the `rfc8785` package.
- `TestEvidenceChainInDatabase`: three broken inserts refused with the
  trigger's messages; UPDATE and DELETE refused to the services' role.
  `TestAppendEvidence`: the genesis record lists the earlier bundle as it
  was; a retried closure writes nothing new; eight concurrent writers land
  40 records in one unbroken chain; another tenant's chain is its own; the
  read-back chain verifies with both signatures; the purge crossing point
  refuses while an installation is live and removes the chain after.
- `TestEvidenceHeads`: the one-shot run signs through KMS (the fake holds
  real P-384 and ML-DSA-65 keys) once per tenant per day, two KMS calls per
  head, none for a tenant without records; the bucket export and the
  board's download (built without keys) both verify in Go and with
  `verify.py`; another tenant's download is 404. `TestKMSMLDSA`: 3,309-byte
  signatures; a message over 4,096 bytes never reaches KMS.
- `TestPKIMove`: the five steps, above. `TestPKIAndOverrides`: PKI
  findings from a scan; the planner's file extraction and override, and
  refusals of paths outside the tree, links and directories.
- `TestPlanner`: off until turned on (consent required); a model that
  writes `kyber768` is caught by the re-scan; one that writes
  `x25519mlkem768` produces a change that becomes a labelled pull request
  keeping the file's other lines (a secret in it never reached the model),
  merges and closes into the chain; with every provider refusing, the
  worker falls back to templates only without calling them.
  `TestProviders`: both adapters against fakes, refusals, error types
  without prompt text, failover, redaction.
- `TestTerraformControls`, `TestMLDSATokens`, `TestMLDSAKeySetEntry`,
  `TestEvaluate` (the harness: correct 9 of 10, the wrong name caught by
  the re-scan 5 times, the extra file by scope 9 times).
- Fuzzing: `FuzzCanonical`, `FuzzPKIFiles` and `FuzzApply` for 25 seconds
  each, no failure.
- Terraform: every reference, variable and local in `stage4` resolves;
  alignment as `terraform fmt` writes it; `check.py` 46 of 46. No
  `terraform validate` here (no provider download), so CI runs it.

## Departures from the report and the starter code

- **Migration 006, not 005**, since Stage 3 used 005. It adds a `ref`
  column (unique per tenant) so retried writers are idempotent, and the
  tables the handlers need: `evidence_key`, `evidence_export`,
  `pki_graph`, `pki_readiness`, `planner_setting`, `planner_call`.
  Crossing points: `tenants_for_signing` (the daily run sees every tenant)
  and `purge_evidence` (the only way the services delete evidence). The
  revokes are in the Go migration runner (`schema.SetAppRole`), as the
  Stage 2 grants are.
- **The chain's record type is `evidence.ChainRecord`**: Stage 2 already
  has `evidence.Record` (the bundle).
- **Writers commit with their state changes**, under a per-tenant advisory
  lock, rather than appending afterwards.
- **The Go 1.27 peer is asserted**, from Go 1.27.5 measured here; the
  report's "reported" failure is confirmed with its cause.
- **KMS policy**: the signing-algorithm condition is `IfExists`, since
  `kms:GetPublicKey` carries no signing algorithm and the worker reads the
  public keys at start.
- **Model secrets** are referenced by the task definition only once a
  model is named: ECS refuses to start a task whose secret has no value.
- **The planner reads and re-scans through the sandbox**, not from a
  checkout in the worker, which keeps the rule that the worker never
  unpacks an archive.
- **Who turns the planner on**: a person of the tenant on the board, with
  a consent box and a chain record, rather than our administrator.
- **Channels the repository cannot show** (an image copying a file kept
  elsewhere, a trust-manager Bundle fed from the cluster) are in a move,
  and a person records what they checked. Retiring a trust-manager source
  is listed for a person, not edited.
- **Readiness records** feed `pki.Choose`, which is how a workload becomes
  `yes` (the report's "recorded in the graph").
- **check.py reads production's variable values**; the report's Stage 3
  configuration had literal values where ours has variables.
- Two comments said the lab's rehearsal schedule was in `stage3`; it is in
  `deploy/terraform/lab`, and they now say so.

## Not done: needs customers, the accounts, providers or people

- Apply `deploy/terraform/stage4` (it replaces stage3 in the same state).
  Check that KMS in the account offers `ML_DSA_65` signing keys and that
  the provider version accepts the key spec (CI's `terraform validate`).
  Then publish the two head keys' fingerprints on the trust page and check
  the first head with `verify.py` from outside AWS.
- Name two model providers whose terms exclude training on customer data,
  put their keys in the secrets, set `model_provider_a` and `_b`, list
  them as subprocessors, and run `cmd/plannereval` for the first real
  rate; add design partners' long-tail cases to the suite.
- The design partner's move (M8): their CA software issues from the new
  hierarchy, which no test here could do (AWS Private CA, Vault, AD CS,
  cert-manager); acceptance through each running process.
- Wiring a Stage 3 canary to step 3, and a runner job that reads trust
  bundles on hosts: both are recorded by a person for now.
- JOSE libraries with `AKP` keys in a key set; middleboxes in front of
  ML-DSA chains; Go releases after 1.27.5.
- The CBOM minimum elements, once CISA publishes them (due 19 March
  2027), and, if they have not appeared by 1 July, the gap list against
  the SBOM minimum elements that the report plans for the M8 export: not
  built here.
- The auditor's fieldwork and report (M7), and the penetration test and
  its fixes (S4.6).
