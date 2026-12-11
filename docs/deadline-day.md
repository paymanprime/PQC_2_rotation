# Deadline day

On 15 March 2027 Chrome stops trusting chains with a P-256 CA key. The
design partners will want one answer, fast: is every name we said we fixed
serving a chain Chrome accepts? This runbook is how we give it (Stage 1
plan, Section 11). It is rehearsed on 1 and 8 March; the 8 March rehearsal
is also the date by which forced replacements are due.

## Who

| Role | Name | Phone |
|---|---|---|
| On call, 14 and 15 March | Engineer A | _fill in_ |
| On call, 14 and 15 March | Engineer B | _fill in_ |

| Design partner (tenant) | Contact | Phone | E-mail |
|---|---|---|---|
| _tenant_ | _name_ | _phone_ | _address_ |

Every tenant in `targets.csv` must have a row here before 1 March.

## The target list

`s3://selfcheck-sweep-prod-<account>/targets.csv`, one name per line:

    tenant,host
    acme,api.acme.example
    acme,www.acme.example

Names the address guard refuses are skipped and listed in the summary. A
name may appear for several tenants. Upload a new list with
`aws s3 cp targets.csv s3://<bucket>/targets.csv`; the bucket keeps every
version.

## The runs

| When (UTC) | Kind | How |
|---|---|---|
| 1 March, 09:00 | `rehearsal-1` | schedule |
| 8 March, 09:00 | `rehearsal-2` | schedule |
| 15 March, 00:30 | `deadline` | schedule, half an hour after enforcement begins |
| any time | `manual` (or a name you choose) | `scripts/sweep.sh [kind]` |

Each run writes `runs/<kind>-<time>/` (`rows.json`, `summary.json`,
`report.csv`) and then `runs/latest/`, which the next run compares with.
A run of 2,000 names takes under 9 minutes in the worst case (8 seconds per
check, 32 at a time) and about 1.5 minutes typically.

The alarm `selfcheck-prod-sweep-worsened` fires when a run finds a name
that got worse since the previous run; `selfcheck-prod-sweep-failed` when a
run did not finish.

## Reading the summary

    aws s3 cp s3://<bucket>/runs/latest/summary.json -

| Field | Meaning |
|---|---|
| `targets` | names checked |
| `by_verdict` | counts by verdict; `no-result` means the name did not resolve or no handshake completed |
| `by_tenant` | the same, per tenant |
| `changed` | names whose verdict differs from the previous run |
| `worsened` | names whose verdict got worse, with previous and current verdict: **read this first** |
| `skipped` | rows of the target list that could not be checked |

`report.csv` is the per-tenant report: one row per name with verdict,
previous verdict, post-quantum result, problem and time.

## What to do

| Finding | Action | Within |
|---|---|---|
| A name newly `fail` | Phone the tenant's contact. Send the served chain (`/check?host=` on the public site) and the evidence record of its change. Usual causes: the renewal ran under the old configuration (an ACME client's own renewal file, or ARI renewing early), or a second front end serves the old certificate. | 30 minutes |
| A name newly `pass-with-warning` or `at-risk` | E-mail the contact: the server sends an extra or a missing intermediate. Not urgent for Chrome today, but fix before the next renewal. | same day |
| A name newly `no-result` | Check it from the public site and by hand; if it is down for everyone it is not ours to fix, but tell the contact. | 1 hour |
| A name `fail` that was `fail` before | It was never fixed: find its finding in the tenant's scan and its change, and phone. | 30 minutes |
| The run failed | Read its log stream (`/selfcheck/prod`, prefix `sweep`), fix, and start it again with `scripts/sweep.sh deadline-rerun`. | at once |

After a fix is deployed, run `scripts/sweep.sh manual` again; the summary
should show the name as changed and not worsened.

## Status page

A static page for design partners, updated by hand from the summary after
each run: for each tenant, how many of their names pass, and the time of the
run. Do not publish names, only counts, unless the tenant asks. Template:

    Status at <run time, UTC>: <run kind>
    <tenant>: <n> of <m> names pass. <k> need action; we have contacted you.

## Rehearsal checklist (1 and 8 March)

- [ ] The run started from its schedule and finished; the summary arrived.
- [ ] Every tenant in the target list is in the contacts table.
- [ ] Each on-call engineer can read the summary and the CSV.
- [ ] The phone list was tested: call each contact to confirm the number.
- [ ] Any worsened name was handled as above, and the time taken recorded.
- [ ] (8 March) every forced replacement is done; names still failing are
      listed with an owner.
