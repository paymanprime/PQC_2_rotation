"""Schedule, capacity and infrastructure-cost model for the build plan.

Every input below is a planning assumption. The script prints the figures quoted
in the report; re-run it after changing any estimate.
"""
import math, random, json, os
from datetime import date, timedelta

START = date(2026, 12, 10)                      # Thursday 10 December 2026
END = date(2027, 12, 31)
DAYS = (END - START).days + 1

# --------------------------------------------------------------------------- calendar
OFF = {date(2026, 12, 24), date(2026, 12, 25), date(2026, 12, 31), date(2027, 1, 1),
       date(2027, 1, 18), date(2027, 2, 15), date(2027, 5, 31)}
HALF = {date(2026, 12, 21), date(2026, 12, 22), date(2026, 12, 23),
        date(2026, 12, 28), date(2026, 12, 29), date(2026, 12, 30)}
V1_DATE, V15_DATE = date(2027, 2, 5), date(2027, 3, 19)

FOCUS_SCALE = 1.0
EST_SCALE = 1.0

def focus(d):
    """Share of a working day that goes to planned engineering (rest: support, reviews, calls)."""
    if d <= V1_DATE: return 0.80 * FOCUS_SCALE
    if d <= V15_DATE: return 0.70 * FOCUS_SCALE
    return 0.65 * FOCUS_SCALE

P_START = date(2027, 1, 11)

def capacity(d, who):
    if who == "P":                              # contract platform engineer (option)
        if d < P_START or d.weekday() >= 5 or d in OFF: return 0.0
        return 0.55 if d < P_START + timedelta(14) else 0.75
    if who == "X":                              # external party: one unit per working day
        return 0.0 if d.weekday() >= 5 or d in OFF else 1.0
    if d.weekday() >= 5 or d in OFF: return 0.0
    c = 0.6 if d in HALF else 1.0
    if who == "A" and date(2027, 3, 8) <= d <= date(2027, 3, 16):
        c *= 0.6                                # deadline-day week: A also runs customer re-probes
    return c * focus(d)

CUM = {}
def rebuild_cum():
    for who in "ABXP":
        cum, acc = [0.0], 0.0
        for i in range(DAYS):
            acc += capacity(START + timedelta(i), who); cum.append(acc)
        CUM[who] = cum
rebuild_cum()

def finish_time(who, t0, effort):
    """Continuous time (days since START) when `effort` units are done, starting at t0."""
    cum = CUM[who]
    i = int(t0); frac = t0 - i
    base = cum[i] + (cum[i + 1] - cum[i]) * frac
    target = base + effort
    j = i
    while j < DAYS and cum[j + 1] < target: j += 1
    if j >= DAYS: return float(DAYS)
    day_cap = cum[j + 1] - cum[j]
    return j + (target - cum[j]) / day_cap if day_cap > 0 else float(j + 1)

def to_date(t):  # end of the working day on which work completes
    return START + timedelta(days=math.ceil(t) - 1 if t > 0 else 0)

# --------------------------------------------------------------------------- work breakdown
# id, owner, stage, name, optimistic, likely, pessimistic (person-days of focused work), deps
WBS_DEC5 = [
 ("S0.1","B",0,"Monorepo, Go 1.27 toolchain, CI with tests, vet, vulnerability scan, SBOM",1,2,3,[]),
 ("S0.2","B",0,"AWS organisation, five accounts, SSO, guardrails, Terraform state",2,3,5,[]),
 ("S0.3","B",0,"Service skeleton, Postgres, job queue, ECS deploy to staging and production",3,4,6,["S0.1","S0.2"]),
 ("S0.4","A",0,"Probe library: offers, chain capture, browser-style path building, byte counter",3,4,6,[]),
 ("S0.5","A",0,"Self-check service with address guard, rate limits, result page",2,3,4,["S0.4","S0.3"]),
 ("S1.1","B",1,"GitHub App: registration, webhooks, installation lifecycle, token broker",3,4,6,["S0.3"]),
 ("S1.2","B",1,"Sandboxed repository fetcher with redaction",2,3,5,["S1.1"]),
 ("S1.3","B",1,"Data model, tenant isolation, finding store, first dashboard",3,5,7,["S0.3"]),
 ("S1.4","A",1,"Collectors v1: six ACME clients, ACM and listener Terraform, nginx groups",5,7,10,["S0.4"]),
 ("S1.5","B",1,"AWS connector: cross-account role, ACM, ELB and CloudFront inventory",2,3,5,["S1.3"]),
 ("S1.6","A",1,"Templates v1: ACME key type, ACM replacement certificate, ALB policy",3,5,8,["S1.4"]),
 ("S1.7","A",1,"Verifier-lite: step-ca ACME lab, V1, V7, V8",5,7,10,["S0.4"]),
 ("S1.8","B",1,"Pull-request bot, signed commits, check runs, diff-scope check",2,3,5,["S1.1","S1.3"]),
 ("S1.9","B",1,"Sign-in and billing",2,3,4,["S1.3"]),
 ("S1.10","A",1,"Deadline engine: last safe renewal date per certificate, alerts",2,3,4,["S1.4"]),
 ("S2.1","A",2,"Lab platform: worker image, gVisor, pinned peer images",5,8,12,["S1.7"]),
 ("S2.2","A",2,"Matrix runner, result schema, bytes, round trips, retry detection",4,6,9,["S2.1"]),
 ("S2.3","A",2,"Downgrade intermediary for TLS and SSH (V4)",3,5,8,["S2.2"]),
 ("S2.4","A",2,"Properties V2, V3, V5, V6",3,5,8,["S2.2"]),
 ("S2.5","B",2,"Server stack images and apply-candidate adapters",5,7,10,["S2.1"]),
 ("S2.6","B",2,"Load-balancer policy twin in the lab account",3,4,6,["S2.2","S1.5"]),
 ("S2.7","A",2,"TLS key-exchange templates for seven stacks",3,5,7,["S2.4"]),
 ("S2.8","B",2,"SSH collectors and key-exchange templates",3,4,6,["S2.5"]),
 ("S2.9","B",2,"Model gateway, redaction, planner v1, evaluation suite v1",5,7,10,["S1.2"]),
 ("S2.10","A",2,"Accuracy corpus v1 and metrics in CI",4,5,8,["S1.4"]),
 ("S2.11","B",2,"Triage engine v1 and board",3,4,6,["S1.3","S1.10"]),
 ("S3.1","A",3,"SSH host-key rotation in three stages; host certificates option",4,6,9,["S2.8","S2.4"]),
 ("S3.2","B",3,"Deploy-key inventory and replacement",2,3,5,["S2.8"]),
 ("S3.3","A",3,"Canary controller: sequential test, stratification, fallback",3,5,7,["S2.4"]),
 ("S3.4","B",3,"Customer-side runner v0: binary, image, chart, signed releases",4,6,9,["S1.3"]),
 ("S3.5","B",3,"Log taps: nginx, load-balancer connection logs, sshd",4,6,9,["S3.4","S3.3"]),
 ("S3.6","A",3,"Token collectors and key-rotation templates",4,6,9,["S2.11"]),
 ("S3.7","A",3,"Deadline-day tooling: mass re-probe and aggregate report",1,2,3,["S1.10"]),
 ("S3.8","B",3,"Rollback rehearsal automation",2,3,4,["S2.4"]),
 ("S3.9","B",3,"Hardening before the penetration test",2,3,5,["S3.4"]),
 ("S4.1","A",4,"Internal PKI collectors",3,5,8,["S3.1","S3.3","S3.6"]),
 ("S4.2","A",4,"New root or issuer playbook with trust-bundle distribution",6,9,14,["S4.1"]),
 ("S4.3","A",4,"ML-DSA in probes and lab",2,3,5,["S4.1"]),
 ("S4.4","B",4,"Evidence export: hash chain, signed bundles, CBOM",4,6,9,["S3.5","S3.2"]),
 ("S4.5","B",4,"SOC 2 controls in code and process",5,8,12,["S3.9"]),
 ("S4.6","B",4,"Penetration-test fixes",2,4,8,["S3.9"]),
 ("S4.7","B",4,"GitLab support",6,8,12,["S4.4"]),
 ("S4.8","A",4,"New-certificate-format readiness; ML-DSA token template",3,5,8,["S4.3"]),
 ("S4.9","B",4,"Single sign-on for the top tier",2,3,5,["S4.5"]),
 ("X4.1","X",4,"Auditor fieldwork and report (external)",10,15,25,["S4.5"]),
]

MILESTONES_DEC5 = [  # id, name, target date, dependencies
 ("M0", "Self-check public", date(2026, 12, 18), ["S0.5"]),
 ("M1", "First verified change merged at a design partner", date(2027, 1, 8), ["S1.6", "S1.7", "S1.8", "S1.5"]),
 ("M1b", "Deadline queue live for every customer", date(2027, 1, 15), ["S1.10", "S1.9", "S1.2"]),
 ("M2", "Version 1: verified TLS and SSH key exchange", date(2027, 2, 5),
  ["S2.3", "S2.4", "S2.6", "S2.7", "S2.8", "S2.9", "S2.10", "S2.11"]),
 ("M3", "Deadline-day tooling ready", date(2027, 3, 12), ["S3.7"]),
 ("M4", "Version 1.5: keys, tokens and canary", date(2027, 3, 19), ["S3.1", "S3.2", "S3.3", "S3.5", "S3.6", "S3.8"]),
 ("M5", "Version 2: internal PKI, evidence, GitLab", date(2027, 6, 4), ["S4.2", "S4.4", "S4.7", "S4.8", "S4.3"]),
 ("M6", "SOC 2 Type I report", date(2027, 5, 28), ["X4.1"]),
]


# Re-planned scope. Order within each owner is the priority order an idle engineer follows.
WBS_RE = [
 # ---- engineer A (cryptography and verification lead), in priority order
 ("S0.4","A",0,"Probe library v0: offers, negotiated group, served chain, root-store path building",2,2.5,4,[]),
 ("S0.5","A",0,"Self-check service: address guard, rate limits, result page",1,1.5,2.5,["S0.4"]),
 ("S1.4","A",1,"Collectors v1: six ACME clients",3,4,6,["S0.4"]),
 ("S1.6","A",1,"Templates v1: ACME key type for six clients",1.5,2,3,["S1.4"]),
 ("S1.7","A",1,"Verifier-lite: V1, V7, V8 for certificate and ACME changes",3,4,6,["S0.4","S1.7a"]),
 ("S3.7","A",2,"Deadline-day tooling: mass re-probe and aggregate report",1,2,3,["S1.10"]),
 ("S2.1a","A",2,"Lab hosts: worker image, gVisor runtime, image pipeline, isolated network",2,3,5,["S0.2"]),
 ("S2.1","A",2,"Pinned peer images with verified library builds",2,3,5,["S1.7","S2.1a"]),
 ("S2.5","A",2,"nginx and OpenSSH server images and apply-candidate adapters",3,4,6,["S2.1"]),
 ("S2.2","A",2,"Matrix runner; V2, V3, V5, V6; bytes, round trips, retry detection",5,7,10,["S2.1"]),
 ("S2.7","A",2,"TLS templates: nginx (tiered syntax), ALB, Go",2,3,5,["S2.2","S2.5"]),
 ("S3.3","A",3,"Canary controller: sequential test, stratification, fallback",3,5,7,["S2.2"]),
 ("S3.1","A",3,"SSH host-key rotation in three stages; host certificates option",4,6,9,["S2.8"]),
 ("S3.6","A",3,"Token collectors and key-rotation templates",4,6,9,["S1.3"]),
 ("S2.3","A",3,"Downgrade and fallback tests for TLS and SSH (V4)",3,4,6,["S2.2"]),
 ("S2.7b","A",3,"Templates for HAProxy, Apache, Envoy, Caddy, Google Cloud",2,4,6,["S2.2","S2.5b"]),
 ("S4.1","A",4,"Internal PKI collectors",3,5,8,["S3.1","S3.3","S3.6"]),
 ("S4.3","A",4,"ML-DSA in probes and lab (Go 1.27, OpenSSL 3.5 peers)",2,3,5,["S4.1"]),
 ("S4.2","A",4,"New root or issuer playbook with trust-bundle distribution",6,9,14,["S4.1"]),
 ("S4.8","A",4,"New-certificate-format readiness; ML-DSA token template",3,5,8,["S4.3"]),
 # ---- engineer B (platform and agents), in priority order
 ("S0.1","B",0,"Monorepo, Go 1.27 toolchain, CI with tests, vet, vulnerability scan, SBOM",1,1.5,2,[]),
 ("S0.2","B",0,"Three AWS accounts (production, staging, lab), SSO, Terraform state",1,1.5,2.5,[]),
 ("S0.3","B",0,"Minimal deploy path: image build, one ECS service, PQ load-balancer policy, P-384 certificate",1.5,2,3.5,["S0.1","S0.2"]),
 ("S0.6","B",0,"Deploy the self-check to production",0.3,0.5,1,["S0.5","S0.3"]),
 ("S1.4b","B",1,"Collectors v1: ACM certificate and listener in Terraform, CloudFormation and the AWS API",1.5,2,3,["S0.4"]),
 ("S1.7a","B",1,"Certificate lab: step-ca with P-256 and P-384 hierarchies, ACME client containers",1.5,2,3,["S0.1"]),
 ("S1.6b","B",1,"Templates v1: ACM replacement certificate and ALB policy",1,1.5,3,["S1.4b"]),
 ("S1.11","B",1,"Command-line tool for design partners: scan, fix, verify, evidence bundle",2,3,5,["S0.1"]),
 ("S1.10","B",1,"Deadline engine: last safe renewal per certificate, e-mail alerts",1.5,2,3,["S0.4"]),
 ("S1.1","B",1,"GitHub App: registration, webhooks, installation lifecycle, token broker",3,4,6,["S0.3"]),
 ("S1.3","B",2,"Data model, tenant isolation, findings, board with deadline and risk queues",3,5,7,["S0.3"]),
 ("S1.2","B",2,"Sandboxed repository fetcher with redaction",2,3,5,["S1.1"]),
 ("S1.8","B",2,"Pull-request bot, signed commits, check runs, diff-scope check",2,3,5,["S1.1","S1.3"]),
 ("S1.5","B",2,"AWS connector: cross-account role, ACM, ELB and CloudFront inventory",2,3,5,["S1.3"]),
 ("S2.10","B",2,"Accuracy corpus v1 (20 repositories, labels reviewed by A) and metrics in CI",2,3,5,["S1.4"]),
 ("S2.8","B",2,"SSH collectors and key-exchange templates",3,4,6,["S2.5"]),
 ("S2.6","B",2,"Load-balancer policy twin in the lab account",2,3,5,["S2.2","S1.5"]),
 ("S3.10","B",3,"CBOM export v0 (CycloneDX)",1,1.5,3,["S1.3"]),
 ("S3.4","B",3,"Customer-side runner v0: binary, image, chart, signed releases",4,6,9,["S1.3"]),
 ("S3.2","B",3,"Deploy-key inventory and replacement",2,3,5,["S2.8"]),
 ("S3.5","B",3,"Log taps: nginx, load-balancer connection logs, sshd",4,6,9,["S3.4","S3.3"]),
 ("S2.5b","B",3,"HAProxy, Apache, Envoy, Caddy server images",2,3,5,["S2.5"]),
 ("S3.8","B",3,"Rollback rehearsal automation",2,3,4,["S2.2"]),
 ("S3.9","B",3,"Hardening before the penetration test",2,3,5,["S3.4"]),
 ("S4.5","B",4,"SOC 2 controls in code (engineering share)",3,5,8,["S3.9"]),
 ("S2.9","B",4,"Model gateway, redaction, planner v1 for the long tail, evaluation suite",5,7,10,["S1.2"]),
 ("S4.6","B",4,"Penetration-test fixes",2,4,8,["S3.9"]),
 ("S4.4","B",4,"Evidence export: hash chain, signed bundles, CBOM elements",4,6,9,["S3.5","S3.2","S3.10"]),
 # ---- external
 ("X4.1","X",4,"Auditor fieldwork and report (external)",10,15,25,["S4.5"]),
]
MILESTONES_RE = [   # numbered in calendar order, as in the report
 ("M1", "Self-check public", date(2026, 12, 22), ["S0.6"]),
 ("M2", "First verified change merged at a design partner (command-line tool)", date(2027, 1, 15), ["S1.6", "S1.6b", "S1.7", "S1.11"]),
 ("M3", "Deadline-day tooling ready", date(2027, 1, 29), ["S3.7"]),
 ("M4", "App beta: GitHub App, board, certificate and policy pull requests", date(2027, 2, 26), ["S1.8", "S1.2", "S1.5", "S1.10"]),
 ("M5", "Version 1: verified TLS and SSH key exchange", date(2027, 3, 26), ["S2.2", "S2.6", "S2.7", "S2.8", "S2.10"]),
 ("M6", "Version 1.5: keys, tokens, canary, runner", date(2027, 5, 28), ["S3.1", "S3.2", "S3.3", "S3.5", "S3.6", "S2.3", "S2.7b", "S2.5b", "S3.8"]),
 ("M7", "SOC 2 Type I report", date(2027, 6, 30), ["X4.1"]),
 ("M8", "Version 2: internal PKI, evidence, planner", date(2027, 7, 16), ["S4.2", "S4.4", "S4.8", "S4.3", "S2.9"]),
]
# Option: a contract platform engineer (P) from 11 January takes these packages from B
TO_P = ["S1.5", "S2.6", "S3.4", "S3.5", "S3.9", "S4.5", "S4.6", "S2.5b", "S3.10", "S3.8", "S2.10", "S2.8", "S3.2"]
WBS_P = [(w[0], "P" if w[0] in TO_P else w[1]) + w[2:] for w in WBS_RE]

def set_wbs(wbs, ms):
    global WBS, IDS, W, MILESTONES
    WBS, MILESTONES = wbs, ms
    IDS = [w[0] for w in WBS]; W = {w[0]: w for w in WBS}
set_wbs(WBS_DEC5, MILESTONES_DEC5)

def tri(o, m, p):
    return random.triangular(o, p, m)

def simulate(durs):
    """Event-driven list scheduling. An idle engineer takes the first task in WBS order
    whose dependencies are finished; external work starts as soon as its inputs exist."""
    done, started = {}, {}
    pending = {w: [i for i in IDS if W[i][1] == w] for w in "ABP"}
    ext = [i for i in IDS if W[i][1] == "X"]
    running = {}                                   # who -> (task, finish)
    flying = {}                                    # external task -> finish
    t = 0.0
    while True:
        # start external tasks whose inputs are done
        for e in ext:
            if e not in started and all(d in done and done[d] <= t for d in W[e][7]):
                started[e] = t; flying[e] = finish_time("X", t, durs[e])
        for who in "ABP":
            if who in running: continue
            for tid in pending[who]:
                if all(d in done and done[d] <= t for d in W[tid][7]):
                    started[tid] = t; running[who] = (tid, finish_time(who, t, durs[tid]))
                    pending[who].remove(tid); break
        events = [f for _, f in running.values()] + list(flying.values())
        if not events:
            if pending["A"] or pending["B"] or pending["P"] or any(e not in done for e in ext):
                raise RuntimeError("deadlock: " + str(pending))
            return started, done
        t = min(events)
        for who in list(running):
            tid, f = running[who]
            if f <= t: done[tid] = f; del running[who]
        for e in list(flying):
            if flying[e] <= t: done[e] = flying[e]; del flying[e]

def ms_times(done):
    return {m: max(done[d] for d in deps) for m, _, _, deps in MILESTONES}

def run_variant(seed=2027, n=6000):
    mean = {i: (W[i][4] + 4 * W[i][5] + W[i][6]) / 6 for i in IDS}
    st, fin = simulate(mean)
    plan = {}
    for i in IDS:
        d0 = START + timedelta(days=int(st[i]))
        while capacity(d0, W[i][1]) == 0: d0 += timedelta(1)
        plan[i] = (d0, to_date(fin[i]))
    ms_plan = {m: to_date(t) for m, t in ms_times(fin).items()}
    random.seed(seed)
    samples = {m[0]: [] for m in MILESTONES}
    for _ in range(n):
        durs = {i: EST_SCALE * tri(W[i][4], W[i][5], W[i][6]) for i in IDS}
        _, d = simulate(durs)
        for m, t in ms_times(d).items(): samples[m].append(t)
    mc = {}
    for m, name, target, _ in MILESTONES:
        xs = samples[m]; tgt = (target - START).days + 1
        mc[m] = dict(name=name, target=str(target), plan=str(ms_plan[m]),
                     p20=str(to_date(q(xs, .2))), p50=str(to_date(q(xs, .5))), p80=str(to_date(q(xs, .8))),
                     p_on_time=round(sum(1 for x in xs if x <= tgt) / n, 2),
                     p20d=(to_date(q(xs, .2)) - START).days, p50d=(to_date(q(xs, .5)) - START).days,
                     p80d=(to_date(q(xs, .8)) - START).days, tgtd=(target - START).days)
    return mean, plan, ms_plan, mc

def q(xs, p):
    xs = sorted(xs); return xs[min(len(xs) - 1, int(p * len(xs)))]

variants = {}
set_wbs(WBS_DEC5, MILESTONES_DEC5); variants["dec5"] = run_variant()
set_wbs(WBS_P, MILESTONES_RE);     variants["replan_p"] = run_variant()
set_wbs(WBS_RE, MILESTONES_RE);    variants["replan"] = run_variant()
mean, plan, ms_plan, mc = variants["replan"]

# sensitivity of the plan of record
sens = {}
FOCUS_SCALE = 0.9; rebuild_cum(); sens["focus_minus_10"] = run_variant(n=3000)[3]
FOCUS_SCALE = 1.0; rebuild_cum(); EST_SCALE = 1.2; sens["estimates_plus_20"] = run_variant(n=3000)[3]
EST_SCALE = 1.0
set_wbs(WBS_P, MILESTONES_RE); EST_SCALE = 1.2; sens["contractor_estimates_plus_20"] = run_variant(n=3000)[3]
EST_SCALE = 1.0; set_wbs(WBS_RE, MILESTONES_RE)

STREAMS = [
 ("Self-check and probes", ["S0.4", "S0.5", "S0.6", "S3.7"]),
 ("Platform and deployment", ["S0.1", "S0.2", "S0.3"]),
 ("Certificate wedge and CLI", ["S1.4", "S1.4b", "S1.6", "S1.6b", "S1.7a", "S1.7", "S1.11", "S1.10"]),
 ("App: GitHub, board, PR bot", ["S1.1", "S1.3", "S1.2", "S1.8", "S1.5"]),
 ("Lab and verifier", ["S2.1a", "S2.1", "S2.5", "S2.2", "S2.6", "S2.10"]),
 ("Key-exchange templates", ["S2.7", "S2.8", "S2.7b", "S2.5b", "S2.3"]),
 ("SSH keys and tokens", ["S3.1", "S3.2", "S3.6"]),
 ("Canary, runner, log taps", ["S3.3", "S3.4", "S3.5", "S3.8"]),
 ("Internal PKI and ML-DSA", ["S4.1", "S4.3", "S4.2", "S4.8"]),
 ("Evidence and CBOM", ["S3.10", "S4.4"]),
 ("Planner agent", ["S2.9"]),
 ("Assurance and SOC 2", ["S3.9", "S4.5", "S4.6", "X4.1"]),
]
streams = [(n, min(plan[i][0] for i in ids), max(plan[i][1] for i in ids)) for n, ids in STREAMS]

# --------------------------------------------------------------------------- effort and capacity by stage
def cap_between(who, a, b):
    return sum(capacity(a + timedelta(i), who) for i in range((b - a).days + 1))
stages = [(0, date(2026, 12, 10), date(2026, 12, 18)), (1, date(2026, 12, 21), date(2027, 1, 15)),
          (2, date(2027, 1, 4), date(2027, 3, 5)), (3, date(2027, 3, 8), date(2027, 4, 30)),
          (4, date(2027, 5, 3), date(2027, 7, 30))]
effort = {}
for s, a, b in stages:
    for who in "AB":
        e = sum(mean[i] for i in IDS if W[i][2] == s and W[i][1] == who)
        effort[(s, who)] = round(e, 1)
tot = {who: round(sum(mean[i] for i in IDS if W[i][1] == who), 1) for who in "AB"}
dec5_total = round(sum((w[4] + 4 * w[5] + w[6]) / 6 for w in WBS_DEC5 if w[1] in "AB"), 1)
replan_total = round(sum((w[4] + 4 * w[5] + w[6]) / 6 for w in WBS_RE if w[1] in "AB"), 1)
cap_total = {who: round(cap_between(who, START, date(2027, 6, 4)), 1) for who in "ABP"}
cap_to_jul30 = {who: round(cap_between(who, START, date(2027, 7, 30)), 1) for who in "ABP"}

# --------------------------------------------------------------------------- infrastructure cost (assumptions)
H = 730  # hours per month
FARGATE_VCPU_H, FARGATE_GB_H = 0.04048, 0.004445   # list prices to confirm
def fargate(vcpu, gb, n): return n * H * (vcpu * FARGATE_VCPU_H + gb * FARGATE_GB_H)
def month_cost(stage):
    c = {}
    c["Control-plane services (ECS on Fargate)"] = fargate(0.5, 1, 2) + fargate(0.25, 0.5, 2) + fargate(1, 2, {0: 1, 1: 2, 2: 2, 3: 3, 4: 4}[stage]) \
        + (fargate(0.5, 1, 2) if stage >= 1 else 0)                                      # staging copy
    c["PostgreSQL (prod and staging)"] = {0: 90, 1: 90, 2: 160, 3: 330, 4: 330}[stage]
    c["Lab workers (EC2, gVisor)"] = {0: 0, 1: 0.36 * 160, 2: 0.36 * 2 * 300, 3: 0.36 * 3 * 360, 4: 0.36 * 4 * 400}[stage]
    c["Load balancers, NAT, network"] = 2 * 22 + {0: 35, 1: 70, 2: 70, 3: 105, 4: 105}[stage]
    c["Load-balancer policy twins"] = {0: 0, 1: 0, 2: 15, 3: 40, 4: 60}[stage]
    c["Storage, logs, keys, backups"] = {0: 40, 1: 70, 2: 120, 3: 180, 4: 250}[stage]
    c["Model calls (own evaluation suite)"] = {0: 0, 1: 50, 2: 250, 3: 300, 4: 350}[stage]
    c["SaaS: code host, errors, observability, compliance tool"] = {0: 150, 1: 250, 2: 450, 3: 650, 4: 1150}[stage]
    return {k: round(v) for k, v in c.items()}
cost = {s: month_cost(s) for s in range(5)}
cost_tot = {s: sum(v.values()) for s, v in cost.items()}

# --------------------------------------------------------------------------- calendar facts
facts = {str(d): d.strftime("%a %d %b %Y") for d in [START, date(2026, 12, 14), date(2026, 12, 18), date(2027, 1, 4),
         date(2027, 1, 8), date(2027, 1, 13), date(2027, 1, 14), date(2027, 1, 15), date(2027, 2, 5), date(2027, 3, 5),
         date(2027, 3, 12), date(2027, 3, 15), date(2027, 3, 19), date(2027, 4, 29), date(2027, 5, 28), date(2027, 6, 3), date(2027, 6, 4)]}
days_to = {k: (d - START).days for k, d in {"14 Jan": date(2027, 1, 14), "15 Mar": date(2027, 3, 15), "29 Apr": date(2027, 4, 29)}.items()}

out = dict(sens=sens, streams=[(n, str(a), str(b), (a - START).days, (b - START).days + 1) for n, a, b in streams], variants={k: v[3] for k, v in variants.items()}, dec5_total=dec5_total, replan_total=replan_total, cap_to_jul30=cap_to_jul30, plan={i: [str(a), str(b)] for i, (a, b) in plan.items()}, milestones_plan={k: str(v) for k, v in ms_plan.items()},
           mc=mc, effort={f"S{s}{w}": v for (s, w), v in effort.items()}, effort_total=tot, capacity_total=cap_total,
           cost=cost, cost_total=cost_tot, facts=facts, days_to=days_to)
json.dump(out, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "schedule_output.json"), "w"), indent=1)

if __name__ == "__main__":
    print("== calendar", json.dumps(facts, indent=0)); print("days to", days_to)
    print("== plan (PERT means)")
    for i in IDS: print(f"{i:6s} {W[i][1]} {plan[i][0]} -> {plan[i][1]}  mean {mean[i]:.1f}  {W[i][3][:60]}")
    for k, v in variants.items():
        print("== milestones,", k)
        for m, r in v[3].items(): print(f"  {m:3s} target {r['target']}  plan {r['plan']}  P20 {r['p20']}  P50 {r['p50']}  P80 {r['p80']}  on time {r['p_on_time']}")
    for k, v in sens.items():
        print("== sensitivity,", k, {m: (r["p50"], r["p80"], r["p_on_time"]) for m, r in v.items()})
    print("== streams"); [print(x) for x in streams]
    print("dec5 total", dec5_total, "replan total", replan_total, "cap to 4 Jun", cap_total, "cap to 30 Jul", cap_to_jul30)
    print("== effort by stage", effort, "total", tot, "capacity to 4 Jun", cap_total)
    for s, a, b in stages:
        print(f"stage {s}: {a}..{b}  capA {cap_between('A', a, b):.1f} capB {cap_between('B', a, b):.1f}  planned A {effort[(s,'A')]} B {effort[(s,'B')]}")
    print("== monthly cost by stage", json.dumps(cost, indent=1)); print(cost_tot)
