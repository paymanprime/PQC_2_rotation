"""Stage 5 schedule: after Gate 3 (3 June 2027) to the SOC 2 Type II report.

A separate model from the build plan's (which ends on 31 December 2027 and
has no fourth person). Same method: each package's focused effort is drawn
from a triangular distribution (optimistic, likely, pessimistic), each
person works their packages in priority order, starting the highest-priority
package whose dependencies are done, and a day's capacity is the share of it
that goes to planned engineering. Every input is a planning assumption.

usage: python3 stage5_schedule.py [runs]   -> prints figures, writes stage5_schedule.json
"""
import bisect, json, math, os, random, sys
from datetime import date, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
START, END = date(2027, 6, 1), date(2028, 6, 30)
DAYS = (END - START).days + 1
N = int(sys.argv[1]) if len(sys.argv) > 1 else 4000

# ---------------------------------------------------------------- calendar
OFF = {date(2027, 7, 5), date(2027, 9, 6), date(2027, 11, 25), date(2027, 11, 26), date(2027, 12, 24),
       date(2027, 12, 31), date(2028, 1, 17), date(2028, 2, 21), date(2028, 5, 29)}
HALF = {date(2027, 12, 27), date(2027, 12, 28), date(2027, 12, 29), date(2027, 12, 30)}
C_START = date(2027, 7, 6)          # the fourth person (engineer C): base case, hire in month 7
A_FREE = date(2027, 7, 6)           # A finishes the Stage 4 tail (S4.8, M5 follow-ups)
OBS_FROM, OBS_TO = date(2027, 7, 1), date(2027, 12, 31)
FIELDWORK_FROM = date(2028, 1, 3)


def working(d):
    return d.weekday() < 5 and d not in OFF


def make_capacity(c_start=C_START, focus=0.60, c_focus=0.65, hire=True, auditor_from=FIELDWORK_FROM):
    def cap(d, who):
        if not working(d):
            return 0.0
        h = 0.6 if d in HALF else 1.0
        if who == "X":
            return 1.0 if d >= auditor_from else 0.0
        if who == "A":
            return h * focus if d >= A_FREE else 0.0
        if who == "B":
            # June: Gate 3, hiring, the Type I close-out; half of B's focus.
            return h * (focus * 0.5 if d < date(2027, 7, 1) else focus)
        if who == "C":
            if not hire or d < c_start:
                return 0.0
            wk = (d - c_start).days // 7
            ramp = 0.30 if wk < 2 else 0.50 if wk < 6 else c_focus
            return h * ramp
        raise ValueError(who)
    return cap


def cumulative(cap):
    cum = {}
    for who in "ABCX":
        acc, arr = 0.0, [0.0]
        for i in range(DAYS):
            acc += cap(START + timedelta(i), who)
            arr.append(acc)
        cum[who] = arr
    return cum


def finish(cum, who, t0, effort):
    arr = cum[who]
    i = min(int(t0), DAYS - 1)
    base = arr[i] + (arr[i + 1] - arr[i]) * (t0 - i)
    target = base + effort
    k = bisect.bisect_left(arr, target, i + 1)   # first k > i with arr[k] >= target
    if k > DAYS:
        return float(DAYS)
    j = k - 1
    day = arr[j + 1] - arr[j]
    return j + (target - arr[j]) / day if day > 0 else float(j + 1)


def tday(d):
    return float((d - START).days)


def to_date(t):
    return START + timedelta(days=max(0, math.ceil(t) - 1))


# ---------------------------------------------------------------- packages
# id, owner, name, o, m, p (focused person-days), deps, earliest start
WBS = [
    # B, in priority order
    ("S5.10", "B", "Type II operating tests, weekly, before observation starts", 3, 4, 6, [], date(2027, 6, 1)),
    ("S5.2a", "B", "GitLab client, fake GitLab, change flow", 5, 7, 10, [], date(2027, 6, 1)),
    ("S5.1", "B", "Hire handover: runbooks, pairing, on-call shadowing", 2, 3, 5, [], C_START),
    ("S5.2b", "B", "GitLab onboarding: tokens, webhooks, discovery, self-managed, CE acceptance", 4, 6, 9, ["S5.2a"], date(2027, 6, 1)),
    ("S5.6", "B", "EU region: second deployment, forwarding, residency checks", 8, 12, 18, ["S5.2b"], None),
    # A
    ("S5.4", "A", "Verifier as a CI check: judge, SARIF, Code Quality, action, component", 6, 8, 12, [], A_FREE),
    ("S5.7", "A", "MicroVM lab: Firecracker jobs, guest image, cut-over from gVisor", 8, 11, 16, ["S5.4"], A_FREE),
    ("S5.8", "A", "MTC readiness: inventory, proofs, interop with a test log", 2, 3, 5, ["S5.7"], A_FREE),
    # C
    ("S5.3", "C", "Single sign-on: OIDC, enforcement, SAML through a library", 5, 8, 12, ["S5.1"], C_START),
    ("S5.5", "C", "Google Cloud connector: SSL policies, KMS, CA Service", 6, 9, 14, ["S5.1"], None),
    ("S5.9", "C", "Release re-signing: DSSE dual signatures, verifier matrix, roll-out", 8, 12, 18, ["S5.3"], C_START),
    # auditor
    ("X5.1", "X", "Type II fieldwork and report (external)", 10, 15, 25, ["S5.10"], FIELDWORK_FROM),
]
COND = {"S5.5", "S5.6"}             # built only when a signed customer needs them
MILESTONES = [
    ("M9", "Version 2.1: GitLab, single sign-on, CI check", date(2027, 10, 1), ["S5.2a", "S5.2b", "S5.3", "S5.4"]),
    ("M10", "Google Cloud and EU region (conditional)", date(2027, 12, 3), ["S5.5", "S5.6"]),
    ("M11", "Version 3: microVM lab, re-signing, MTC readiness", date(2027, 12, 17), ["S5.7", "S5.9", "S5.8"]),
    ("M12", "SOC 2 Type II report", date(2028, 2, 28), ["X5.1"]),
]


def tri(rng, o, m, p):
    return rng.triangular(o, p, m)


def schedule(wbs, cum, durations, triggers):
    """List scheduling. Returns {id: (start_t, end_t)}."""
    tasks = {w[0]: w for w in wbs if w[0] not in COND or w[0] in triggers}
    order = {w[0]: k for k, w in enumerate(wbs)}
    done, free = {}, {who: 0.0 for who in "ABCX"}
    while len(done) < len(tasks):
        best = None
        for who in "ABCX":
            mine = [t for t in tasks.values() if t[1] == who and t[0] not in done]
            if not mine:
                continue
            ready = {}
            for t in mine:
                deps = [d for d in t[6] if d in tasks]
                if any(d not in done for d in deps):
                    continue
                r = max([done[d][1] for d in deps] + [tday(t[7]) if t[7] else 0.0, tday(triggers[t[0]]) if t[0] in triggers else 0.0])
                ready[t[0]] = r
            if not ready:
                continue
            now = [i for i, r in ready.items() if r <= free[who]]
            if now:
                pick = min(now, key=order.get)
                s = free[who]
            else:
                pick = min(ready, key=lambda i: (ready[i], order[i]))
                s = ready[pick]
            if best is None or s < best[0]:
                best = (s, who, pick)
        if best is None:
            raise RuntimeError("deadlock: " + ", ".join(sorted(set(tasks) - set(done))))
        s, who, pick = best
        e = finish(cum, who, s, durations[pick])
        done[pick] = (s, e)
        free[who] = e
    return done


def milestone_dates(plan, triggers):
    out = {}
    for mid, _, _, deps in MILESTONES:
        ds = [d for d in deps if d in plan]
        if mid == "M10" and not triggers:
            continue
        out[mid] = to_date(max(plan[d][1] for d in ds)) if ds else None
    return out


def run(label, wbs=WBS, triggers=None, n=N, seed=20270603, **capkw):
    triggers = triggers or {}
    cum = cumulative(make_capacity(**capkw))
    likely = {w[0]: w[4] for w in wbs}
    plan = schedule(wbs, cum, likely, triggers)
    ms_plan = milestone_dates(plan, triggers)
    rng = random.Random(seed)
    samples = {m: [] for m in ms_plan}
    s510_by_jul1 = 0
    for _ in range(n):
        dur = {w[0]: tri(rng, w[3], w[4], w[5]) for w in wbs}
        p = schedule(wbs, cum, dur, triggers)
        for m, d in milestone_dates(p, triggers).items():
            samples[m].append(d)
        s510_by_jul1 += to_date(p["S5.10"][1]) <= date(2027, 6, 30)
    target = {m[0]: m[2] for m in MILESTONES}
    ms = {}
    for m, ds in samples.items():
        ds.sort()
        ms[m] = dict(plan=str(ms_plan[m]), p50=str(ds[len(ds) // 2]), p80=str(ds[int(len(ds) * 0.8)]),
                     p_on_time=round(sum(d <= target[m] for d in ds) / len(ds), 3), target=str(target[m]))
    owner = {w[0]: w[1] for w in wbs}

    def start_date(i, t):
        j, arr = int(t), cum[owner[i]]
        while j < DAYS and arr[j + 1] - arr[j] == 0:
            j += 1
        return START + timedelta(days=j)
    return dict(label=label, milestones=ms, p_type2_tests_by_jul1=round(s510_by_jul1 / n, 3),
                plan={k: [str(start_date(k, a)), str(to_date(b))] for k, (a, b) in plan.items()})


def scaled(wbs, ids, f):
    return [(w[0], w[1], w[2], w[3] * f, w[4] * f, w[5] * f, w[6], w[7]) if w[0] in ids else w for w in wbs]


def no_hire(wbs):
    """Conservative case: no fourth person. S5.1 disappears; SSO goes to B
    after GitLab, re-signing and Google Cloud to A after the microVM lab."""
    res = []
    for w in wbs:
        if w[0] == "S5.1":
            continue
        deps = [d for d in w[6] if d != "S5.1"]
        if w[0] == "S5.3":
            res.append((w[0], "B", w[2], w[3], w[4], w[5], ["S5.2b"], None))
        elif w[0] in ("S5.9", "S5.5"):
            res.append((w[0], "A", w[2], w[3], w[4], w[5], ["S5.7"] if w[0] == "S5.9" else deps, None))
        else:
            res.append((w[0], w[1], w[2], w[3], w[4], w[5], deps, w[7]))
    # priority: B does SSO before the EU region; A does re-signing before MTC readiness
    order = ["S5.10", "S5.2a", "S5.2b", "S5.3", "S5.6", "S5.4", "S5.7", "S5.9", "S5.5", "S5.8", "X5.1"]
    return sorted(res, key=lambda w: order.index(w[0]))


TRIG = {"S5.5": date(2027, 9, 1), "S5.6": date(2027, 9, 1)}
out = {}
out["base"] = run("Base: hire on 6 July, no conditional package triggered")
out["triggered"] = run("Google Cloud and EU region both needed from 1 September", triggers=TRIG)
out["late_hire"] = run("Hire starts 1 September", c_start=date(2027, 9, 1))
out["late_hire_triggered"] = run("Hire on 1 September, and both conditional packages from 1 September", triggers=TRIG, c_start=date(2027, 9, 1))
out["no_hire"] = run("No fourth person (conservative case)", wbs=no_hire(WBS))
out["no_hire_triggered"] = run("No fourth person, both conditional packages from 1 September", wbs=no_hire(WBS), triggers=TRIG)
out["slips"] = run("GitLab and the microVM lab take 50% longer", wbs=scaled(WBS, {"S5.2a", "S5.2b", "S5.7"}, 1.5))
out["focus_50"] = run("Support load grows: focus 0.50 for A and B, 0.55 for C", focus=0.50, c_focus=0.55)
out["auditor_feb"] = run("Auditor cannot start fieldwork until 1 February", auditor_from=date(2028, 2, 1))
out["combined"] = run("Triggered, hire on 1 September, focus 0.50, GitLab and microVM +50%", wbs=scaled(WBS, {"S5.2a", "S5.2b", "S5.7"}, 1.5),
                      triggers=TRIG, c_start=date(2027, 9, 1), focus=0.50, c_focus=0.55)
def sso_to_b(wbs):
    """The rule: if C is not in seat by 1 August, B takes single sign-on
    after GitLab, and C starts with re-signing."""
    res = []
    for w in wbs:
        if w[0] == "S5.3":
            res.append((w[0], "B", w[2], w[3], w[4], w[5], ["S5.2b"], None))
        elif w[0] == "S5.9":
            res.append((w[0], w[1], w[2], w[3], w[4], w[5], ["S5.1"], w[7]))
        else:
            res.append(w)
    order = ["S5.10", "S5.2a", "S5.1", "S5.2b", "S5.3", "S5.6", "S5.4", "S5.7", "S5.8", "S5.9", "S5.5", "X5.1"]
    return sorted(res, key=lambda w: order.index(w[0]))


out["late_hire_rule"] = run("Hire on 1 September, and B takes single sign-on (the rule)", wbs=sso_to_b(WBS), c_start=date(2027, 9, 1))
out["late_hire_rule_combined"] = run("The rule, with triggered packages, focus 0.50, GitLab and microVM +50%",
                                     wbs=scaled(sso_to_b(WBS), {"S5.2a", "S5.2b", "S5.7"}, 1.5), triggers=TRIG,
                                     c_start=date(2027, 9, 1), focus=0.50, c_focus=0.55)
out["triggered_nov"] = run("Google Cloud and EU region both needed from 1 November", triggers={k: date(2027, 11, 1) for k in TRIG})
out["triggered_nov_combined"] = run("Needed from 1 November, hire on 1 September, focus 0.50, GitLab and microVM +50%",
                                    wbs=scaled(WBS, {"S5.2a", "S5.2b", "S5.7"}, 1.5), triggers={k: date(2027, 11, 1) for k in TRIG},
                                    c_start=date(2027, 9, 1), focus=0.50, c_focus=0.55)


def spare(variant, capkw=None, until=date(2027, 12, 31)):
    """Focused person-days left between each person's last Stage 5 package and `until`."""
    cum = cumulative(make_capacity(**(capkw or {})))
    last = {}
    for i, (a, b) in out[variant]["plan"].items():
        who = W[i][1] if i in W else None
        if who in "ABC":
            last[who] = max(last.get(who, START), date.fromisoformat(b))
    u = (until - START).days + 1
    return {who: round(cum[who][u] - cum[who][(d - START).days + 1], 1) for who, d in sorted(last.items())}


# What the person-days come to.
W = {w[0]: w for w in WBS}
out["packages"] = {w[0]: dict(owner=w[1], name=w[2], o=w[3], m=w[4], p=w[5], deps=w[6], cond=w[0] in COND) for w in WBS}
tot = {}
for w in WBS:
    if w[1] != "X":
        tot.setdefault(w[1], [0, 0, 0])
        for k in range(3):
            tot[w[1]][k] += w[3 + k]
out["effort_by_owner"] = tot
out["spare_base"] = spare("base")
out["spare_triggered"] = spare("triggered")
out["capacity_jun_dec"] = {who: round(cumulative(make_capacity())[who][(date(2027, 12, 31) - START).days + 1], 1) for who in "ABC"}
json.dump(out, open(os.path.join(HERE, "stage5_schedule.json"), "w"), indent=1)

if __name__ == "__main__":
    for k, v in out.items():
        if not isinstance(v, dict) or "milestones" not in v:
            continue
        ms = "  ".join(f'{m} plan {x["plan"]} P50 {x["p50"]} P80 {x["p80"]} on-time {x["p_on_time"]:.0%}' for m, x in v["milestones"].items())
        print(f'{k:22} S5.10 by 1 Jul {v["p_type2_tests_by_jul1"]:.0%} | {ms}')
    print("base plan:")
    for i, (a, b) in sorted(out["base"]["plan"].items(), key=lambda kv: kv[1][0]):
        print(f"  {i:6} {W[i][1]} {a} {b}  {W[i][2]}")
    print("triggered plan:")
    for i, (a, b) in sorted(out["triggered"]["plan"].items(), key=lambda kv: kv[1][0]):
        print(f"  {i:6} {W[i][1]} {a} {b}")
    print("no-hire plan:", {i: v for i, v in sorted(out["no_hire"]["plan"].items())})
    print("effort (o/m/p) by owner:", tot)
    print("capacity Jun-Dec 2027 (focused days):", out["capacity_jun_dec"])
    print("spare after Stage 5 packages, to 31 Dec (base):", out["spare_base"], " (triggered):", out["spare_triggered"])
