"""Stage 6 schedule: data-encryption keys, public MTCs and enterprise features,
October 2027 to June 2028.

A separate model from the build plan's (which ends on 31 December 2027 and
has no fourth person). Same method: each package's focused effort is drawn
from a triangular distribution (optimistic, likely, pessimistic), each
person works their packages in priority order, starting the highest-priority
package whose dependencies are done, and a day's capacity is the share of it
that goes to planned engineering. Every input is a planning assumption.

usage: python3 stage6_schedule.py [runs]   -> prints figures, writes stage6_schedule.json
"""
import bisect, json, math, os, random, sys
from datetime import date, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
START, END = date(2027, 10, 1), date(2028, 12, 31)
DAYS = (END - START).days + 1
N = int(sys.argv[1]) if len(sys.argv) > 1 else 4000

# ---------------------------------------------------------------- calendar
OFF = {date(2027, 11, 25), date(2027, 11, 26), date(2027, 12, 24), date(2027, 12, 31), date(2028, 1, 17),
       date(2028, 2, 21), date(2028, 5, 29), date(2028, 6, 19), date(2028, 7, 4), date(2028, 9, 4)}
HALF = {date(2027, 12, 27), date(2027, 12, 28), date(2027, 12, 29), date(2027, 12, 30)}
A_FREE, C_FREE, B_FREE = date(2027, 10, 4), date(2027, 10, 4), date(2027, 11, 1)
D_START = date(2028, 1, 3)          # the second hire: base case month 13 (December 2027), first working day of 2028
PENTEST_FROM = date(2028, 3, 1)


def working(d):
    return d.weekday() < 5 and d not in OFF


def make_capacity(d_start=D_START, focus=0.60, c_focus=0.65, hire=True, pentest_from=PENTEST_FROM, a_free=A_FREE, b_free=B_FREE):
    def cap(d, who):
        if not working(d):
            return 0.0
        h = 0.6 if d in HALF else 1.0
        if who == "X":
            return 1.0 if d >= pentest_from else 0.0
        if who == "A":
            return h * focus if d >= a_free else 0.0
        if who == "B":
            if d < b_free:
                return 0.0
            # January 2028: the Type II fieldwork takes a share of B's time.
            return h * (focus * 0.75 if date(2028, 1, 3) <= d < date(2028, 2, 1) else focus)
        if who == "C":
            return h * c_focus if d >= C_FREE else 0.0
        if who == "D":
            if not hire or d < d_start:
                return 0.0
            wk = (d - d_start).days // 7
            ramp = 0.30 if wk < 2 else 0.50 if wk < 6 else c_focus
            return h * ramp
        raise ValueError(who)
    return cap


def cumulative(cap):
    cum = {}
    for who in "ABCDX":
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
    # A: the cryptography lead
    ("S6.2", "A", "Data-key inventory: SOPS, age, Sealed Secrets, JWK, KMS; exposure; CI rules", 6, 8, 12, [], A_FREE),
    ("S6.4", "A", "Public MTCs: real-log interop, ACME alternates, trust-anchor selection", 6, 9, 14, ["S6.2"], None),
    # C
    ("S6.5", "C", "SCIM provisioning: users, groups, roles, Entra and Okta acceptance", 4, 6, 9, [], C_FREE),
    ("S6.7", "C", "Customer-managed keys: keyring, cross-account set-up, revocation, rewrap", 6, 9, 14, ["S6.5"], C_FREE),
    ("S6.9", "C", "Enterprise penetration-test fixes", 2, 4, 8, ["X6.1"], None),
    # B
    ("S6.6", "B", "Audit-log API and encrypted exports", 5, 7, 10, [], B_FREE),
    ("S6.1", "B", "Second hire handover", 2, 3, 5, [], D_START),
    ("S6.10", "B", "SOC 2 year two: controls for the new features, second Type II period", 2, 3, 5, ["S6.6"], B_FREE),
    ("S6.8", "B", "Dedicated cell for one customer", 6, 9, 14, ["S6.6"], None),
    # D, from January
    ("S6.3", "D", "Data-key migrations: SOPS runner job, KMS ML-KEM templates, lab checks", 8, 11, 16, ["S6.1", "S6.2"], D_START),
    # external
    ("X6.1", "X", "Penetration test of SCIM, audit API, CMK (external)", 5, 8, 12, ["S6.5", "S6.6", "S6.7"], PENTEST_FROM),
]
COND = {"S6.4", "S6.8"}             # S6.4 waits for public MTC issuance; S6.8 for a contract
MILESTONES = [
    ("M13", "Version 3.1: data-key inventory and CI rules", date(2027, 12, 17), ["S6.2"]),
    ("M14", "Version 3.2: SCIM, audit log, customer-managed keys, tested", date(2028, 3, 31), ["S6.5", "S6.6", "S6.7", "X6.1", "S6.9"]),
    ("M15", "Version 4: data-key migrations (and MTC delivery when triggered)", date(2028, 6, 30), ["S6.3", "S6.4"]),
    ("M16", "Dedicated cell (conditional)", date(2028, 6, 30), ["S6.8"]),
]


def tri(rng, o, m, p):
    return rng.triangular(o, p, m)


def schedule(wbs, cum, durations, triggers):
    """List scheduling. Returns {id: (start_t, end_t)}."""
    tasks = {w[0]: w for w in wbs if w[0] not in COND or w[0] in triggers}
    order = {w[0]: k for k, w in enumerate(wbs)}
    done, free = {}, {who: 0.0 for who in "ABCDX"}
    while len(done) < len(tasks):
        best = None
        for who in "ABCDX":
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
        if mid == "M16" and "S6.8" not in triggers:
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
    for _ in range(n):
        dur = {w[0]: tri(rng, w[3], w[4], w[5]) for w in wbs}
        p = schedule(wbs, cum, dur, triggers)
        for m, d in milestone_dates(p, triggers).items():
            samples[m].append(d)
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
    return dict(label=label, milestones=ms, plan={k: [str(start_date(k, a)), str(to_date(b))] for k, (a, b) in plan.items()})


def scaled(wbs, ids, f):
    return [(w[0], w[1], w[2], w[3] * f, w[4] * f, w[5] * f, w[6], w[7]) if w[0] in ids else w for w in wbs]



def reassign(wbs, ids, owner, deps=None):
    out = []
    for w in wbs:
        if w[0] in ids:
            out.append((w[0], owner, w[2], w[3], w[4], w[5], deps.get(w[0], w[6]) if deps else w[6], w[7]))
        elif w[0] == "S6.1":
            continue
        else:
            out.append((w[0], w[1], w[2], w[3], w[4], w[5], [d for d in w[6] if d != "S6.1"], w[7]))
    return out


def start_at(wbs, pid, d):
    return [(w[0], w[1], w[2], w[3], w[4], w[5], w[6], d) if w[0] == pid else w for w in wbs]


MTC = {"S6.4": date(2028, 2, 1)}
LATE_D = date(2028, 4, 3)
out = {}
out["base"] = run("Base: D from 3 January; public MTC issuance usable from 1 February 2028", triggers=dict(MTC))
out["mtc_june"] = run("Public MTC issuance only from 1 June 2028", triggers={"S6.4": date(2028, 6, 1)})
out["no_mtc"] = run("No public MTC issuance in the window")
out["cell"] = run("A dedicated cell ordered on 1 February 2028", triggers=dict(MTC, **{"S6.8": date(2028, 2, 1)}))
out["late_hire"] = run("D starts 3 April 2028", wbs=start_at(WBS, "S6.1", LATE_D), triggers=dict(MTC), d_start=LATE_D)
out["no_hire"] = run("No second hire: S6.3 goes to A after S6.4", wbs=reassign(WBS, {"S6.3"}, "A", {"S6.3": ["S6.2"]}), triggers=dict(MTC), hire=False)
out["slips"] = run("S6.3 and S6.7 take 50% longer", wbs=scaled(WBS, {"S6.3", "S6.7"}, 1.5), triggers=dict(MTC))
out["focus_50"] = run("Support load: focus 0.50 (C and D 0.55)", triggers=dict(MTC), focus=0.50, c_focus=0.55)
out["stage5_late"] = run("Stage 5 runs late: A free from 1 December", triggers=dict(MTC), a_free=date(2027, 12, 1))
out["pentest_april"] = run("Penetration test from 3 April", wbs=start_at(WBS, "X6.1", date(2028, 4, 3)), triggers=dict(MTC), pentest_from=date(2028, 4, 3))
out["pentest_january"] = run("Penetration test from 4 January", wbs=start_at(WBS, "X6.1", date(2028, 1, 4)), triggers=dict(MTC), pentest_from=date(2028, 1, 4))
out["combined"] = run("Combined: cell ordered 1 Feb, D from 3 April, focus 0.50, S6.3 and S6.7 +50%",
                      wbs=start_at(scaled(WBS, {"S6.3", "S6.7"}, 1.5), "S6.1", LATE_D), triggers=dict(MTC, **{"S6.8": date(2028, 2, 1)}),
                      d_start=LATE_D, focus=0.50, c_focus=0.55)
W = {w[0]: w for w in WBS}
out["packages"] = {w[0]: dict(owner=w[1], name=w[2], o=w[3], m=w[4], p=w[5], deps=w[6], cond=w[0] in COND) for w in WBS}
tot = {}
for w in WBS:
    if w[1] != "X":
        tot.setdefault(w[1], [0, 0, 0])
        for k in range(3):
            tot[w[1]][k] += w[3 + k]
out["effort_by_owner"] = tot
cumb = cumulative(make_capacity())
u = (date(2028, 6, 30) - START).days + 1
out["capacity_oct_jun"] = {who: round(cumb[who][u], 1) for who in "ABCD"}
json.dump(out, open(os.path.join(HERE, "stage6_schedule.json"), "w"), indent=1)

if __name__ == "__main__":
    for k, v in out.items():
        if not isinstance(v, dict) or "milestones" not in v:
            continue
        ms = "  ".join(f'{m} {x["p50"]}/{x["p80"]} {x["p_on_time"]:.0%}' for m, x in v["milestones"].items())
        print(f"{k:14} {ms}")
    print("base plan:")
    for i, (a, b) in sorted(out["base"]["plan"].items(), key=lambda kv: kv[1][0]):
        print(f"  {i:6} {W[i][1]} {a} {b}  {W[i][2]}")
    print("effort by owner:", tot, "capacity Oct-Jun:", out["capacity_oct_jun"])
