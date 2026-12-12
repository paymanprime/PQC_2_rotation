"""Stage 4 schedule: plan C (contractor P from 11 January) with the rule
adopted in the Stage 2 report, the Stage 4 work packages' dates, and six
variants. Uses the build plan's model unchanged; only the inputs below are
new."""
import json, sys
from datetime import date, timedelta

import os
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "schedule_model.py")  # the build plan's model, unchanged
code = open(SRC).read()
code = code[:code.index("variants = {}")]          # the model, without its own runs
g = {"__name__": "model"}
exec(compile(code, SRC, "exec"), g)

# Stage 1 deferred items, on the contractor (plan C), ahead of the build plan's 13 packages.
DEFERRED = [
    ("S1.12", "P", 1, "Database, SES, alerts service, sign-up", 2, 3, 5, ["S0.3"]),
    ("S1.14", "P", 1, "Dual-stack tasks and a second NAT gateway", 0.5, 1, 2, ["S0.3"]),
]
def plan_c(wbs_p):
    out, inserted = [], False
    for w in wbs_p:
        if w[1] == "P" and not inserted:
            out += DEFERRED; inserted = True
        out.append(w)
    return out

WBS_C = plan_c(g["WBS_P"])
N = int(sys.argv[1]) if len(sys.argv) > 1 else 4000

def run(label, **kw):
    g["FOCUS_SCALE"], g["EST_SCALE"] = kw.get("focus", 1.0), kw.get("est", 1.0)
    wbs = kw.get("wbs", WBS_C)
    g["rebuild_cum"]()
    g["set_wbs"](wbs, g["MILESTONES_RE"])
    mean, plan, ms_plan, mc = g["run_variant"](n=N)
    return dict(label=label, milestones=mc, plan={k: [str(a), str(b)] for k, (a, b) in plan.items()})

def scaled(wbs, ids, f):
    return [(w[0], w[1], w[2], w[3], w[4] * f, w[5] * f, w[6] * f, w[7]) if w[0] in ids else w for w in wbs]
def after37(wbs):
    return [(w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7] + ["S3.7"]) if w[0] == "S2.1" else w for w in wbs]
BASE = after37(WBS_C)

orig_cap = g["capacity"]
def cap_with(auditor_from=None, p_until=None):
    def cap(d, w):
        if w == "X" and auditor_from and d < auditor_from:
            return 0.0
        if w == "P" and p_until and d > p_until:
            return 0.0
        return orig_cap(d, w)
    return cap
def run_cap(label, cap, **kw):
    g["capacity"] = cap
    try:
        return run(label, **kw)
    finally:
        g["capacity"] = orig_cap

out = {"base": run("Plan C with S2.1 after S3.7 (Stage 2 report)", wbs=BASE)}
# The auditor cannot start fieldwork before the engagement allows: the build
# plan expects fieldwork from about 24 May.
out["auditor_17may"] = run_cap("Auditor fieldwork from 17 May", cap_with(date(2027, 5, 17)), wbs=BASE)
out["auditor_24may"] = run_cap("Auditor fieldwork from 24 May", cap_with(date(2027, 5, 24)), wbs=BASE)
out["playbook_plus_50"] = run("S4.1 and S4.2 take 50% longer", wbs=scaled(BASE, {"S4.1", "S4.2"}, 1.5))
out["stage3_slip"] = run("Stage 3 slips: S3.3 and S3.1 take 50% longer", wbs=scaled(BASE, {"S3.3", "S3.1"}, 1.5))
out["contractor_ends_may"] = run_cap("Contractor leaves 31 May", cap_with(None, date(2027, 5, 31)), wbs=BASE)
out["combined"] = run_cap("Auditor from 24 May and 50% slower; S4.1, S4.2, S3.3, S3.1 +50%", cap_with(date(2027, 5, 24)),
                          wbs=scaled(scaled(BASE, {"S4.1", "S4.2", "S3.3", "S3.1"}, 1.5), {"X4.1"}, 1.5))
# The rule this report tests: B, free after S4.4, takes the trust-distribution
# half of the playbook (S4.2b), leaving A the engine and the lab (S4.2a).
def split42(wbs):
    res = []
    for w in wbs:
        if w[0] == "S4.2":
            res.append(("S4.2a", "A", 4, "Playbook engine, gates, lab", 3.5, 5, 8, w[7]))
            res.append(("S4.2b", "B", 4, "Trust-distribution collectors and edits", 2.5, 4, 6, ["S4.1"]))
        else:
            res.append((w[0], w[1], w[2], w[3], w[4], w[5], w[6], [("S4.2a" if d == "S4.2" else d) for d in w[7]]))
    return res
MS = [(m[0], m[1], m[2], [x for d in m[3] for x in (["S4.2a", "S4.2b"] if d == "S4.2" else [d])]) for m in g["MILESTONES_RE"]]
def run_split(label, wbs, cap=None):
    g["MILESTONES_RE_SPLIT"] = MS
    saved = g["MILESTONES_RE"]
    g["MILESTONES_RE"] = MS
    try:
        if cap:
            return run_cap(label, cap, wbs=wbs)
        return run(label, wbs=wbs)
    finally:
        g["MILESTONES_RE"] = saved
out["split"] = run_split("B takes trust distribution (S4.2b)", split42(BASE))
out["recommended"] = run_split("Recommended: split S4.2, auditor from 24 May", split42(BASE), cap_with(date(2027, 5, 24)))
out["split_combined"] = run_split("Split, with the combined variant's slips", split42(scaled(scaled(BASE, {"S4.1", "S4.2", "S3.3", "S3.1"}, 1.5), {"X4.1"}, 1.5)),
                                  cap_with(date(2027, 5, 24)))

# The worker handlers for the Stage 4 job kinds (evidence.sign and export,
# pki.step, planner.plan) and the worker's one-shot mode are not in the
# build plan's packages; this variant adds them to B after S4.2b and makes
# M8 wait for them.
def with_handlers(wbs):
    res = []
    for w in wbs:
        res.append(w)
        if w[0] == "S4.2b":
            res.append(("S4.4h", "B", 4, "Worker handlers for the Stage 4 job kinds", 3, 5, 8, ["S4.2b", "S4.4", "S2.9"]))
    return res
MS_H = [(m[0], m[1], m[2], m[3] + (["S4.4h"] if m[0] == "M8" else [])) for m in MS]
def run_handlers(label, wbs, cap):
    saved = g["MILESTONES_RE"]
    g["MILESTONES_RE"] = MS_H
    try:
        return run_cap(label, cap, wbs=wbs)
    finally:
        g["MILESTONES_RE"] = saved
out["recommended_handlers"] = run_handlers("Recommended, with the worker handlers (S4.4h) on B", with_handlers(split42(BASE)), cap_with(date(2027, 5, 24)))
out["handlers_combined"] = run_handlers("With handlers, and the combined variant's slips",
                                        with_handlers(split42(scaled(scaled(BASE, {"S4.1", "S4.2", "S3.3", "S3.1"}, 1.5), {"X4.1"}, 1.5))), cap_with(date(2027, 5, 24)))

S4 = ["S4.1", "S4.3", "S4.2", "S4.8", "S4.4", "S2.9", "S4.5", "S4.6", "X4.1"]
W = {w[0]: w for w in BASE}
out["packages"] = {i: dict(owner=W[i][1], name=W[i][3], o=W[i][4], m=W[i][5], p=W[i][6], deps=W[i][7],
                           start=out["base"]["plan"][i][0], end=out["base"]["plan"][i][1]) for i in S4}
out["packages_auditor_24may"] = {i: out["auditor_24may"]["plan"][i] for i in S4}
json.dump(out, open(os.path.join(HERE, "stage4_schedule.json"), "w"), indent=1)
out["packages_recommended"] = {i: out["recommended"]["plan"][i] for i in out["recommended"]["plan"] if i.startswith(("S4", "X4", "S2.9"))}
out["packages_recommended_handlers"] = {i: out["recommended_handlers"]["plan"][i] for i in out["recommended_handlers"]["plan"] if i.startswith(("S4", "X4", "S2.9"))}
json.dump(out, open(os.path.join(HERE, "stage4_schedule.json"), "w"), indent=1)
for k in ("base", "auditor_17may", "auditor_24may", "playbook_plus_50", "stage3_slip", "contractor_ends_may", "combined", "split", "recommended", "split_combined", "recommended_handlers", "handlers_combined"):
    print(k, {m: (v["plan"], v["p50"], v["p80"], v["p_on_time"]) for m, v in out[k]["milestones"].items() if m in ("M6", "M7", "M8")})
for i in S4:
    p = out["packages"][i]; print(f'{i:6} {p["owner"]} {p["start"]} {p["end"]} {p["m"]:>4}  {p["name"]}')
print("recommended:", {k: v for k, v in sorted(out["packages_recommended"].items())})
print("with handlers:", {k: v for k, v in sorted(out["packages_recommended_handlers"].items())})
