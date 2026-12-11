"""Stage 2 schedule: plan C of the Stage 1 report (contractor P from
11 January), with the Stage 2 work packages' dates and three
sensitivities. Uses the build plan's model unchanged; only the inputs
below are new."""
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

out = {"base": run("Plan C, as in the Stage 1 report")}

# Sensitivity 1: the lab (S2.1a, S2.1, S2.2) takes 50% longer at every estimate.
def scaled(wbs, ids, f):
    return [(w[0], w[1], w[2], w[3], w[4] * f, w[5] * f, w[6] * f, w[7]) if w[0] in ids else w for w in wbs]
out["lab_plus_50"] = run("Lab packages +50%", wbs=scaled(WBS_C, {"S2.1a", "S2.1", "S2.2"}, 1.5))

# Sensitivity 2: the deadline fortnight (1-16 March) costs A and B another 20% of focus.
orig_cap = g["capacity"]
def cap_deadline(d, who):
    c = orig_cap(d, who)
    if who in "AB" and date(2027, 3, 1) <= d <= date(2027, 3, 16):
        c *= 0.8
    return c
g["capacity"] = cap_deadline
out["deadline_focus"] = run("A and B lose 20% of focus 1-16 March")
g["capacity"] = orig_cap

# Sensitivity 3: the contractor's packages take 20% longer.
out["contractor_plus_20"] = run("Contractor's estimates +20%", wbs=scaled(WBS_C, {w[0] for w in WBS_C if w[1] == "P"}, 1.2))

# Rule tested for this report: peer images (S2.1) wait for deadline-day
# tooling (S3.7), so a slow lab host cannot delay M3.
def after37(wbs):
    return [(w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7] + ["S3.7"]) if w[0] == "S2.1" else w for w in wbs]
out["rule"] = run("S2.1 after S3.7", wbs=after37(WBS_C))
out["rule_lab_plus_50"] = run("S2.1 after S3.7, lab +50%", wbs=after37(scaled(WBS_C, {"S2.1a", "S2.1", "S2.2"}, 1.5)))

# Stage 2 packages and their owners under plan C
S2 = ["S1.1", "S1.3", "S1.2", "S1.8", "S1.5", "S2.1a", "S2.1", "S2.5", "S2.2", "S2.7", "S2.10", "S2.8", "S2.6", "S1.12", "S1.14", "S3.7", "S1.10"]
W = {w[0]: w for w in WBS_C}
out["packages"] = {i: dict(owner=W[i][1], name=W[i][3], o=W[i][4], m=W[i][5], p=W[i][6], deps=W[i][7],
                           start=out["rule"]["plan"][i][0], end=out["rule"]["plan"][i][1]) for i in S2}
json.dump(out, open(os.path.join(HERE, "stage2_schedule.json"), "w"), indent=1)
for k in ("base", "lab_plus_50", "deadline_focus", "contractor_plus_20", "rule", "rule_lab_plus_50"):
    print(k, {m: (v["plan"], v["p50"], v["p80"], v["p_on_time"]) for m, v in out[k]["milestones"].items() if m in ("M3", "M4", "M5", "M6")})
for i in S2:
    p = out["packages"][i]; print(f'{i:6} {p["owner"]} {p["start"]} {p["end"]}  {p["name"]}')
