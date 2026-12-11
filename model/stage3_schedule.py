"""Stage 3 schedule: plan C (contractor P from 11 January) with the rule
adopted in the Stage 2 report (peer images S2.1 wait for deadline-day
tooling S3.7), the Stage 3 work packages' dates and five sensitivities.
Uses the build plan's model unchanged; only the inputs below are new."""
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

out = {"base": run("Plan C with S2.1 after S3.7 (Stage 2 report)", wbs=BASE)}

# 1: the two packages with the most new design (canary, host keys) take 50% longer.
out["canary_hostkey_plus_50"] = run("S3.3 and S3.1 +50%", wbs=scaled(BASE, {"S3.3", "S3.1"}, 1.5))

orig_cap = g["capacity"]
def with_cap(f, lo, hi, who="AB"):
    def cap(d, w):
        c = orig_cap(d, w)
        if w in who and lo <= d <= hi:
            c *= f
        return c
    return cap

# 2: the deadline fortnight costs A and B 20% of focus (as in the Stage 2 report).
g["capacity"] = with_cap(0.8, date(2027, 3, 1), date(2027, 3, 16))
out["deadline_focus"] = run("A and B lose 20% of focus 1-16 March", wbs=BASE)
# 3: deadline-day support at customers takes half of A's and B's time 8-19 March.
g["capacity"] = with_cap(0.5, date(2027, 3, 8), date(2027, 3, 19))
out["deadline_half"] = run("A and B at half capacity 8-19 March", wbs=BASE)
g["capacity"] = orig_cap

# 4: the contractor's packages take 20% longer.
out["contractor_plus_20"] = run("Contractor's estimates +20%", wbs=scaled(BASE, {w[0] for w in BASE if w[1] == "P"}, 1.2))

# 5: all of 3 together: canary/host keys +50%, half capacity 8-19 March, contractor +20%.
g["capacity"] = with_cap(0.5, date(2027, 3, 8), date(2027, 3, 19))
out["combined"] = run("1, 3 and 4 together", wbs=scaled(scaled(BASE, {"S3.3", "S3.1"}, 1.5), {w[0] for w in BASE if w[1] == "P"}, 1.2))
g["capacity"] = orig_cap

S3 = ["S3.3", "S3.1", "S3.6", "S2.3", "S2.7b", "S3.10", "S3.4", "S3.2", "S3.5", "S2.5b", "S3.8", "S3.9"]
W = {w[0]: w for w in BASE}
out["packages"] = {i: dict(owner=W[i][1], name=W[i][3], o=W[i][4], m=W[i][5], p=W[i][6], deps=W[i][7],
                           start=out["base"]["plan"][i][0], end=out["base"]["plan"][i][1]) for i in S3}
json.dump(out, open(os.path.join(HERE, "stage3_schedule.json"), "w"), indent=1)
for k in ("base", "canary_hostkey_plus_50", "deadline_focus", "deadline_half", "contractor_plus_20", "combined"):
    print(k, {m: (v["plan"], v["p50"], v["p80"], v["p_on_time"]) for m, v in out[k]["milestones"].items() if m in ("M5", "M6", "M7", "M8")})
for i in S3:
    p = out["packages"][i]; print(f'{i:6} {p["owner"]} {p["start"]} {p["end"]} {p["m"]:>4}  {p["name"]}')
