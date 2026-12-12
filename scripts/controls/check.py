#!/usr/bin/env python3
"""SOC 2 controls in code (S4.5): checks Terraform against the controls the
Type I report describes, and writes evidence the auditor can sample.

usage: python3 -I check.py TERRAFORM_DIR [--vars FILE.tfvars] [--json OUT]

Each check names the control, the 2017 Trust Services Criteria it supports
(with the revised points of focus, 2022) and the resources it looked at.
A value that is a plain variable ("var.deletion_protection") is read from
the variables file, by default TERRAFORM_DIR/env/prod.tfvars when it
exists (production is the system the report covers), then from the
variable's default. Exit status 1 if any check fails. Needs python-hcl2.
"""
import glob, json, os, re, sys

import hcl2


def norm(v):
    """python-hcl2 8 keeps quotes on labels and strings and wraps references
    in ${...}; strip both so checks compare plain values."""
    if isinstance(v, str):
        if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
            return v[1:-1]
        if v.startswith("${") and v.endswith("}"):
            return v[2:-1]
        return v
    if isinstance(v, list):
        return [norm(x) for x in v]
    if isinstance(v, dict):
        return {norm(k): norm(x) for k, x in v.items() if k != "__is_block__"}
    return v


VARS = {}


def load(d, varfile=None):
    res = {}
    VARS.clear()
    for f in sorted(glob.glob(os.path.join(d, "*.tf"))):
        with open(f) as fh:
            doc = norm(hcl2.load(fh))
        for block in doc.get("variable", []):
            for name, body in block.items():
                if "default" in body:
                    VARS[name] = one(body["default"])
    if varfile is None and os.path.exists(os.path.join(d, "env", "prod.tfvars")):
        varfile = os.path.join(d, "env", "prod.tfvars")
    if varfile:
        with open(varfile) as fh:
            VARS.update({k: one(v) for k, v in norm(hcl2.load(fh)).items()})
    for f in sorted(glob.glob(os.path.join(d, "*.tf"))):
        with open(f) as fh:
            doc = norm(hcl2.load(fh))
        for block in doc.get("resource", []):
            for typ, named in block.items():
                for name, body in named.items():
                    res.setdefault(typ, {})[name] = (body, os.path.basename(f))
    return res


def one(v):
    return v[0] if isinstance(v, list) and len(v) == 1 else v


def val(body, key, default=None):
    v = one(body.get(key, default))
    if isinstance(v, str):
        m = re.fullmatch(r"var\.([A-Za-z_][A-Za-z0-9_]*)", v)
        if m and m.group(1) in VARS:
            return VARS[m.group(1)]
    return v


CHECKS = []


def check(cid, tsc, title):
    def deco(fn):
        CHECKS.append((cid, tsc, title, fn))
        return fn
    return deco


@check("ENC-1", "CC6.1", "Data at rest is encrypted: databases, buckets")
def enc_rest(r):
    out = []
    for n, (b, f) in r.get("aws_db_instance", {}).items():
        out.append((f"aws_db_instance.{n}", val(b, "storage_encrypted") is True, f))
    enc = {val(b, "bucket", "").split(".")[1] if "." in str(val(b, "bucket", "")) else "" for b, _ in
           r.get("aws_s3_bucket_server_side_encryption_configuration", {}).values()}
    for n, (b, f) in r.get("aws_s3_bucket", {}).items():
        out.append((f"aws_s3_bucket.{n}", n in enc, f))
    return out


@check("ENC-2", "CC6.1", "Symmetric KMS keys rotate yearly")
def kms_rotation(r):
    out = []
    for n, (b, f) in r.get("aws_kms_key", {}).items():
        if val(b, "key_usage", "ENCRYPT_DECRYPT") == "ENCRYPT_DECRYPT" and val(b, "customer_master_key_spec", "SYMMETRIC_DEFAULT") == "SYMMETRIC_DEFAULT":
            out.append((f"aws_kms_key.{n}", val(b, "enable_key_rotation") is True, f))
    return out


@check("NET-1", "CC6.6", "Only load balancers accept traffic from the internet, on 443 (or 80 to redirect)")
def ingress(r):
    out = []
    for n, (b, f) in r.get("aws_security_group", {}).items():
        for ing in b.get("ingress", []):
            ing = one(ing) if isinstance(ing, list) else ing
            open_world = "0.0.0.0/0" in (val(ing, "cidr_blocks") or []) or "::/0" in (val(ing, "ipv6_cidr_blocks") or [])
            if open_world:
                ok = val(ing, "from_port") in (80, 443) and val(ing, "to_port") == val(ing, "from_port")
                out.append((f"aws_security_group.{n} ingress {val(ing, 'from_port')}", ok, f))
    for n, (b, f) in r.get("aws_db_instance", {}).items():
        out.append((f"aws_db_instance.{n} not public", val(b, "publicly_accessible", False) is not True, f))
    for n, (b, f) in r.get("aws_ecs_service", {}).items():
        nc = one(b.get("network_configuration", [{}]))
        out.append((f"aws_ecs_service.{n} no public IP", val(nc, "assign_public_ip", False) is False, f))
    return out


@check("NET-2", "CC6.7", "Listeners use TLS with a post-quantum policy, or pass TCP to a service that does")
def listeners(r):
    out = []
    for n, (b, f) in r.get("aws_lb_listener", {}).items():
        proto = val(b, "protocol")
        if proto in ("HTTPS", "TLS"):
            out.append((f"aws_lb_listener.{n} {val(b, 'ssl_policy')}", "PQ" in str(val(b, "ssl_policy", "")), f))
        elif proto == "TCP":
            out.append((f"aws_lb_listener.{n} TCP pass-through", val(b, "port") == 443, f))
        elif proto == "HTTP":
            act = one(b.get("default_action", [{}]))
            out.append((f"aws_lb_listener.{n} HTTP redirects", val(act, "type") == "redirect", f))
    return out


@check("LOG-1", "CC7.2", "An audit trail covers every region, validates its files and is kept 400 days, locked")
def trail(r):
    out = []
    trails = r.get("aws_cloudtrail", {})
    out.append(("aws_cloudtrail present", bool(trails), "-"))
    for n, (b, f) in trails.items():
        out.append((f"aws_cloudtrail.{n} multi-region", val(b, "is_multi_region_trail") is True, f))
        out.append((f"aws_cloudtrail.{n} log file validation", val(b, "enable_log_file_validation") is True, f))
        out.append((f"aws_cloudtrail.{n} KMS", bool(val(b, "kms_key_id")), f))
    locks = {n: b for n, (b, _) in r.get("aws_s3_bucket_object_lock_configuration", {}).items()}
    for n, b in locks.items():
        rule = one(b.get("rule", [{}]))
        dr = one(rule.get("default_retention", [{}]))
        if n == "audit":
            out.append(("audit bucket locked 400 days, compliance mode", val(dr, "mode") == "COMPLIANCE" and (val(dr, "days") or 0) >= 400, "audit.tf"))
    if "audit" not in locks:
        out.append(("audit bucket object lock", False, "-"))
    return out


@check("LOG-2", "CC7.2", "Every log group has a retention period")
def log_retention(r):
    return [(f"aws_cloudwatch_log_group.{n}", isinstance(val(b, "retention_in_days"), int) and val(b, "retention_in_days") > 0, f)
            for n, (b, f) in r.get("aws_cloudwatch_log_group", {}).items()]


@check("BAK-1", "A1.2", "The database keeps 7 days of point-in-time recovery and cannot be deleted by accident")
def backups(r):
    out = []
    for n, (b, f) in r.get("aws_db_instance", {}).items():
        out.append((f"aws_db_instance.{n} backups", (val(b, "backup_retention_period") or 0) >= 7, f))
        out.append((f"aws_db_instance.{n} deletion protection", val(b, "deletion_protection") is True, f))
    return out


@check("IAM-1", "CC6.3", "No policy grants every action on every resource")
def iam(r):
    out = []
    for typ in ("aws_iam_role_policy", "aws_iam_policy"):
        for n, (b, f) in r.get(typ, {}).items():
            text = str(val(b, "policy"))
            # One statement allowing Action "*" on Resource "*" (HCL or JSON spelling).
            stmts = re.split(r"[{}]", text)
            bad = any(re.search(r'Action"?\s*[=:]\s*"\*"', st) and re.search(r'Resource"?\s*[=:]\s*"\*"', st) and "Deny" not in st for st in stmts)
            out.append((f"{typ}.{n}", not bad, f))
    return out


REGION_RE = re.compile(r"\b(?:us|eu|ap|ca|sa|me|af|il|mx)-(?:north|south|east|west|central|northeast|southeast|northwest|southwest)-\d\b")
DIR = None


@check("RES-1", "C1.1", "Customer data stays in the tenant's region: no region written into the code, and each environment's state, region and region code agree")
def residency(r):
    out = []
    for f in sorted(glob.glob(os.path.join(DIR, "*.tf"))):
        text = open(f).read()
        # The region variable's own default and allowed list are the only places a region may be named.
        text = re.sub(r'variable "region" \{.*?\n\}', "", text, flags=re.S)
        lines = [l for l in text.splitlines() if not l.strip().startswith("#")]
        hits = sorted({m.group(0) for l in lines for m in REGION_RE.finditer(l.split(" # ")[0])})
        part = sum(l.count("arn:aws:") for l in lines)
        out.append((f"{os.path.basename(f)} region literals {','.join(hits) or 'none'}; partition literals {part}", not hits and not part, os.path.basename(f)))
    # Every environment file (one that sets env; overlays such as
    # validation.tfvars do not) names its region and region code, and its
    # backend file keeps the state in that region.
    for tv in sorted(glob.glob(os.path.join(DIR, "env", "*.tfvars"))):
        text = open(tv).read()
        if not re.search(r"^env\s*=", text, re.M):
            continue
        env = os.path.basename(tv)[:-len(".tfvars")]
        vals = dict(re.findall(r'^(\w+)\s*=\s*"([^"]*)"', text, re.M))
        hcl = os.path.join(DIR, "env", env + ".hcl")
        state = dict(re.findall(r'^(\w+)\s*=\s*"([^"]*)"', open(hcl).read(), re.M)) if os.path.exists(hcl) else {}
        region, code = vals.get("region", ""), vals.get("region_code", "")
        ok = bool(region) and bool(code) and region.startswith(code + "-") and state.get("region") == region
        # Stage 6: a dedicated cell's environment file, state key and cell
        # name agree, so two cells can never share a state or a name.
        cell = vals.get("cell", "")
        if cell or env.startswith("ded-"):
            ok = ok and cell == env and f"/{cell}/" in state.get("key", "")
        out.append((f"env {env}: region {region or '?'} code {code or '?'} cell {cell or '-'} state {state.get('region', '?')}", ok, f"env/{env}.tfvars"))
    return out


def main():
    global DIR
    d = sys.argv[1]
    DIR = d
    r = load(d, sys.argv[sys.argv.index("--vars") + 1] if "--vars" in sys.argv else None)
    ex = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "exemptions.json")))
    results, failed = [], 0
    for cid, tsc, title, fn in CHECKS:
        for subject, ok, f in fn(r):
            x = {"control": cid, "tsc": tsc, "title": title, "subject": subject, "file": f, "pass": bool(ok)}
            why = next((v for k, v in ex.get(cid, {}).items() if subject.startswith(k)), None)
            if not ok and why:
                x["pass"], x["exempt"] = True, why
            results.append(x)
            failed += not x["pass"]
    if "--json" in sys.argv:
        with open(sys.argv[sys.argv.index("--json") + 1], "w") as fh:
            json.dump(results, fh, indent=1)
    by = {}
    for x in results:
        by.setdefault(x["control"], [0, 0])[0 if x["pass"] else 1] += 1
    for cid, tsc, title, _ in CHECKS:
        p, fl = by.get(cid, [0, 0])
        print(f"{cid:6} {tsc:6} pass {p:3} fail {fl:2}  {title}")
    for x in results:
        if not x["pass"]:
            print(f"FAIL {x['control']} {x['subject']} ({x['file']})")
        elif "exempt" in x:
            print(f"EXEMPT {x['control']} {x['subject']}: {x['exempt']}")
    print(f"{len(results)} checks, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
