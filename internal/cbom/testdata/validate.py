"""Validate a CycloneDX document against the 1.6 JSON schema.
Usage: python3 -I validate.py SCHEMA_DIR BOM.json"""
import json, sys
from jsonschema import Draft7Validator
from referencing import Registry, Resource

d, doc = sys.argv[1], json.load(open(sys.argv[2]))
schemas = {n: json.load(open(f"{d}/{n}")) for n in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")}
reg = Registry()
for n, s in schemas.items():
    reg = reg.with_resource(s.get("$id", "http://cyclonedx.org/schema/" + n), Resource.from_contents(s))
    reg = reg.with_resource("http://cyclonedx.org/schema/" + n, Resource.from_contents(s))
v = Draft7Validator(schemas["bom-1.6.schema.json"], registry=reg, format_checker=Draft7Validator.FORMAT_CHECKER)
errs = sorted(v.iter_errors(doc), key=lambda e: list(e.path))
for e in errs[:20]:
    print("/".join(map(str, e.path)), e.message[:200])
print(f"{len(errs)} errors")
sys.exit(1 if errs else 0)
