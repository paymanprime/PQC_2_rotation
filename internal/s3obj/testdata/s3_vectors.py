# Writes s3_botocore.json with botocore's own S3 signer (S3SigV4Auth).
import json, sys, hashlib
import botocore
from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
cases = [
  dict(name="s3-get", method="GET", url="https://autopilot-sweep-111122223333.s3.us-east-1.amazonaws.com/runs/latest/rows.json", body="", token="IQoJtoken"),
  dict(name="s3-put", method="PUT", url="https://autopilot-sweep-111122223333.s3.us-east-1.amazonaws.com/runs/deadline-20270315T003000Z/report.csv",
       body="tenant,host,verdict\nacme,api.example.com,pass\n", token="IQoJtoken", headers={"Content-Type": "text/csv"}),
]
out = {"generator": "botocore %s S3SigV4Auth" % botocore.__version__, "cases": []}
for c in cases:
    creds = Credentials("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", c["token"])
    h = dict(c.get("headers", {}))
    req = AWSRequest(method=c["method"], url=c["url"], data=c["body"].encode(), headers=h)
    req.context["payload_signing_enabled"] = True
    S3SigV4Auth(creds, "s3", "us-east-1").add_auth(req)
    c2 = dict(c); c2["access_key"] = "AKIDEXAMPLE"; c2["secret_key"] = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
    c2["amz_date"] = req.headers["X-Amz-Date"]; c2["authorization"] = req.headers["Authorization"]
    c2["content_sha256"] = req.headers["X-Amz-Content-SHA256"]
    out["cases"].append(c2)
json.dump(out, sys.stdout, indent=1); print()
