# Writes sigv4_botocore.json with botocore's own signer: python3 sigv4_vectors.py > sigv4_botocore.json
import json, sys, datetime
import botocore
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from unittest import mock

cases = [
  dict(name="ses-v2-send-email", method="POST", url="https://email.us-east-1.amazonaws.com/v2/email/outbound-emails",
       region="us-east-1", service="ses", token="IQoJb3JpZ2luX2VjEXAMPLETOKEN//////////wEaCXVzLWVhc3QtMSJHMEUCIQ",
       headers={"Content-Type": "application/json"},
       body=json.dumps({"FromEmailAddress": "alerts@check.example.com", "Destination": {"ToAddresses": ["ops@b.example"]},
                        "Content": {"Simple": {"Subject": {"Data": "Confirm alerts for api.example.com", "Charset": "UTF-8"},
                                               "Body": {"Text": {"Data": "Line one\nLine two: https://check.example.com/confirm?t=abc", "Charset": "UTF-8"}},
                                               "Headers": [{"Name": "List-Unsubscribe", "Value": "<https://check.example.com/unsubscribe?t=x>"}]}}})),
  dict(name="ses-v2-no-token", method="POST", url="https://email.us-east-1.amazonaws.com/v2/email/outbound-emails",
       region="us-east-1", service="ses", token="", headers={"Content-Type": "application/json"}, body="{}"),
  dict(name="sts-form-post", method="POST", url="https://sts.amazonaws.com/",
       region="us-east-1", service="sts", token="", headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
       body="Action=GetCallerIdentity&Version=2011-06-15"),
  dict(name="query-get-escaped", method="GET", url="https://elasticloadbalancing.us-east-1.amazonaws.com/?Action=DescribeListeners&LoadBalancerArn=arn%3Aaws%3Aelasticloadbalancing%3Aus-east-1%3A111122223333%3Aloadbalancer%2Fapp%2Fmain%2Fabc&Version=2015-12-01",
       region="us-east-1", service="elasticloadbalancing", token="tok", headers={}, body=""),
]
out = {"generator": "botocore %s SigV4Auth" % botocore.__version__, "cases": []}
when = datetime.datetime(2027, 1, 11, 9, 30, 15)
for c in cases:
    creds = Credentials("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", c["token"] or None)
    req = AWSRequest(method=c["method"], url=c["url"], data=c["body"].encode(), headers=dict(c["headers"]))
    with mock.patch("botocore.auth.datetime") as dt:
        dt.datetime.now.return_value = when
        dt.datetime.utcnow.return_value = when
        dt.timezone = datetime.timezone
        SigV4Auth(creds, c["service"], c["region"]).add_auth(req)
    c2 = dict(c); c2["access_key"] = "AKIDEXAMPLE"; c2["secret_key"] = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
    c2["amz_date"] = req.headers["X-Amz-Date"]; c2["authorization"] = req.headers["Authorization"]
    out["cases"].append(c2)
json.dump(out, sys.stdout, indent=1)
print()
