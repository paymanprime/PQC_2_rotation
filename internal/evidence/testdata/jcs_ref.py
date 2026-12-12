"""Reference canonicaliser for the differential test: reads JSON lines,
writes the hex of each RFC 8785 form (Trail of Bits' rfc8785 package)."""
import json, sys
import rfc8785
for line in sys.stdin:
    try:
        print(rfc8785.dumps(json.loads(line, parse_int=float)).hex())
    except Exception as e:  # noqa: BLE001
        print("error", type(e).__name__)
