"""Create the Kibana data view for the audit index (netbox-audit-*).

    KIBANA_URL=http://localhost:5601 python elastic/kibana_setup.py
"""
import json
import os
import sys
import urllib.error
import urllib.request

KIBANA = os.environ.get("KIBANA_URL", "http://localhost:5601").rstrip("/")
body = {"data_view": {"title": "netbox-audit-*", "name": "NetBox audit", "timeFieldName": "@timestamp"},
        "override": True}
req = urllib.request.Request(f"{KIBANA}/api/data_views/data_view", method="POST",
                             data=json.dumps(body).encode(),
                             headers={"Content-Type": "application/json", "kbn-xsrf": "true"})
try:
    with urllib.request.urlopen(req, timeout=20) as r:
        dv = json.loads(r.read())["data_view"]
        print(f"data view '{dv['name']}' ready (id {dv['id']}). Open {KIBANA}/app/discover")
except urllib.error.HTTPError as e:
    sys.exit(f"Kibana returned {e.code}: {e.read().decode()[:300]}")
