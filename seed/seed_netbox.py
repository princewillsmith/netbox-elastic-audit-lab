"""Load seed/intent.json into a real NetBox (4.x) over the REST API.

Creates: custom field bgp_asn, site, manufacturer, device type, role,
devices, interfaces and IP addresses. Safe to run twice: it looks up each
object by name or slug before creating it.

    NETBOX_URL=http://localhost:8000 NETBOX_TOKEN=nbt_... python seed/seed_netbox.py
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from audit.netbox import auth_header  # noqa: E402

URL = os.environ.get("NETBOX_URL", "http://localhost:8000").rstrip("/")
TOKEN = os.environ.get("NETBOX_TOKEN", "")


def call(method: str, path: str, body: dict | None = None) -> dict:
    req = urllib.request.Request(
        f"{URL}/api/{path}", method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": auth_header(TOKEN), "Accept": "application/json",
                 "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        sys.exit(f"{method} {path} -> {e.code}: {e.read().decode()[:400]}")


def get_or_create(path: str, lookup: dict, body: dict) -> dict:
    found = call("GET", f"{path}/?{urllib.parse.urlencode(lookup)}")["results"]
    if found:
        return found[0]
    print(f"  create {path} {lookup}")
    return call("POST", f"{path}/", body)


def main() -> None:
    if not TOKEN:
        sys.exit("set NETBOX_TOKEN")
    intent = json.loads((Path(__file__).parent / "intent.json").read_text())

    get_or_create("extras/custom-fields", {"name": "bgp_asn"},
                  {"name": "bgp_asn", "label": "BGP ASN", "type": "integer",
                   "object_types": ["dcim.device"]})
    site = get_or_create("dcim/sites", {"slug": intent["site"]},
                         {"name": intent["site"], "slug": intent["site"], "status": "active"})
    mfr = get_or_create("dcim/manufacturers", {"slug": "frrouting"}, {"name": "FRRouting", "slug": "frrouting"})
    dtype = get_or_create("dcim/device-types", {"slug": "frr-router"},
                          {"manufacturer": mfr["id"], "model": "FRR router", "slug": "frr-router"})
    role = get_or_create("dcim/device-roles", {"slug": "router"},
                         {"name": "Router", "slug": "router", "color": "2196f3"})

    for d in intent["devices"]:
        dev = get_or_create("dcim/devices", {"name": d["name"]}, {
            "name": d["name"], "device_type": dtype["id"], "role": role["id"], "site": site["id"],
            "status": d["status"], "custom_fields": {"bgp_asn": d["bgp_asn"]}})
        for i in d["interfaces"]:
            itype = "virtual" if i["name"] == "lo" else "1000base-t"
            iface = get_or_create("dcim/interfaces", {"device_id": dev["id"], "name": i["name"]}, {
                "device": dev["id"], "name": i["name"], "type": itype,
                "enabled": i["enabled"], "description": i.get("description", "")})
            if i.get("ip"):
                get_or_create("ipam/ip-addresses", {"address": i["ip"], "interface_id": iface["id"]}, {
                    "address": i["ip"], "status": "active",
                    "assigned_object_type": "dcim.interface", "assigned_object_id": iface["id"]})
    print("NetBox seeded from intent.json")


if __name__ == "__main__":
    main()
