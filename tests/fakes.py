"""Fake NetBox and Elasticsearch HTTP servers for tests and CI.

The fake NetBox serves seed/intent.json in the same JSON shape as the real
NetBox 4.x REST API (paginated lists with count/next/results), checks the
Authorization header and can be told to fail the first N requests with a 503.

Run standalone for the PowerShell job:
    python -m tests.fakes netbox --port 8001
"""
from __future__ import annotations

import argparse
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOKEN = "nbt_labkey000001.0123456789abcdef0123456789abcdef01234567"


def build_dataset(intent_path: Path = ROOT / "seed" / "intent.json") -> dict:
    intent = json.loads(intent_path.read_text())
    devices, interfaces, ips = [], [], []
    iface_id = ip_id = 0
    for dev_id, d in enumerate(intent["devices"], start=1):
        dev_ref = {"id": dev_id, "name": d["name"]}
        devices.append({
            "id": dev_id, "name": d["name"],
            "status": {"value": d["status"], "label": d["status"].title()},
            "role": {"slug": d["role"], "name": d["role"].title()},
            "site": {"slug": intent["site"]},
            "custom_fields": {"bgp_asn": d.get("bgp_asn")},
        })
        for i in d["interfaces"]:
            iface_id += 1
            interfaces.append({"id": iface_id, "name": i["name"], "enabled": i["enabled"],
                               "description": i.get("description", ""), "device": dev_ref})
            if i.get("ip"):
                ip_id += 1
                ips.append({"id": ip_id, "address": i["ip"], "status": {"value": "active"},
                            "assigned_object_type": "dcim.interface",
                            "assigned_object_id": iface_id,
                            "assigned_object": {"id": iface_id, "name": i["name"], "device": dev_ref}})
    return {"dcim/devices": devices, "dcim/interfaces": interfaces, "ipam/ip-addresses": ips}


class FakeNetBox:
    def __init__(self, token: str = TOKEN, fail_first: int = 0, port: int = 0):
        self.data = build_dataset()
        self.token = token
        self.fail_first = fail_first
        self.requests: list[str] = []
        self.auth_headers: list[str] = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):  # keep test output clean
                pass

            def _send(self, code: int, obj: dict):
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                outer.requests.append(self.path)
                auth = self.headers.get("Authorization", "")
                outer.auth_headers.append(auth)
                if outer.fail_first > 0:
                    outer.fail_first -= 1
                    return self._send(503, {"detail": "service unavailable"})
                if auth != f"Bearer {outer.token}":
                    return self._send(403, {"detail": "Invalid v2 token"})
                u = urllib.parse.urlsplit(self.path)
                key = u.path.strip("/").removeprefix("api/").strip("/")
                if key not in outer.data:
                    return self._send(404, {"detail": "Not found."})
                q = dict(urllib.parse.parse_qsl(u.query))
                rows = outer.data[key]
                if "status" in q:
                    rows = [r for r in rows if r["status"]["value"] == q["status"]]
                if "device_id" in q:
                    did = int(q["device_id"])
                    rows = [r for r in rows
                            if (r.get("device") or (r.get("assigned_object") or {}).get("device") or {}).get("id") == did]
                limit, offset = int(q.get("limit", 50)), int(q.get("offset", 0))
                page = rows[offset:offset + limit]
                nxt = None
                if offset + limit < len(rows):
                    q2 = {**q, "offset": offset + limit, "limit": limit}
                    # Real NetBox behind a proxy can return the wrong host here.
                    nxt = f"http://netbox.internal:8080{u.path}?{urllib.parse.urlencode(q2)}"
                return self._send(200, {"count": len(rows), "next": nxt, "previous": None, "results": page})

        self.server = ThreadingHTTPServer(("127.0.0.1", port), H)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


class FakeElastic:
    """Accepts PUT /_index_template/* and POST /_bulk; stores indexed docs.
    reject_field: if set, any doc containing that field gets a mapping error."""

    def __init__(self, reject_field: str | None = None):
        self.docs: dict[str, list[dict]] = {}
        self.templates: dict[str, dict] = {}
        self.content_types: list[str] = []
        self.reject_field = reject_field
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, obj):
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _body(self) -> bytes:
                return self.rfile.read(int(self.headers.get("Content-Length", 0)))

            def do_PUT(self):
                if self.path.startswith("/_index_template/"):
                    outer.templates[self.path.rsplit("/", 1)[1]] = json.loads(self._body())
                    return self._send(200, {"acknowledged": True})
                self._send(404, {"error": "no handler"})

            def do_POST(self):
                if self.path != "/_bulk":
                    return self._send(404, {"error": "no handler"})
                outer.content_types.append(self.headers.get("Content-Type", ""))
                raw = self._body().decode()
                if not raw.endswith("\n"):
                    return self._send(400, {"error": "The bulk request must be terminated by a newline [\\n]"})
                lines = raw.strip("\n").split("\n")
                items, errors = [], False
                for action, src in zip(lines[0::2], lines[1::2]):
                    idx = json.loads(action)["index"]["_index"]
                    doc = json.loads(src)
                    if outer.reject_field and outer.reject_field in doc:
                        errors = True
                        items.append({"index": {"_index": idx, "status": 400, "error": {
                            "type": "document_parsing_exception",
                            "reason": f"failed to parse field [{outer.reject_field}]"}}})
                    else:
                        outer.docs.setdefault(idx, []).append(doc)
                        items.append({"index": {"_index": idx, "status": 201, "result": "created"}})
                self._send(200, {"took": 1, "errors": errors, "items": items})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("kind", choices=["netbox"])
    ap.add_argument("--port", type=int, default=8001)
    a = ap.parse_args()
    nb = FakeNetBox(port=a.port)
    print(f"fake NetBox on {nb.url} token={TOKEN}", flush=True)
    nb.server.serve_forever()
