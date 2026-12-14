"""Ship audit findings to Elasticsearch with the _bulk API (standard library only)."""
from __future__ import annotations

import json
import urllib.error
import urllib.request

INDEX_PATTERN = "netbox-audit-*"

INDEX_TEMPLATE = {
    "index_patterns": [INDEX_PATTERN],
    "template": {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "run_id": {"type": "keyword"},
                "device": {"type": "keyword"},
                "check": {"type": "keyword"},
                "status": {"type": "keyword"},
                "severity": {"type": "keyword"},
                "interface": {"type": "keyword"},
                "expected": {"type": "keyword"},
                "actual": {"type": "keyword"},
                "message": {"type": "text"},
                "tags": {"type": "keyword"},
            }
        },
    },
}


class ElasticError(RuntimeError):
    pass


class ElasticClient:
    def __init__(self, url: str, api_key: str | None = None, timeout: float = 15.0):
        self.url = url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

    def _call(self, method: str, path: str, body: bytes | None, content_type: str) -> dict:
        headers = {"Content-Type": content_type, "Accept": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"ApiKey {self.api_key}"
        req = urllib.request.Request(f"{self.url}{path}", data=body, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:300]
            e.close()
            raise ElasticError(f"Elasticsearch {method} {path} returned {e.code}: {detail}") from None
        except urllib.error.URLError as e:
            raise ElasticError(f"cannot reach Elasticsearch at {self.url}: {e.reason}") from None

    def put_template(self, name: str = "netbox-audit") -> None:
        self._call("PUT", f"/_index_template/{name}", json.dumps(INDEX_TEMPLATE).encode(), "application/json")

    def bulk_index(self, index: str, docs: list[dict]) -> int:
        """Index docs in one _bulk call. A 200 response can still hold per-item
        errors, so check the "errors" flag and report the first failure."""
        if not docs:
            return 0
        lines = []
        for d in docs:
            lines.append(json.dumps({"index": {"_index": index}}))
            lines.append(json.dumps(d))
        body = ("\n".join(lines) + "\n").encode("utf-8")   # _bulk needs the final newline
        resp = self._call("POST", "/_bulk", body, "application/x-ndjson")
        if resp.get("errors"):
            bad = [it for it in resp.get("items", []) if it.get("index", {}).get("error")]
            first = bad[0]["index"]["error"] if bad else "unknown"
            raise ElasticError(f"{len(bad)} of {len(docs)} documents failed to index; first error: {first}")
        return len(docs)
