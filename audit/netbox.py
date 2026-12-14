"""Small NetBox REST API client (standard library only).

Covers what the audit needs: active devices, their interfaces and their IP
addresses. It follows NetBox pagination, retries on 5xx and network errors,
and fails fast with a clear message on 4xx (bad token, bad filter).
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request


class NetBoxError(RuntimeError):
    pass


def auth_header(token: str) -> str:
    """NetBox 4.5+ v2 tokens ("nbt_<key>.<token>") use Bearer; legacy v1 tokens use Token.

    v1 tokens were removed in NetBox 4.7, but older servers still use them.
    """
    if token.startswith("nbt_"):
        return f"Bearer {token}"
    return f"Token {token}"


class NetBoxClient:
    def __init__(self, base_url: str, token: str, timeout: float = 10.0,
                 retries: int = 2, backoff: float = 0.5, page_size: int = 100):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.retries = retries
        self.backoff = backoff
        self.page_size = page_size

    # ---- low level -------------------------------------------------------
    def _request(self, url: str) -> dict:
        req = urllib.request.Request(url, headers={
            "Authorization": auth_header(self.token),
            "Accept": "application/json",
        })
        last_err: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as e:
                body = e.read().decode("utf-8", "replace")[:300]
                e.close()
                if 400 <= e.code < 500:
                    # A retry will not fix a bad token or a bad query.
                    raise NetBoxError(f"NetBox returned {e.code} for {url}: {body}") from None
                last_err = NetBoxError(f"NetBox returned {e.code} for {url}: {body}")
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                last_err = NetBoxError(f"cannot reach NetBox at {url}: {e}")
            if attempt < self.retries:
                time.sleep(self.backoff * (2 ** attempt))
        assert last_err is not None
        raise last_err

    def _next_url(self, next_url: str) -> str:
        # Behind a reverse proxy NetBox can build "next" links with the wrong
        # host or scheme. Keep our own base URL and take only path + query.
        parts = urllib.parse.urlsplit(next_url)
        base = urllib.parse.urlsplit(self.base_url)
        return urllib.parse.urlunsplit((base.scheme, base.netloc, parts.path, parts.query, ""))

    def get_all(self, path: str, **params) -> list[dict]:
        """GET a list endpoint and follow "next" links until every page is read."""
        params.setdefault("limit", self.page_size)
        url = f"{self.base_url}/api/{path.strip('/')}/?{urllib.parse.urlencode(params)}"
        results: list[dict] = []
        pages = 0
        while url:
            data = self._request(url)
            results.extend(data.get("results", []))
            nxt = data.get("next")
            url = self._next_url(nxt) if nxt else ""
            pages += 1
            if pages > 1000:
                raise NetBoxError(f"pagination did not end for {path}")
        return results

    # ---- what the audit uses ------------------------------------------------
    def devices(self, status: str = "active", role: str | None = None) -> list[dict]:
        params = {"status": status}
        if role:
            params["role"] = role
        return self.get_all("dcim/devices", **params)

    def interfaces(self, device_id: int) -> list[dict]:
        return self.get_all("dcim/interfaces", device_id=device_id)

    def ip_addresses(self, device_id: int) -> list[dict]:
        return self.get_all("ipam/ip-addresses", device_id=device_id)

    def intended_state(self, status: str = "active") -> list[dict]:
        """Join devices, interfaces and IPs into one record per device."""
        out = []
        for dev in self.devices(status=status):
            ifaces = {i["name"]: {"enabled": bool(i.get("enabled", True)), "ips": []}
                      for i in self.interfaces(dev["id"])}
            for ip in self.ip_addresses(dev["id"]):
                obj = ip.get("assigned_object") or {}
                name = obj.get("name")
                if ip.get("assigned_object_type") == "dcim.interface" and name:
                    ifaces.setdefault(name, {"enabled": True, "ips": []})["ips"].append(ip["address"])
            asn = (dev.get("custom_fields") or {}).get("bgp_asn")
            out.append({
                "id": dev["id"],
                "name": dev["name"],
                "status": (dev.get("status") or {}).get("value", status),
                "bgp_asn": int(asn) if asn is not None else None,
                "interfaces": ifaces,
            })
        return out
