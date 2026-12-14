"""Parse an FRR / IOS-style running config into the fields the audit compares."""
from __future__ import annotations

import ipaddress
import re

_HOSTNAME = re.compile(r"^hostname\s+(\S+)")
_INTERFACE = re.compile(r"^interface\s+(\S+)")
_IP = re.compile(r"^\s+ip address\s+(\S+)(?:\s+(\S+))?")
_BGP = re.compile(r"^router bgp\s+(\d+)")


def _to_cidr(addr: str, mask: str | None) -> str:
    """Accept both "10.0.0.1/24" (FRR) and "10.0.0.1 255.255.255.0" (IOS)."""
    if mask:
        return str(ipaddress.ip_interface(f"{addr}/{mask}"))
    return str(ipaddress.ip_interface(addr))


def parse_config(text: str) -> dict:
    cfg: dict = {"hostname": None, "bgp_asn": None, "interfaces": {}}
    current: str | None = None
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line or line.lstrip().startswith("!"):
            if line.strip() == "!":
                current = None
            continue
        if m := _HOSTNAME.match(line):
            cfg["hostname"] = m.group(1)
            current = None
        elif m := _INTERFACE.match(line):
            current = m.group(1)
            cfg["interfaces"].setdefault(current, {"ips": [], "shutdown": False, "description": None})
        elif m := _BGP.match(line):
            cfg["bgp_asn"] = int(m.group(1))
            current = None
        elif current and (m := _IP.match(line)):
            cfg["interfaces"][current]["ips"].append(_to_cidr(m.group(1), m.group(2)))
        elif current and line.strip() == "shutdown":
            cfg["interfaces"][current]["shutdown"] = True
        elif current and line.strip() == "no shutdown":
            cfg["interfaces"][current]["shutdown"] = False
        elif current and line.strip().startswith("description "):
            cfg["interfaces"][current]["description"] = line.strip()[len("description "):]
        elif not line.startswith(" "):
            current = None
    return cfg
