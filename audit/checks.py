"""Compare NetBox intended state with the parsed running config.

Every check returns a Finding, including passes, so Kibana can show a
compliance rate and not only a list of problems.
"""
from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass, field

CRITICAL = "critical"
WARNING = "warning"
INFO = "info"


@dataclass
class Finding:
    device: str
    check: str
    status: str            # "pass" or "fail"
    severity: str          # critical / warning / info
    message: str
    interface: str | None = None
    expected: str | None = None
    actual: str | None = None
    tags: list[str] = field(default_factory=list)

    def to_doc(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v not in (None, [])}


def _norm(ip: str) -> str:
    return str(ipaddress.ip_interface(ip))


def audit_device(intended: dict, running: dict | None) -> list[Finding]:
    name = intended["name"]
    f: list[Finding] = []

    if running is None:
        return [Finding(name, "config_present", "fail", CRITICAL,
                        "device is active in NetBox but no running config was collected",
                        expected="config file", actual="missing")]
    f.append(Finding(name, "config_present", "pass", INFO, "running config collected"))

    # hostname
    ok = running.get("hostname") == name
    f.append(Finding(name, "hostname", "pass" if ok else "fail", INFO if ok else WARNING,
                     "hostname matches NetBox" if ok else "hostname differs from NetBox name",
                     expected=name, actual=running.get("hostname")))

    # BGP ASN (custom field bgp_asn)
    if intended.get("bgp_asn") is not None:
        exp, act = intended["bgp_asn"], running.get("bgp_asn")
        ok = exp == act
        f.append(Finding(name, "bgp_asn", "pass" if ok else "fail", INFO if ok else CRITICAL,
                         "local ASN matches NetBox" if ok else "local ASN differs from NetBox",
                         expected=str(exp), actual=str(act)))

    run_ifaces = running.get("interfaces", {})
    documented_ips: set[str] = set()

    for ifname, want in sorted(intended["interfaces"].items()):
        want_ips = {_norm(i) for i in want["ips"]}
        documented_ips |= want_ips
        have = run_ifaces.get(ifname)
        if have is None:
            if want_ips:
                f.append(Finding(name, "interface_present", "fail", CRITICAL,
                                 "interface with an IP in NetBox is missing from the config",
                                 interface=ifname, expected=", ".join(sorted(want_ips)), actual="missing"))
            continue
        have_ips = {_norm(i) for i in have["ips"]}

        for ip in sorted(want_ips):
            ok = ip in have_ips
            f.append(Finding(name, "interface_ip", "pass" if ok else "fail", INFO if ok else CRITICAL,
                             "IP matches NetBox" if ok else "IP in NetBox is not configured on the interface",
                             interface=ifname, expected=ip,
                             actual=", ".join(sorted(have_ips)) or "none"))

        want_up = want["enabled"]
        is_up = not have["shutdown"]
        ok = want_up == is_up
        f.append(Finding(name, "interface_enabled", "pass" if ok else "fail", INFO if ok else WARNING,
                         "admin state matches NetBox" if ok else "admin state differs from NetBox",
                         interface=ifname,
                         expected="enabled" if want_up else "disabled",
                         actual="enabled" if is_up else "shutdown"))

    # IPs on the box that NetBox does not know about (undocumented change)
    for ifname, have in sorted(run_ifaces.items()):
        for ip in sorted(_norm(i) for i in have["ips"]):
            if ip not in documented_ips:
                f.append(Finding(name, "undocumented_ip", "fail", WARNING,
                                 "IP is configured but not documented in NetBox",
                                 interface=ifname, expected="documented in NetBox", actual=ip))
    return f


def summarize(findings: list[Finding]) -> dict:
    total = len(findings)
    failed = [x for x in findings if x.status == "fail"]
    return {
        "checks": total,
        "passed": total - len(failed),
        "failed": len(failed),
        "critical": sum(1 for x in failed if x.severity == CRITICAL),
        "warning": sum(1 for x in failed if x.severity == WARNING),
        "compliance_pct": round(100 * (total - len(failed)) / total, 1) if total else 100.0,
    }
