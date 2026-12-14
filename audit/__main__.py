"""python -m audit  -  compare NetBox with running configs, print a report,
optionally ship findings to Elasticsearch, exit 1 when the gate fails."""
from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .checks import CRITICAL, WARNING, audit_device, summarize
from .elastic import ElasticClient, ElasticError
from .netbox import NetBoxClient, NetBoxError
from .parse import parse_config


def load_configs(config_dir: Path) -> dict[str, dict]:
    out = {}
    for p in sorted(config_dir.glob("*.conf")):
        out[p.stem] = parse_config(p.read_text(encoding="utf-8"))
    return out


def run(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m audit", description=__doc__)
    ap.add_argument("--netbox-url", default=os.environ.get("NETBOX_URL"))
    ap.add_argument("--token", default=os.environ.get("NETBOX_TOKEN"),
                    help="NetBox API token (env NETBOX_TOKEN). Never pass it on a shared shell history.")
    ap.add_argument("--configs", default="configs", type=Path, help="folder of <device>.conf snapshots")
    ap.add_argument("--status", default="active", help="NetBox device status to audit")
    ap.add_argument("--es-url", default=os.environ.get("ES_URL"), help="Elasticsearch URL (optional)")
    ap.add_argument("--es-api-key", default=os.environ.get("ES_API_KEY"))
    ap.add_argument("--json-out", type=Path, help="write all findings as JSON")
    ap.add_argument("--fail-on", choices=[CRITICAL, WARNING, "none"], default=CRITICAL,
                    help="exit 1 if a failed check has this severity or worse")
    a = ap.parse_args(argv)

    if not a.netbox_url or not a.token:
        ap.error("--netbox-url and --token (or NETBOX_URL / NETBOX_TOKEN) are required")
    if not a.configs.is_dir():
        ap.error(f"config folder not found: {a.configs}")

    try:
        intended = NetBoxClient(a.netbox_url, a.token).intended_state(status=a.status)
    except NetBoxError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2

    running = load_configs(a.configs)
    findings = []
    for dev in intended:
        findings.extend(audit_device(dev, running.get(dev["name"])))
    not_in_netbox = sorted(set(running) - {d["name"] for d in intended})

    run_id = uuid.uuid4().hex[:12]
    now = datetime.now(timezone.utc)
    docs = [{**f.to_doc(), "@timestamp": now.isoformat(), "run_id": run_id} for f in findings]

    # ---- report -------------------------------------------------------------
    s = summarize(findings)
    print(f"NetBox audit run {run_id}: {len(intended)} devices, {s['checks']} checks, "
          f"{s['passed']} passed, {s['failed']} failed "
          f"({s['critical']} critical, {s['warning']} warning), compliance {s['compliance_pct']}%")
    for f in findings:
        if f.status == "fail":
            where = f"{f.device}" + (f" {f.interface}" if f.interface else "")
            print(f"  [{f.severity.upper():8}] {where:12} {f.check:18} expected={f.expected} actual={f.actual}")
    for name in not_in_netbox:
        print(f"  [NOTE    ] config found for '{name}' but no {a.status} device in NetBox")

    if a.json_out:
        a.json_out.write_text(json.dumps({"run_id": run_id, "summary": s, "findings": docs}, indent=2))

    if a.es_url:
        es = ElasticClient(a.es_url, a.es_api_key)
        index = f"netbox-audit-{now:%Y.%m.%d}"
        try:
            es.put_template()
            n = es.bulk_index(index, docs)
            print(f"Shipped {n} findings to {index}")
        except ElasticError as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 2

    if a.fail_on == "none":
        return 0
    levels = {CRITICAL} if a.fail_on == CRITICAL else {CRITICAL, WARNING}
    return 1 if any(f.status == "fail" and f.severity in levels for f in findings) else 0


if __name__ == "__main__":
    sys.exit(run())
