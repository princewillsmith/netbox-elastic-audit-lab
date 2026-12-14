# NetBox → config drift audit → Elasticsearch / Kibana

A small network automation tool. NetBox is the **source of truth**. The tool reads
the intended state from the NetBox REST API, compares it with each router's
running config, and ships every result to **Elasticsearch** so drift shows up in
**Kibana**. One check is also written in **PowerShell** for Windows-based ops teams.

```
NetBox REST API ──► python -m audit ──► report + exit code (CI gate)
 (intended state)        ▲        └──► Elasticsearch _bulk ──► Kibana
                         │
           configs/*.conf (running config snapshots)
```

## What it checks

| Check | Severity on fail | Example it catches |
|---|---|---|
| `config_present` | critical | r4 is active in NetBox but no config was collected |
| `bgp_asn` | critical | r3 runs ASN 65030, NetBox says 65003 |
| `interface_present` | critical | an interface with an IP in NetBox is missing on the box |
| `interface_ip` | critical | r2 eth2 was re-addressed by hand |
| `interface_enabled` | warning | r3 eth1 is shut down, NetBox says enabled |
| `undocumented_ip` | warning | r2 eth9 (192.168.99.1/24) was never documented |
| `hostname` | warning | config hostname differs from the NetBox name |

Passes are shipped too, so Kibana can show a compliance rate over time, not
just a list of problems. Devices with status `planned` (r5) are skipped.

## Run it

```bash
make test          # 19 unit + integration tests, no Docker needed
```

Full stack (NetBox 4.7, Elasticsearch, Kibana on localhost):

```bash
make up            # first NetBox start runs migrations, ~2 min
make seed          # load seed/intent.json into NetBox over the API
make audit         # compare, print report, ship findings to Elasticsearch
make kibana        # create the "NetBox audit" data view
make ps            # PowerShell version of the interface_ip check
```

Sample report:

```
NetBox audit run a47e64c66a87: 4 devices, 30 checks, 24 passed, 6 failed (3 critical, 3 warning), compliance 80.0%
  [CRITICAL] r2 eth2      interface_ip       expected=10.1.23.2/29 actual=10.1.23.4/29
  [WARNING ] r2 eth2      undocumented_ip    expected=documented in NetBox actual=10.1.23.4/29
  [WARNING ] r2 eth9      undocumented_ip    expected=documented in NetBox actual=192.168.99.1/24
  [CRITICAL] r3           bgp_asn            expected=65003 actual=65030
  [WARNING ] r3 eth1      interface_enabled  expected=enabled actual=shutdown
  [CRITICAL] r4           config_present     expected=config file actual=missing
```

Exit codes: `0` clean, `1` the gate failed (`--fail-on critical|warning|none`),
`2` NetBox or Elasticsearch could not be reached. That makes it usable as a CI
step or a scheduled job.

## Design choices

- **Standard library only.** No `requests` or `pynetbox`, so it runs on any
  jump host with Python 3.11+.
- **NetBox token handling.** v2 tokens (`nbt_<key>.<token>`, NetBox 4.5+) are
  sent as `Authorization: Bearer`. Legacy v1 tokens use `Token` (removed in 4.7).
- **Pagination.** Follows `next` until the end, but keeps its own host. Behind a
  reverse proxy NetBox can hand back `next` links with an internal hostname.
- **Retries.** 5xx and network errors are retried with backoff. 4xx (bad token,
  bad filter) fail at once, because a retry cannot fix them.
- **Bulk errors are not silent.** Elasticsearch `_bulk` answers HTTP 200 even
  when some documents fail. The client checks the `errors` flag and reports
  the first failure.
- **Index per day** (`netbox-audit-YYYY.MM.DD`) with an index template, so
  `device`, `check`, `status` are keywords you can aggregate on in Kibana.

## Tests

`tests/fakes.py` runs a fake NetBox and a fake Elasticsearch as real HTTP
servers on localhost. The fake NetBox serves `seed/intent.json` in the NetBox
4.x API shape, with pagination, token checks and injected 503s. Tests cover the
parser, each check, pagination, retry and fail-fast behaviour, bulk partial
failures and a full end-to-end run that must find exactly the six planted
drifts. CI runs them on Python 3.11 to 3.13 and runs the PowerShell script
against the fake NetBox.

## Verified

Run end to end on 14 Dec 2026 against real NetBox 4.7 (v2 Bearer token),
Elasticsearch 9.1.0 and Kibana 9.1.0 in Docker: seed is idempotent (second run
creates nothing), the audit finds the same six drifts as the tests, 30 findings
are indexed and aggregate by device and status, and the Kibana data view is created.

## Scope

Lab project. The running configs are snapshot files with planted drift, not
live SSH collection. The next step would be collecting them with Netmiko or
NAPALM, or reading them from a backup tool such as Oxidized.
