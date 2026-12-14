"""Unit + integration tests. Runs with `python -m unittest` or `pytest`."""
from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from audit.__main__ import run
from audit.checks import audit_device, summarize
from audit.elastic import ElasticClient, ElasticError
from audit.netbox import NetBoxClient, NetBoxError, auth_header
from audit.parse import parse_config
from tests.fakes import TOKEN, FakeElastic, FakeNetBox

ROOT = Path(__file__).resolve().parent.parent
CONFIGS = ROOT / "configs"


def fails(findings):
    return {(f.device, f.check, f.interface) for f in findings if f.status == "fail"}


class TestParser(unittest.TestCase):
    def test_frr_config(self):
        c = parse_config((CONFIGS / "r3.conf").read_text())
        self.assertEqual(c["hostname"], "r3")
        self.assertEqual(c["bgp_asn"], 65030)
        self.assertTrue(c["interfaces"]["eth1"]["shutdown"])
        self.assertFalse(c["interfaces"]["eth2"]["shutdown"])
        self.assertEqual(c["interfaces"]["lo"]["ips"], ["10.255.0.3/32"])

    def test_ios_style_mask_is_converted(self):
        c = parse_config("hostname sw1\ninterface Vlan10\n ip address 10.0.10.1 255.255.255.0\n no shutdown\n!\n")
        self.assertEqual(c["interfaces"]["Vlan10"]["ips"], ["10.0.10.1/24"])
        self.assertFalse(c["interfaces"]["Vlan10"]["shutdown"])

    def test_lines_after_block_do_not_leak_into_interface(self):
        c = parse_config("interface eth1\n ip address 10.0.0.1/30\n!\nrouter bgp 1\n neighbor 10.0.0.2 remote-as 2\n")
        self.assertEqual(c["interfaces"]["eth1"]["ips"], ["10.0.0.1/30"])
        self.assertEqual(c["bgp_asn"], 1)


class TestChecks(unittest.TestCase):
    INTENDED = {"name": "r9", "bgp_asn": 65009, "interfaces": {
        "lo": {"enabled": True, "ips": ["10.255.0.9/32"]},
        "eth1": {"enabled": True, "ips": ["10.9.9.1/30"]},
    }}

    def test_clean_device_passes_everything(self):
        running = parse_config("hostname r9\ninterface lo\n ip address 10.255.0.9/32\n!\n"
                               "interface eth1\n ip address 10.9.9.1/30\n!\nrouter bgp 65009\n")
        f = audit_device(self.INTENDED, running)
        self.assertEqual(fails(f), set())
        self.assertEqual(summarize(f)["compliance_pct"], 100.0)

    def test_missing_config_is_one_critical_finding(self):
        f = audit_device(self.INTENDED, None)
        self.assertEqual(len(f), 1)
        self.assertEqual((f[0].check, f[0].severity), ("config_present", "critical"))

    def test_missing_interface_is_flagged(self):
        running = parse_config("hostname r9\ninterface lo\n ip address 10.255.0.9/32\n!\nrouter bgp 65009\n")
        self.assertIn(("r9", "interface_present", "eth1"), fails(audit_device(self.INTENDED, running)))

    def test_ip_compare_ignores_formatting(self):
        # 10.9.9.1/30 written in IOS mask form must still match
        running = parse_config("hostname r9\ninterface lo\n ip address 10.255.0.9 255.255.255.255\n!\n"
                               "interface eth1\n ip address 10.9.9.1 255.255.255.252\n!\nrouter bgp 65009\n")
        self.assertEqual(fails(audit_device(self.INTENDED, running)), set())


class TestNetBoxClient(unittest.TestCase):
    def test_auth_header_v1_and_v2(self):
        self.assertEqual(auth_header("nbt_abc.def"), "Bearer nbt_abc.def")
        self.assertEqual(auth_header("0123abcd"), "Token 0123abcd")

    def test_pagination_follows_next_and_keeps_our_host(self):
        with FakeNetBox() as nb:
            c = NetBoxClient(nb.url, TOKEN, page_size=2)
            ifaces = c.get_all("dcim/interfaces")
            self.assertEqual(len(ifaces), 11)           # r1-r3: 3 each, r4 and r5: 1 each
            self.assertEqual(len(nb.requests), 6)       # 11 rows at 2 per page
            # every request reached our server even though "next" named netbox.internal
            self.assertTrue(all(r.startswith("/api/dcim/interfaces/") for r in nb.requests))

    def test_bad_token_fails_fast_without_retry(self):
        with FakeNetBox() as nb:
            c = NetBoxClient(nb.url, "nbt_wrong.token", retries=3, backoff=0)
            with self.assertRaises(NetBoxError) as e:
                c.devices()
            self.assertIn("403", str(e.exception))
            self.assertEqual(len(nb.requests), 1)

    def test_retries_on_503_then_succeeds(self):
        with FakeNetBox(fail_first=2) as nb:
            c = NetBoxClient(nb.url, TOKEN, retries=2, backoff=0)
            self.assertEqual(len(c.devices()), 4)        # r5 is planned, filtered out
            self.assertEqual(len(nb.requests), 3)

    def test_gives_up_after_retries(self):
        with FakeNetBox(fail_first=10) as nb:
            c = NetBoxClient(nb.url, TOKEN, retries=1, backoff=0)
            with self.assertRaises(NetBoxError):
                c.devices()
            self.assertEqual(len(nb.requests), 2)

    def test_unreachable_netbox(self):
        c = NetBoxClient("http://127.0.0.1:9", TOKEN, retries=0, timeout=1)
        with self.assertRaises(NetBoxError):
            c.devices()

    def test_intended_state_joins_ips_to_interfaces(self):
        with FakeNetBox() as nb:
            state = {d["name"]: d for d in NetBoxClient(nb.url, TOKEN).intended_state()}
        self.assertEqual(sorted(state), ["r1", "r2", "r3", "r4"])
        self.assertEqual(state["r2"]["interfaces"]["eth2"]["ips"], ["10.1.23.2/29"])
        self.assertEqual(state["r3"]["bgp_asn"], 65003)


class TestElastic(unittest.TestCase):
    def test_bulk_sends_ndjson_and_template(self):
        with FakeElastic() as es:
            c = ElasticClient(es.url)
            c.put_template()
            n = c.bulk_index("netbox-audit-test", [{"device": "r1"}, {"device": "r2"}])
            self.assertEqual(n, 2)
            self.assertEqual(len(es.docs["netbox-audit-test"]), 2)
            self.assertEqual(es.content_types, ["application/x-ndjson"])
            self.assertIn("netbox-audit", es.templates)

    def test_partial_bulk_failure_is_not_silent(self):
        # _bulk returns HTTP 200 even when some documents fail
        with FakeElastic(reject_field="bad") as es:
            c = ElasticClient(es.url)
            with self.assertRaises(ElasticError) as e:
                c.bulk_index("netbox-audit-test", [{"device": "r1"}, {"device": "r2", "bad": 1}])
            self.assertIn("1 of 2", str(e.exception))


class TestEndToEnd(unittest.TestCase):
    def _run(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = run(list(extra))
        return code, out.getvalue(), err.getvalue()

    def test_full_run_finds_exactly_the_planted_drift(self):
        with FakeNetBox() as nb, FakeElastic() as es, tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "f.json"
            code, out, _ = self._run("--netbox-url", nb.url, "--token", TOKEN, "--configs", str(CONFIGS),
                                     "--es-url", es.url, "--json-out", str(out_json))
            data = json.loads(out_json.read_text())
            shipped = [d for docs in es.docs.values() for d in docs]

        self.assertEqual(code, 1, out)
        got = {(d["device"], d["check"], d.get("interface")) for d in data["findings"] if d["status"] == "fail"}
        self.assertEqual(got, {
            ("r2", "interface_ip", "eth2"),        # re-addressed by hand
            ("r2", "undocumented_ip", "eth2"),     # ...so its new IP is undocumented
            ("r2", "undocumented_ip", "eth9"),     # test interface never documented
            ("r3", "bgp_asn", None),               # wrong ASN
            ("r3", "interface_enabled", "eth1"),   # shut down by hand
            ("r4", "config_present", None),        # active in NetBox, no config
        })
        self.assertEqual(len(shipped), len(data["findings"]))
        self.assertTrue(all("@timestamp" in d and d["run_id"] == data["run_id"] for d in shipped))
        self.assertNotIn("r5", out)                # planned devices are not audited

    def test_fail_on_none_always_exits_zero(self):
        with FakeNetBox() as nb:
            code, _, _ = self._run("--netbox-url", nb.url, "--token", TOKEN,
                                   "--configs", str(CONFIGS), "--fail-on", "none")
        self.assertEqual(code, 0)

    def test_netbox_down_exits_2(self):
        code, _, err = self._run("--netbox-url", "http://127.0.0.1:9", "--token", TOKEN,
                                 "--configs", str(CONFIGS))
        self.assertEqual(code, 2)
        self.assertIn("cannot reach NetBox", err)


if __name__ == "__main__":
    unittest.main()
