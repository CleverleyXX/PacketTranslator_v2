"""Checks the parser, digest and flag rules against a capture with a known answer.

Run from the project root: python3 -m unittest discover tests
"""
import json
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import config  # noqa: E402
import make_synthetic_capture as synthetic  # noqa: E402
from digester import build_digest  # noqa: E402
from flags import address_scope, detect_flags  # noqa: E402
from parse_pcap import parse_pcap  # noqa: E402


class SyntheticCapture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # The expected flags assume these values, whatever config_local.py says.
        config.ALLOWED_DNS_RESOLVERS = synthetic.ALLOWED_DNS_RESOLVERS
        cls.tmp = tempfile.TemporaryDirectory()
        cls.pcap = Path(cls.tmp.name) / "synthetic.pcap"
        cls.packet_count = synthetic.write_capture(cls.pcap)
        cls.result = parse_pcap(cls.pcap)
        cls.flags, cls.omitted = detect_flags(cls.result.flows)
        cls.digest = build_digest(cls.result)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_every_packet_is_counted_once(self):
        flows = self.result.flows
        self.assertEqual(self.result.total_packets, self.packet_count)
        self.assertEqual(int(flows["packets"].sum()), self.packet_count)
        self.assertEqual(int(flows["bytes"].sum()), self.result.total_bytes)

    def test_flags_match_the_known_answer(self):
        found = Counter((f["rule"], f["severity"], f["evidence"]["src"]) for f in self.flags)
        self.assertEqual(found, Counter(synthetic.EXPECTED_FLAGS))
        self.assertEqual(self.omitted, {})

    def test_slow_scan_is_not_flagged(self):
        self.assertNotIn(synthetic.SLOW_SCANNER, [f["evidence"]["src"] for f in self.flags])

    def test_allowed_resolver_is_not_flagged(self):
        dns_flags = [f for f in self.flags if f["rule"] == "unexpected_dns_resolver"]
        self.assertEqual([f["evidence"]["dst"] for f in dns_flags], ["203.0.113.53"])

    def test_scan_evidence(self):
        scan = next(f for f in self.flags if f["rule"] == "port_scan")
        self.assertEqual(scan["evidence"]["port_count"], 40)
        self.assertEqual(scan["evidence"]["unanswered_flows"], 40)
        self.assertIn("No reply was seen.", scan["reason"])
        sweep = next(f for f in self.flags if f["rule"] == "local_sweep")
        self.assertEqual(sweep["evidence"]["host_count"], 15)
        fan_out = next(f for f in self.flags if f["rule"] == "internet_fan_out")
        self.assertEqual(fan_out["evidence"]["host_count"], 70)
        self.assertNotIn("reply", fan_out["reason"])

    def test_medium_flags_come_first(self):
        severities = [f["severity"] for f in self.flags]
        self.assertEqual(severities, sorted(severities, key=["medium", "low"].index))

    def test_digest_is_valid_json_with_dns_names(self):
        digest = json.loads(self.digest.to_json())
        self.assertEqual(digest["total_packets"], self.packet_count)
        self.assertEqual(len(digest["flags"]), len(synthetic.EXPECTED_FLAGS))
        self.assertIn("lookup.example", [q["name"] for q in digest["dns_queries"]])
        self.assertTrue(all(t["scope"] in ("local", "internet") for t in digest["top_talkers"]))

    def test_wireshark_filter_selects_the_flagged_packets(self):
        try:
            subprocess.run(["tshark", "--version"], capture_output=True, check=True)
        except (FileNotFoundError, subprocess.CalledProcessError):
            self.skipTest("tshark not installed")
        for flag in self.flags:
            if flag["rule"] in ("local_sweep", "internet_fan_out"):
                continue  # their filter is the whole device, wider than the peak window
            out = subprocess.run(["tshark", "-r", str(self.pcap), "-Y", flag["wireshark_filter"]],
                                 capture_output=True, text=True, check=True).stdout
            with self.subTest(rule=flag["rule"]):
                self.assertEqual(len(out.splitlines()), flag["evidence"]["packets"])


class AddressScope(unittest.TestCase):
    def test_scopes(self):
        cases = {
            "192.168.1.20": "local", "10.0.0.5": "local", "fe80::1": "local",
            "8.8.8.8": "internet", "2606:4700::1111": "internet",
            "239.255.255.250": "multicast", "224.0.0.251": "multicast", "ff02::16": "multicast",
            "255.255.255.255": "broadcast", "192.168.1.255": "broadcast",
        }
        for ip, scope in cases.items():
            with self.subTest(ip=ip):
                self.assertEqual(address_scope(ip), scope)


class RunRecord(unittest.TestCase):
    def test_exact_prompt_is_kept_and_never_overwritten(self):
        import explain
        import run_record
        digest = {"total_packets": 5, "flags": []}
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(config, "RUNS_DIR", Path(tmp)), \
                mock.patch.object(run_record, "_ollama_details", return_value={}):
            folders, hashes = [], []
            for model in ("a:1", "b:1", "b:1"):
                request = explain._body(model, digest, 100)
                result = {"request": request, "explanation": "text", "metrics": {
                    "model": model, "run_at": "2026-01-02T03:04:05", "trimmed": "", "truncated": False}}
                folder = run_record.record(result, "cap")
                folders.append(folder)
                hashes.append(json.loads((folder / "run.json").read_text())["prompt_sha256"])
                self.assertEqual((folder / "1_instructions.md").read_text(), explain.SYSTEM_PROMPT)
                self.assertEqual(json.loads((folder / "2_digest.json").read_text()), digest)
                self.assertEqual(json.loads((folder / "request.json").read_text()), request)
            self.assertEqual(len(set(folders)), 3)  # the same model twice in one second keeps both
            self.assertEqual(len(set(hashes)), 1)   # same prompt, whichever model
            self.assertEqual(len((Path(tmp) / "index.csv").read_text().splitlines()), 4)


if __name__ == "__main__":
    unittest.main()


class ContextLimits(unittest.TestCase):
    """The caps of docs/context_limits.md: total flags (B), services (C), budget trimming (F)."""

    @classmethod
    def setUpClass(cls):
        config.ALLOWED_DNS_RESOLVERS = synthetic.ALLOWED_DNS_RESOLVERS
        cls.tmp = tempfile.TemporaryDirectory()
        pcap = Path(cls.tmp.name) / "synthetic.pcap"
        synthetic.write_capture(pcap)
        cls.result = parse_pcap(pcap)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_total_flag_cap_keeps_the_most_severe(self):
        everything, _ = detect_flags(self.result.flows)
        saved = config.FLAG_MAX_TOTAL
        try:
            config.FLAG_MAX_TOTAL = 3
            flags, omitted = detect_flags(self.result.flows)
        finally:
            config.FLAG_MAX_TOTAL = saved
        self.assertEqual(len(flags), 3)
        self.assertEqual(sum(omitted.values()), len(everything) - 3)
        self.assertTrue(all(f["severity"] == "medium" for f in flags))

    def test_services_are_capped_with_an_other_total(self):
        digest = build_digest(self.result)
        named = [k for k in digest.services if not k.startswith("Other (")]
        self.assertLessEqual(len(named), config.TOP_N_SERVICES)
        self.assertEqual(sum(digest.services.values()), digest.total_bytes)
        self.assertTrue(any(k.startswith("Other (") for k in digest.services))

    def test_trim_steps_record_what_they_removed(self):
        import explain
        digest = json.loads(build_digest(self.result).to_json())
        flags_before = len(digest["flags"])
        last_rule = digest["flags"][-1]["rule"]
        self.assertEqual(explain._drop_flag(digest), f"dropped one {last_rule} flag")
        self.assertEqual(len(digest["flags"]), flags_before - 1)
        self.assertEqual(digest["flags_omitted"][last_rule], 1)

        bytes_before = sum(digest["services"].values())
        self.assertIsNotNone(explain._shrink_services(digest))
        self.assertEqual(sum(digest["services"].values()), bytes_before)
        self.assertEqual(len(digest["services"]), 6)  # 5 named + Other

        self.assertEqual(explain._shrink_top_flows(digest), "top_flows cut to 8")
        self.assertIsNone(explain._shrink_top_flows(digest))  # nothing left to cut
        self.assertEqual(explain._summarise(["dropped one x flag"] * 3), ["dropped 3 x flags"])
