"""One test per problem found in the code review of 2026-12-17, so none comes back.

Run from the project root: python3 -m unittest discover tests
"""
import csv
import http.client
import json
import sys
import tempfile
import threading
import unittest
from collections import Counter
from contextlib import redirect_stdout
from http.server import ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import dpkt  # noqa: E402
import requests  # noqa: E402

import anonymize  # noqa: E402
import blind_set  # noqa: E402
import config  # noqa: E402
import parse_pcap  # noqa: E402
import review  # noqa: E402
import run_pipeline  # noqa: E402
import run_record  # noqa: E402
import scorecard  # noqa: E402

MODELS = ["phi4:14b", "qwen3:14b"]


def digest_of(flags: int, host: str = "somesite.org") -> dict:
    return {"source_pcap": "cap.pcap", "top_domains": [{"domain": host, "bytes": 5}], "top_flows": [],
            "dns_queries": [], "flags": [{"rule": "r", "severity": "low", "reason": "x", "evidence": {},
                                          "wireshark_filter": f"tcp.port == {i}"} for i in range(flags)]}


class TempOutput(unittest.TestCase):
    """Points every output folder at a temporary one."""
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name) / "output"
        self.out.mkdir()
        for target, name, value in (
                (config, "OUTPUT_DIR", self.out), (config, "RUNS_DIR", Path(tmp.name) / "runs"),
                (config, "LOGS_DIR", Path(tmp.name) / "logs"),
                (anonymize, "ANON_DIR", self.out / "anon"),
                (anonymize, "MAPPING_FILE", self.out / "anon" / "mapping.json"),
                (review, "BLIND", self.out / "blind")):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def write(self, capture: str, model: str, digest: dict, sent: dict | None = None, text: str = "reply") -> Path:
        (self.out / f"digest_{capture}.json").write_text(json.dumps(digest))
        metrics = {"digest": f"digest_{capture}.json", "model": model, "run_at": "2026-12-17T10:00:00",
                   "truncated": False}
        if sent:
            folder = run_record.run_folder(metrics, capture)
            folder.mkdir(parents=True)
            (folder / "2_digest.json").write_text(json.dumps(sent))
        path = self.out / f"explain_{capture}_{model.replace(':', '-')}.json"
        path.write_text(json.dumps({"metrics": metrics, "explanation": text}))
        return path


class ReviewServer(TempOutput):
    def setUp(self):
        super().setUp()
        self.items = [{"capture": "c1", "digest": digest_of(1),
                       "answers": [{"label": "A", "model": "qwen3:14b", "text": "reply"}]}]

    def start(self, mode="owner", lan=False) -> int:
        server = ThreadingHTTPServer(("127.0.0.1", 0), review.make_handler(self.items, mode, "t", lan))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def call(self, port, method, path, host, body=None, **headers):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(method, path, body=json.dumps(body) if body else None, headers={"Host": host, **headers})
        reply = conn.getresponse()
        data = reply.read()
        conn.close()
        return reply.status, data

    def test_other_websites_are_refused(self):
        port = self.start()
        here = f"127.0.0.1:{port}"
        self.assertEqual(self.call(port, "GET", "/api/items", here)[0], 200)
        self.assertEqual(self.call(port, "GET", "/api/items", f"localhost:{port}")[0], 200)
        self.assertEqual(self.call(port, "GET", "/api/items", f"evil.example:{port}")[0], 403)
        grade = {"capture": "c1", "label": "A", "fields": {"comments": "x"}}
        js = {"Content-Type": "application/json"}
        self.assertEqual(self.call(port, "POST", "/api/grade", here, grade, Origin="http://evil.example", **js)[0], 403)
        self.assertEqual(self.call(port, "POST", "/api/grade", here, grade, **{"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(self.call(port, "POST", "/api/grade", here, grade, Origin=f"http://{here}", **js)[0], 200)

    def test_lan_mode_accepts_an_address_but_not_a_name(self):
        self.assertTrue(review.host_allowed("192.168.77.5:8480", 8480, lan=True))
        self.assertFalse(review.host_allowed("192.168.77.5:8480", 8480, lan=False))
        self.assertFalse(review.host_allowed("evil.example:8480", 8480, lan=True))

    def test_participant_save_keeps_earlier_grades(self):
        path = review.sheet_path("blind", "t")
        review.save_grade(path, {"capture": "c1", "label": "A", "A_intrinsic_errors": "3"})
        port = self.start("participant")
        sent = {"capture": "c1", "label": "A", "fields": {"E_clarity_1_to_5": "4", "A_intrinsic_errors": ""}}
        status, _ = self.call(port, "POST", "/api/grade", f"127.0.0.1:{port}", sent,
                              **{"Content-Type": "application/json"})
        row = review.read_sheet(path)[("c1", "A")]
        self.assertEqual((status, row["A_intrinsic_errors"], row["E_clarity_1_to_5"]), (200, "3", "4"))
        self.assertNotIn('?(el.value??""):""', review.PAGE)  # the page must not send fields it does not show

    def test_blind_chat_does_not_name_the_model(self):
        for text in ("I am Qwen, made by Alibaba Cloud.", "I'm Phi-4 from Microsoft", "phi4"):
            self.assertEqual(review.shown_answer(text, "blind"), review.WITHHELD)
            self.assertEqual(review.shown_answer(text, "owner"), text)
        self.assertEqual(review.shown_answer("Two flags were found.", "participant"), "Two flags were found.")


class Anonymizing(TempOutput):
    def test_ipv6_address_before_a_colon(self):
        anon = anonymize.Anonymizer()
        for address in ("2a02:1234:5678:9abc::5", "2a02:1234:5678:9abc:1:2:3:4", "fe80::1c2b:3d4e:5f60:7a8b"):
            for text in (f"SNMP to {address}: low", f"- {address}:", f"`{address}`", f"({address})", f"{address}."):
                self.assertNotIn(address, anon.text(text), text)
        self.assertEqual(anon.text("at 08:14:46: ok, ff02::fb: multicast"), "at 08:14:46: ok, ff02::fb: multicast")

    def test_blind_set_records_the_stand_ins_it_gives_out(self):
        self.write("c1", MODELS[0], digest_of(1, "firstsite.org"))
        (self.out.parent / "docs").mkdir()
        (self.out.parent / "docs" / "scorecard.md").write_text("### A. Intrinsic\n## Comparing the models\n")
        with redirect_stdout(StringIO()):
            blind_set.build("t", ["c1"])
        given = json.loads((self.out / "blind_grade_t_KEY_do_not_open" / "mapping.json").read_text())["domains"]
        self.assertNotIn(anonymize.load().name("othersite.org"), given.values())


class Parsing(unittest.TestCase):
    def test_dns_answer_with_a_wrong_length_is_skipped(self):
        def reply(kind, rdata):
            name = b"\x01a\x04test\x00"
            return SimpleNamespace(data=b"\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + name + b"\x00\x01\x00\x01"
                                   + name + kind.to_bytes(2) + b"\x00\x01\x00\x00\x00\x3c"
                                   + len(rdata).to_bytes(2) + rdata)
        names = {}
        for kind in (dpkt.dns.DNS_A, dpkt.dns.DNS_AAAA):
            for size in (0, 4, 5, 6, 16, 17):
                parse_pcap._record_dns(reply(kind, bytes(range(1, size + 1))), Counter(), names)
        self.assertEqual(set(names), {"1.2.3.4", "102:304:506:708:90a:b0c:d0e:f10"})


class Scoring(TempOutput):
    def test_labels_and_copies_never_change(self):
        for capture in (f"c{i}" for i in range(12)):
            self.write(capture, "qwen3:14b", digest_of(2))
        paths = lambda: sorted(self.out.glob("explain_*.json"))  # noqa: E731
        with redirect_stdout(StringIO()):
            scorecard.write_sheet("one", paths())
            before = {p.name: p.read_text() for p in (self.out / "blind").glob("c*")}
            for capture in (f"c{i}" for i in range(12)):
                self.write(capture, "phi4:14b", digest_of(2), text="other reply")
            scorecard.write_sheet("two", paths())
        key = list(csv.DictReader((self.out / "blind" / "key.csv").read_text().splitlines()))
        self.assertEqual({r["label"] for r in key if r["model"] == "qwen3:14b"}, {"A"})
        self.assertEqual(len(key), 24)
        for name, text in before.items():
            self.assertEqual((self.out / "blind" / name).read_text(), text)

    def test_scored_against_the_digest_the_model_received(self):
        path = self.write("c1", MODELS[0], digest_of(5), sent=digest_of(2), text="`tcp.port == 0` `tcp.port == 1`")
        row = scorecard.auto_row(path)
        self.assertEqual((row["flags_in_digest"], row["filters_copied_exactly"]), (2, 2))

    def test_fisher_with_unequal_groups(self):
        self.assertAlmostEqual(blind_set.fisher(1, 9, 10, 10), blind_set.fisher(1, 9, 10))
        self.assertAlmostEqual(blind_set.fisher(0, 3, 3, 4), 5 / 35, places=6)
        self.assertGreater(blind_set.fisher(1, 12, 11, 12), 0)


class Pipeline(TempOutput):
    def test_a_failed_explanation_is_retried(self):
        pcap = Path("cap1.pcap")
        (self.out / "digest_cap1.json").write_text("{}")
        self.assertEqual(run_pipeline.missing_models(pcap, MODELS), MODELS)
        (self.out / "explain_cap1_phi4-14b.json").write_text("{}")
        self.assertEqual(run_pipeline.missing_models(pcap, MODELS), ["qwen3:14b"])
        self.assertEqual(run_pipeline.missing_models(pcap, []), [])

    def test_one_failure_does_not_stop_the_batch(self):
        tried = []

        def explain(digest_path, model):
            tried.append((digest_path.stem, model))
            raise requests.ConnectionError("Ollama is down")
        caps = self.out.parent / "captures"
        caps.mkdir()
        for name in ("pi_1", "pi_2"):
            (caps / f"{name}.pcap").write_bytes(b"")
            (self.out / f"digest_{name}.json").write_text("{}")
        with mock.patch.object(config, "CAPTURES_DIR", caps), mock.patch.object(config, "CAPTURE_GLOB", "*.pcap"), \
                mock.patch.object(run_pipeline.explain, "explain", explain), redirect_stdout(StringIO()), \
                self.assertRaises(SystemExit) as stop:
            run_pipeline.main(["--new"])
        self.assertEqual([t[0] for t in tried], ["digest_pi_1", "digest_pi_2"])
        self.assertIn("2 of 2 captures not finished", str(stop.exception))


if __name__ == "__main__":
    unittest.main()
