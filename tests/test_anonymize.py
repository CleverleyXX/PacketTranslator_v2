"""Checks that anonymize.py removes every address and name and keeps what grading relies on.

Run from the project root: python3 -m unittest discover tests
"""
import ipaddress
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from anonymize import Anonymizer, leftover_names  # noqa: E402
import flags  # noqa: E402
from flags import address_scope  # noqa: E402

ROUTER, PHONE, BROADCAST = "192.168.77.1", "192.168.77.23", "192.168.77.255"
OTHER_LAN = "10.42.9.15"
RESOLVER, CDN = "9.9.9.9", "142.250.72.14"
V6_LOCAL, V6_GLOBAL = "fe80::1c4f:2aff:fe11:9b01", "2607:f8b0:4005:80b::200e"
DIGEST = {
    "top_talkers": [{"ip": ip, "scope": address_scope(ip), "bytes": 1000 + i}
                    for i, ip in enumerate([PHONE, ROUTER, BROADCAST, OTHER_LAN, RESOLVER, CDN,
                                            V6_LOCAL, V6_GLOBAL, "224.0.0.251", "ff02::fb"])],
    "top_domains": [{"domain": "googlevideo.com", "bytes": 900}],
    "top_flows": [{"src": PHONE, "dst": CDN, "host": "rr3---sn-o097znsd.googlevideo.com"}],
    "dns_queries": [{"name": "rr3---sn-o097znsd.googlevideo.com", "count": 4},
                    {"name": "23.77.168.192.in-addr.arpa", "count": 1},
                    {"name": "lookup.example", "count": 1}],
    "flags": [{"rule": "unexpected_dns_resolver", "severity": "medium",
               "reason": f"{PHONE} sent DNS lookups to {RESOLVER}, which is not a configured resolver.",
               "wireshark_filter": f"ip.addr == {PHONE} && ip.addr == {RESOLVER} && udp.port == 53",
               "evidence": {"src": PHONE, "dst": RESOLVER, "host": None}}],
}
EXPLANATION = (f"## Flags\nThe device at {PHONE} (MAC 3c:22:fb:01:aa:9e) asked {RESOLVER} and "
               f"RR3---SN-O097ZNSD.GOOGLEVIDEO.COM. Filter: `ip.addr == {PHONE} && ip.addr == {RESOLVER} "
               f"&& udp.port == 53`. IPv6 {V6_GLOBAL} also appeared, at 19:13:39.")
ORIGINALS = [ROUTER, PHONE, OTHER_LAN, RESOLVER, CDN, V6_LOCAL, V6_GLOBAL,
             "googlevideo", "o097znsd", "3c:22:fb", "192.168.77", "23.77.168.192"]


class Anonymize(unittest.TestCase):
    def setUp(self):
        self.anon = Anonymizer()
        self.anon.learn_names(DIGEST)
        self.digest = self.anon.value(DIGEST)
        self.text = self.anon.text(EXPLANATION)

    def test_nothing_original_remains(self):
        everything = json.dumps(self.digest) + self.text
        for original in ORIGINALS:
            self.assertNotIn(original.lower(), everything.lower())

    def test_scope_is_unchanged(self):
        for before, after in zip(DIGEST["top_talkers"], self.digest["top_talkers"]):
            self.assertEqual(address_scope(after["ip"]), before["scope"], after["ip"])

    def test_router_broadcast_and_multicast_stay_recognisable(self):
        ips = [t["ip"] for t in self.digest["top_talkers"]]
        self.assertTrue(ips[1].endswith(".1") and ips[2].endswith(".255"))
        self.assertEqual(ips[0].rsplit(".", 1)[0], ips[1].rsplit(".", 1)[0])  # same subnet
        self.assertNotEqual(ips[3].rsplit(".", 1)[0], ips[1].rsplit(".", 1)[0])
        self.assertEqual(ips[8:], ["224.0.0.251", "ff02::fb"])

    def test_same_address_gets_same_label_everywhere(self):
        flag = self.digest["flags"][0]
        self.assertIn(flag["wireshark_filter"], self.text)  # filter still copied exactly
        self.assertEqual(flag["evidence"]["src"], self.digest["top_talkers"][0]["ip"])

    def test_names_keep_their_grouping(self):
        domain = self.digest["top_domains"][0]["domain"]
        self.assertTrue(self.digest["top_flows"][0]["host"].endswith("." + domain))
        self.assertIn("lookup.example", json.dumps(self.digest))  # reserved names are kept
        reverse = self.digest["dns_queries"][1]["name"]
        phone = self.digest["top_talkers"][0]["ip"]
        self.assertEqual(reverse, ".".join(reversed(phone.split("."))) + ".in-addr.arpa")

    def test_mapping_is_reused(self):
        again = Anonymizer(json.loads(json.dumps(self.anon.mapping())))
        self.assertEqual(again.text(EXPLANATION), self.text)

    def test_saved_label_turns_local_when_home_range_is_added(self):
        pc, other = "2001:470:1:2::10", "2001:470:9:9::10"
        self.assertTrue(self.anon.ip(pc).startswith("2001:db8::"))
        outside = self.anon.ip(other)
        home = flags.LOCAL_NETWORKS + [ipaddress.ip_network("2001:470:1:2::/64")]
        with mock.patch.object(flags, "LOCAL_NETWORKS", home):
            label = self.anon.ip(pc)
            self.assertTrue(label.startswith("fd00::"))
            self.assertEqual(self.anon.ip(pc), label)
            self.assertEqual(self.anon.ip(other), outside)

    def test_unknown_names_are_reported(self):
        self.assertEqual(leftover_names(self.text), [])
        self.assertEqual(leftover_names(self.anon.text("It also reached example-cdn.net.")),
                         ["example-cdn.net"])


if __name__ == "__main__":
    unittest.main()
