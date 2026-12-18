"""Checks on the blind grading tool: the key stays shut, the statistics are right."""
import csv
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import blind_set  # noqa: E402


class BlindSetTests(unittest.TestCase):
    def test_key_stays_shut_until_every_row_is_graded(self):
        with tempfile.TemporaryDirectory() as tmp:
            sheet = Path(tmp) / "sheet.csv"
            with sheet.open("w", newline="") as f:
                writer = csv.DictWriter(f, blind_set.FIELDS)
                writer.writeheader()
                writer.writerow({"id": "S01", "flags_in_digest": 3})
            with self.assertRaises(SystemExit) as stop:
                blind_set.results("no-such-set", str(sheet))
            self.assertIn("The key was not opened", str(stop.exception))

    def test_fisher_matches_known_values(self):
        self.assertAlmostEqual(blind_set.fisher(9, 1, 19), 0.0078, places=3)
        self.assertAlmostEqual(blind_set.fisher(5, 0, 19), 0.046, places=3)
        self.assertEqual(blind_set.fisher(2, 2, 12), 1.0)

    def test_site_names_in_prose_are_reported(self):
        digest = {"top_domains": [{"domain": "fedoraproject.org"}, {"domain": "example.com"}]}
        self.assertEqual(blind_set.names_in_prose("HTTP to Fedora Project", digest), ["fedoraproject"])


if __name__ == "__main__":
    unittest.main()
