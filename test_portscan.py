import csv
import tempfile
import unittest
from pathlib import Path
import portscan as scanner


class FeatureTests(unittest.TestCase):
    def test_version_boundaries(self):
        for v in ("8.4p1", "9.8p1", "9.7p2"):
            self.assertEqual(scanner.vulnerability_info("SSH-2.0-OpenSSH_" + v)["cve_candidates"], [])
        for v in ("8.5p1", "9.7p1"):
            self.assertIn("CVE-2024-6387", scanner.vulnerability_info("SSH-2.0-OpenSSH_" + v)["cve_candidates"])
        self.assertEqual(len(scanner.vulnerability_info("Server: Apache/2.4.49")["cve_candidates"]), 2)
        self.assertEqual(scanner.vulnerability_info("Apache/2.4.50")["cve_candidates"], ["CVE-2021-42013"])
        for b in ("Apache/2.4.51", "Apache/2.4.490", "", "unidentified"):
            self.assertEqual(scanner.vulnerability_info(b)["cve_candidates"], [])

    def test_row_and_csv(self):
        row = scanner.build_row("127.0.0.1", 5000, "Server: Apache/2.4.49")
        self.assertTrue(row["korea_checks"])
        self.assertIn("CVE-2021-41773", row["cve_candidates"])
        self.assertIn("한국 환경 점검", scanner.explain(row, True))
        evil = scanner.build_row("127.0.0.1", 80, "=1+1")
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "r.csv"
            scanner.save_csv([row, evil], path)
            self.assertTrue(path.read_bytes().startswith(b"\xef\xbb\xbf"))
            with path.open(encoding="utf-8-sig", newline="") as f:
                rows = list(csv.DictReader(f))
        self.assertEqual(len(rows), 2)
        self.assertIn("'=1+1", [r["banner"] for r in rows])

    def test_presets_and_table(self):
        self.assertTrue({5000, 5001, 554, 37777, 7547}.issubset(scanner.KOREA_PORTS))
        self.assertGreater(len(scanner.PORT_INFO), 45)
        for p in scanner.KOREA_PORTS:
            self.assertIn(p, scanner.PORT_INFO)


if __name__ == "__main__":
    unittest.main()
