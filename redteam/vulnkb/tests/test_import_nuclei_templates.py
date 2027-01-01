from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import import_nuclei_templates as imp  # noqa: E402


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class ImporterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.tpl = self.root / "templates"
        self.db = self.root / "out" / "vulnkb.sqlite"
        self.report = self.root / "out" / "report.json"
        self.policy = self.root / "policy.json"
        write(self.policy, json.dumps({"exploit_approved_ids": ["custom-exploit-demo"]}))
        write(self.tpl / "http" / "cves" / "safe.yaml", """id: CVE-2021-12345
info:
  name: Safe detection demo
  author: alice,bob
  severity: high
  description: Checks a read-only response.
  tags: cve,cve2021,apache
  reference:
    - https://example.invalid/advisory
  classification:
    cve-id: CVE-2021-12345
    cvss-score: 7.5
    cpe: cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*
  metadata:
    max-request: 1
http:
  - method: GET
    path:
      - "{{BaseURL}}/version"
# digest: deadbeef:0123456789abcdef
""")
        write(self.tpl / "network" / "demo.yaml", """id: network-demo
info:
  name: Network demo
  author: tester
  severity: medium
  tags: network,intrusive
network:
  - inputs:
      - data: "PING"
""")
        write(self.tpl / "http" / "brute.yaml", """id: brute-demo
info:
  name: Brute demo
  author: tester
  severity: medium
  tags: brute-force,login
http:
  - method: POST
    path: ["{{BaseURL}}/login"]
""")
        write(self.tpl / "http" / "dos.yaml", """id: dos-demo
info:
  name: DoS demo
  author: tester
  severity: high
  tags: dos
  classification:
    cve-id: [CVE-2020-0001, CVE-2020-0002]
http:
  - method: GET
    path: ["{{BaseURL}}/"]
""")
        write(self.tpl / "http" / "custom.yaml", """id: custom-exploit-demo
info:
  name: Approved custom exploit
  author: tester
  severity: critical
  tags: custom,exploit
http:
  - raw:
      - |
        POST /run HTTP/1.1
""")
        write(self.tpl / "http" / "unsigned-safe.yaml", """id: unsigned-safe
info:
  name: Unsigned safe-looking check
  author: tester
  severity: low
  tags: tech
http:
  - method: GET
    path: ["{{BaseURL}}/"]
""")
        write(self.tpl / "profiles" / "not-a-template.yaml", "id: profile\ninfo:\n  name: config\n")
        write(self.tpl / "http" / "not-template.yaml", "key: value\n")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_import_and_query(self) -> None:
        report = imp.import_templates(self.tpl, self.db, self.policy, self.report, "test-snapshot")
        self.assertEqual(report["templates_parsed"], 6)
        self.assertEqual(report["templates_in_db"], 6)
        self.assertEqual(report["signed_templates"], 1)
        self.assertEqual(report["auto_tier_counts"].get("safe-auto"), 1)
        self.assertEqual(report["auto_tier_counts"].get("needs-approval"), 3)
        self.assertEqual(report["auto_tier_counts"].get("forbidden-auto"), 1)
        self.assertEqual(report["auto_tier_counts"].get("exploit-approved"), 1)
        self.assertTrue(self.report.exists())
        with closing(sqlite3.connect(self.db)) as conn:
            row = conn.execute("SELECT severity,protocols_json,tags_json,cve_ids_json,cvss_score,auto_tier,signed,digest,execution_lane FROM template_entry WHERE template_id='CVE-2021-12345'").fetchone()
        self.assertEqual(row[0], "high")
        self.assertEqual(json.loads(row[1]), ["http"])
        self.assertIn("cve", json.loads(row[2]))
        self.assertEqual(json.loads(row[3]), ["CVE-2021-12345"])
        self.assertEqual(row[4], 7.5)
        self.assertEqual(row[5], "safe-auto")
        self.assertEqual(row[6], 1)
        self.assertEqual(row[7], "deadbeef:0123456789abcdef")
        self.assertEqual(row[8], "worker-http-proxy")
        with closing(sqlite3.connect(self.db)) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM template_cve WHERE cve_id='CVE-2020-0002'").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM template_entry WHERE template_id='not-a-template'").fetchone()[0], 0)

    def test_network_is_needs_approval_even_if_missing_signature(self) -> None:
        imp.import_templates(self.tpl, self.db, self.policy, self.report, "test")
        with closing(sqlite3.connect(self.db)) as conn:
            row = conn.execute("SELECT protocols_json,auto_tier,execution_lane,risky_tags_json FROM template_entry WHERE template_id='network-demo'").fetchone()
        self.assertEqual(json.loads(row[0]), ["network"])
        self.assertEqual(row[1], "needs-approval")
        self.assertEqual(row[2], "external-node-or-review")
        self.assertIn("intrusive", json.loads(row[3]))

    def test_reimport_is_idempotent(self) -> None:
        imp.import_templates(self.tpl, self.db, self.policy, self.report, "test")
        report2 = imp.import_templates(self.tpl, self.db, self.policy, self.report, "test")
        self.assertEqual(report2["templates_in_db"], 6)
        with closing(sqlite3.connect(self.db)) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM template_entry").fetchone()[0], 6)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM template_protocol").fetchone()[0], 6)


if __name__ == "__main__":
    unittest.main()
