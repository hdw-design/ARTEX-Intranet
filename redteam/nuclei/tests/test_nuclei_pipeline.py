from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

NUCLEI_DIR = Path(__file__).resolve().parents[1]
ROOT = NUCLEI_DIR.parent
sys.path.insert(0, str(NUCLEI_DIR))

import parse_results  # noqa: E402
import plan_nuclei  # noqa: E402
import run_nuclei  # noqa: E402

SCHEMA = ROOT / "vulnkb" / "schema.sql"


def make_db(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path))
    conn.executescript(SCHEMA.read_text(encoding="utf-8"))
    return conn


class NucleiPipelineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = self.root / "vulnkb.sqlite"
        self.conn = make_db(self.db)
        self.conn.execute("INSERT INTO vuln_source(name,version,source_hash,imported_at) VALUES ('nuclei-templates','test','x','now')")
        for tid, protocols, tier, signed in [
            ("safe-one", ["http"], "safe-auto", 1),
            ("risk-one", ["http"], "needs-approval", 1),
            ("approved-one", ["http"], "exploit-approved", 1),
            ("do-not-run", ["http"], "forbidden-auto", 1),
            ("tcp-one", ["tcp"], "needs-approval", 1),
        ]:
            self.conn.execute(
                """INSERT INTO template_entry(template_id,name,severity,protocols_json,tags_json,auto_tier,execution_lane,
                   signed,source_file,source_hash,size_bytes,imported_at,source_name)
                   VALUES (?,?,?,?, '[]', ?, ?, ?, ?, 'h', 1, 'now', 'nuclei-templates')""",
                (tid, tid, "info", json.dumps(protocols), tier,
                 "worker-http-proxy" if protocols == ["http"] else "external-node-or-review", signed, tid + ".yaml"),
            )
        self.conn.commit()
        self.candidates = {
            "scan_id": "scan-test", "task_id": "task-test",
            "candidates": [
                {"cve_id": "CVE-2020-0001", "ip": "192.0.2.10", "port": 8080, "service": "http",
                 "nuclei_templates": [{"template_id": tid} for tid in ("safe-one", "risk-one", "approved-one", "do-not-run")]},
                {"cve_id": "CVE-2020-0002", "ip": "192.0.2.11", "port": 9000, "service": "http",
                 "nuclei_templates": [{"template_id": "tcp-one"}]},
            ],
        }

    def tearDown(self) -> None:
        self.conn.close()
        self.tmp.cleanup()

    def test_plan_tier_gating_and_lanes(self) -> None:
        plan = plan_nuclei.build_plan(self.candidates, self.conn, {"safe-auto"})
        ids = [tid for b in plan["batches"] for tid in b["template_ids"]]
        self.assertEqual(ids, ["safe-one"])
        self.assertEqual(plan["batches"][0]["target"], "http://192.0.2.10:8080")
        self.assertEqual(plan["batches"][0]["lane"], "worker-http-proxy")
        # Explicitly allowing needs/exploit tiers still never selects forbidden-auto.
        plan2 = plan_nuclei.build_plan(self.candidates, self.conn, {"safe-auto", "needs-approval", "exploit-approved"})
        ids2 = {tid for b in plan2["batches"] for tid in b["template_ids"]}
        self.assertNotIn("do-not-run", ids2)
        self.assertTrue({"safe-one", "risk-one", "approved-one", "tcp-one"}.issubset(ids2))
        direct = [b for b in plan2["batches"] if b["lane"] == "direct-node"]
        self.assertEqual(direct[0]["target"], "192.0.2.11:9000")
        self.assertEqual(plan2["selection"]["skipped_forbidden_template_refs"], 1)

    def test_parse_results_and_evidence(self) -> None:
        line_ok = json.dumps({
            "template-id": "safe-one", "template-path": "/opt/nuclei-templates/safe-one.yaml",
            "info": {"name": "Safe One", "severity": "info", "tags": ["tech"]},
            "type": "http", "host": "192.0.2.10", "matched-at": "http://192.0.2.10:8080/",
            "ip": "192.0.2.10", "port": "8080", "url": "http://192.0.2.10:8080/",
            "matcher-name": "m1", "extracted-results": ["nginx"], "timestamp": "2026-12-29T20:00:00Z",
            "request": "GET / HTTP/1.1\r\nHost: x\r\n\r\n", "response": "HTTP/1.1 200 OK\r\n\r\nhello",
        })
        raw = self.root / "nuclei.jsonl"
        raw.write_text(line_ok + "\nnot-json\n", encoding="utf-8")
        parsed = parse_results.parse_jsonl(raw)
        self.assertEqual(len(parsed["results"]), 1)
        self.assertEqual(len(parsed["parse_errors"]), 1)
        rec = parsed["results"][0]
        self.assertEqual(rec["template_id"], "safe-one")
        self.assertEqual(rec["port"], 8080)
        self.assertEqual(rec["extracted_results"], ["nginx"])
        self.assertTrue(rec["has_request"] and rec["has_response"])
        self.assertEqual(rec["status"], "observed_unverified")
        self.assertEqual(len(rec["request_sha256"]), 64)
        self.conn.execute("INSERT INTO nuclei_run(run_id,scan_id,task_id,mode,status,started_at,run_dir) VALUES ('run-test','scan-test','task-test','test','running','now',?)", (str(self.root),))
        n = parse_results.write_nuclei_evidence(self.conn, "run-test", "b0001", "scan-test", "task-test", parsed["results"])
        self.assertEqual(n, 1)
        row = self.conn.execute("SELECT template_id,status,has_response FROM nuclei_evidence WHERE run_id='run-test'").fetchone()
        self.assertEqual(row, ("safe-one", "observed_unverified", 1))

    def test_command_builder_uses_list_flag_and_signed_only(self) -> None:
        args = run_nuclei.build_nuclei_args(["safe-one"], "targets.txt", "nuclei.jsonl", 20, 10, 5, 10, 1, None)
        self.assertIn("-l", args)
        self.assertNotIn("-u", args)
        self.assertIn("-dut", args)
        self.assertIn("-duc", args)
        self.assertIn("-ni", args)
        self.assertEqual(args[args.index("-id") + 1], "safe-one")
        with self.assertRaises(ValueError):
            run_nuclei.build_nuclei_args(["bad id; rm"], "t", "o", 1, 1, 1, 1, 1, None)


if __name__ == "__main__":
    unittest.main()

