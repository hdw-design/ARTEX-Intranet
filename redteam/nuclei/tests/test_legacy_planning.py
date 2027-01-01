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

import plan_nuclei  # noqa: E402

SCHEMA = ROOT / "vulnkb" / "schema.sql"


class LegacyServicePlanningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.conn = sqlite3.connect(str(self.root / "vulnkb.sqlite"))
        self.conn.executescript(SCHEMA.read_text(encoding="utf-8"))
        self.conn.execute(
            "INSERT INTO vuln_source(name,version,source_hash,imported_at) VALUES ('nuclei-templates','test','x','now')"
        )
        for tid, tier in [("safe-legacy", "safe-auto"), ("needs-legacy", "needs-approval"),
                          ("forbidden-legacy", "forbidden-auto")]:
            self.conn.execute(
                """INSERT INTO template_entry(template_id,name,severity,protocols_json,tags_json,auto_tier,execution_lane,
                   signed,source_file,source_hash,size_bytes,imported_at,source_name)
                   VALUES (?,?,?,?, '[]', ?, 'worker-http-proxy', 1, ?, 'h', 1, 'now', 'nuclei-templates')""",
                (tid, tid, "info", json.dumps(["http"]), tier, tid + ".yaml"),
            )
        self.conn.commit()
        self.doc = {
            "scan_id": "scan-legacy-plan",
            "candidates": [],
            "services": [
                {
                    "service_key": "192.0.2.40:80/tcp", "ip": "192.0.2.40", "port": 80, "service": "http",
                    "app_guess": "泛微 e-cology",
                    "nuclei_templates": [
                        {"template_id": "safe-legacy"},
                        {"template_id": "needs-legacy"},
                        {"template_id": "forbidden-legacy"},
                    ],
                }
            ],
        }

    def tearDown(self) -> None:
        self.conn.close()
        self.tmp.cleanup()

    def test_legacy_templates_follow_existing_tier_gate_and_lane(self) -> None:
        plan = plan_nuclei.build_plan(self.doc, self.conn, {"safe-auto"})
        ids = [tid for b in plan["batches"] for tid in b["template_ids"]]
        self.assertEqual(ids, ["safe-legacy"])
        batch = plan["batches"][0]
        self.assertEqual(batch["lane"], "worker-http-proxy")
        self.assertEqual(batch["target"], "http://192.0.2.40:80")
        self.assertEqual(batch["legacy_apps"], ["泛微 e-cology"])
        self.assertEqual(batch["candidate_cves"], [])
        self.assertEqual(plan["selection"]["skipped_tier_template_refs"], 1)
        self.assertEqual(plan["summary"]["legacy_services_with_templates"], 1)

        plan2 = plan_nuclei.build_plan(self.doc, self.conn, {"safe-auto", "needs-approval"})
        ids2 = {tid for b in plan2["batches"] for tid in b["template_ids"]}
        self.assertEqual(ids2, {"safe-legacy", "needs-legacy"})
        self.assertNotIn("forbidden-legacy", ids2)
        self.assertEqual(plan2["selection"]["skipped_forbidden_template_refs"], 1)


if __name__ == "__main__":
    unittest.main()
