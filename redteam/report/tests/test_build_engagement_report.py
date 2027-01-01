from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

REPORT_DIR = Path(__file__).resolve().parents[1]
REDTEAM_DIR = REPORT_DIR.parent
sys.path.insert(0, str(REPORT_DIR))
import build_engagement_report as report  # noqa: E402

SCHEMA = REDTEAM_DIR / "vulnkb" / "schema.sql"


class EngagementReportTests(unittest.TestCase):
    def test_report_counts_from_fixture_db_and_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            redteam = root / "redteam"
            (redteam / "bridge" / "state").mkdir(parents=True)
            (redteam / "scans" / "scan-1").mkdir(parents=True)
            (redteam / "vulnkb" / "data").mkdir(parents=True)
            (redteam / "nuclei" / "runs" / "run-1").mkdir(parents=True)
            (redteam / "vulnkb" / "data" / "vulnkb.sqlite").write_bytes(b"")
            db = redteam / "vulnkb" / "data" / "vulnkb.sqlite"
            conn = sqlite3.connect(str(db))
            conn.executescript(SCHEMA.read_text(encoding="utf-8"))
            conn.execute(
                """INSERT INTO campaign_host(campaign_id,ip,hostname,status,open_ports,
                   candidate_count,evidence_count,updated_at,data_json) VALUES (?,?,?,?,?,?,?,?,?)""",
                ("scan-1", "192.0.2.10", "", "nuclei_observed", 1, 1, 1, "now", "{}"),
            )
            conn.execute(
                "INSERT INTO nuclei_run(run_id,scan_id,status,started_at,finished_at,summary_json,run_dir) VALUES (?,?,?,?,?,?,?)",
                ("run-1", "scan-1", "completed", "now", "now", json.dumps({"total_batches": 1, "total_results": 1}), "redteam/nuclei/runs/run-1"),
            )
            conn.execute(
                """INSERT INTO nuclei_evidence(run_id,batch_id,line_number,scan_id,ip,host,matched_at,
                   raw_jsonl_path,raw_line_sha256,status,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                ("run-1", "b0001", 1, "scan-1", "192.0.2.10", "192.0.2.10", "http://192.0.2.10/",
                 "redteam/nuclei/runs/run-1/b0001/nuclei.jsonl", "a" * 64, "observed_unverified", "now"),
            )
            conn.execute(
                """INSERT INTO evidence(evidence_id,scan_id,host,port,protocol,kind,tool,
                   command_summary,sha256,created_at,source) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                ("ev-ro-1", "scan-1", "192.0.2.10", 445, "tcp", "command_output",
                 "redteam_smb_security", "SMB signing observation", "b" * 64, "now", "bridge"),
            )
            conn.commit()
            conn.close()
            (redteam / "bridge" / "state" / "scan-1.json").write_text(json.dumps({
                "targets": ["192.0.2.10"],
                "normalized_path": "redteam/scans/scan-1/service.normalized.json",
                "candidates_path": "redteam/vulnkb/data/scan-1-candidates.json",
                "plan_path": "redteam/nuclei/runs/scan-1-plan.json",
                "last_run_id": "run-1",
            }), encoding="utf-8")
            (redteam / "scans" / "scan-1" / "service.normalized.json").write_text(json.dumps({
                "stats": {"hosts_total": 1, "hosts_up": 1, "hosts_down": 0, "services_open": 1},
                "hosts": [{"ip": "192.0.2.10", "status": "up", "services": [{"port": 80, "state": "open", "service": "http"}]}],
            }), encoding="utf-8")
            (redteam / "vulnkb" / "data" / "scan-1-candidates.json").write_text(json.dumps({
                "summary": {"candidates": 1, "unique_cves": 1, "with_nuclei_template": 1, "with_exploitdb_ref": 0},
                "candidates": [{"cve_id": "CVE-2020-0001"}],
            }), encoding="utf-8")
            (redteam / "nuclei" / "runs" / "scan-1-plan.json").write_text(json.dumps({
                "summary": {"batches": 1},
                "batches": [{"template_ids": ["CVE-2020-0001"], "templates": [{"template_id": "CVE-2020-0001", "auto_tier": "safe-auto"}]}],
            }), encoding="utf-8")
            (redteam / "nuclei" / "runs" / "run-1" / "run.json").write_text(json.dumps({
                "total_batches": 1, "total_results": 1, "batches": [{"exit_code": 0}],
            }), encoding="utf-8")
            (redteam / "bridge" / "state" / "audit.jsonl").write_text(
                json.dumps({"tool": "redteam_nmap_scan", "phase": "result", "ok": True, "args": {"scan_id": "scan-1"}}) + "\n",
                encoding="utf-8",
            )
            engagement = {
                "engagement_id": "eng-test", "operator": "tester",
                "scope_cidrs": ["192.0.2.10/32"], "allowed_tiers": ["safe-auto"],
                "allow_disruptive": False, "targets": [{"ip": "192.0.2.10", "role": "web"}],
                "artex_url": "http://127.0.0.1:1", "bridge_port": 1,
            }
            old_root = report.REDTEAM_ROOT
            try:
                report.REDTEAM_ROOT = redteam
                result = report.build_report(
                    engagement, project_root=root, db_path=db, scan_ids=["scan-1"],
                    findings=[{"id": 1, "severity": "critical", "status": "pending", "name": "fixture"}],
                    findings_status="fixture", output_dir=root / "out",
                )
            finally:
                report.REDTEAM_ROOT = old_root
            scan = result["scans"][0]
            self.assertEqual(scan["nmap_status"], "services_found")
            self.assertEqual(scan["candidates"]["total"], 1)
            self.assertEqual(scan["plan"]["batches"], 1)
            self.assertEqual(len(scan["nuclei_hits"]), 1)
            self.assertEqual(len(scan["readonly_evidence"]), 1)
            self.assertEqual(result["audit"]["entries"], 1)
            self.assertEqual(result["audit"]["errors"], 0)
            self.assertTrue((root / "out" / "engagement-report.md").is_file())
            self.assertTrue((root / "out" / "engagement-report.json").is_file())
            self.assertTrue((root / "out" / "evidence-index.json").is_file())
            markdown = (root / "out" / "engagement-report.md").read_text(encoding="utf-8")
            self.assertIn("observed_unverified", markdown)
            self.assertIn("scan-1", markdown)
            self.assertIn("AD/SMB 只读覆盖", markdown)
            self.assertIn("redteam_smb_security", markdown)


if __name__ == "__main__":
    unittest.main()
