from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

CAMPAIGN_DIR = Path(__file__).resolve().parents[1]
ROOT = CAMPAIGN_DIR.parent
sys.path.insert(0, str(CAMPAIGN_DIR))
sys.path.insert(0, str(ROOT / "nuclei"))

import campaign  # noqa: E402
import parse_results  # noqa: E402

SCHEMA = ROOT / "vulnkb" / "schema.sql"


class CampaignTests(unittest.TestCase):
    def test_status_progression(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "v.db"
            conn = sqlite3.connect(str(db))
            conn.executescript(SCHEMA.read_text(encoding="utf-8"))
            conn.execute(
                """INSERT INTO asset_candidate(scan_id,service_key,ip,port,protocol,service,product,version,cve_id,
                   confidence,reasons_json,stage,status,created_at)
                   VALUES ('scan-1','192.0.2.10:80/tcp','192.0.2.10',80,'tcp','http','demo','1.0','CVE-2020-0001',
                   'high','[]','L1-safe-auto-template','candidate','now')"""
            )
            conn.commit()
            conn.close()
            assets = {"scan_id": "scan-1", "hosts": [
                {"ip": "192.0.2.10", "hostnames": ["demo"], "services": [{"port": 80, "state": "open", "service": "http"}]},
                {"ip": "192.0.2.11", "hostnames": [], "services": [{"port": 22, "state": "open", "service": "ssh"}]},
                {"ip": "192.0.2.12", "hostnames": [], "services": []},
            ]}
            candidates = {"scan_id": "scan-1", "candidates": [
                {"ip": "192.0.2.10", "port": 80, "cve_id": "CVE-2020-0001"},
            ]}
            state = campaign.init_campaign("lab", assets, candidates, db)
            by_ip = {h["ip"]: h for h in state["hosts"]}
            self.assertEqual(by_ip["192.0.2.10"]["status"], "candidate_found")
            self.assertEqual(by_ip["192.0.2.11"]["status"], "fingerprinted")
            self.assertEqual(by_ip["192.0.2.12"]["status"], "discovered")
            # Simulate an observed Nuclei evidence row -> nuclei_observed, not verified/exploited.
            conn = sqlite3.connect(str(db))
            conn.execute("INSERT INTO nuclei_run(run_id,scan_id,mode,status,started_at,run_dir) VALUES ('r1','scan-1','test','running','now','x')")
            recs = [parse_results.normalize_record({
                "template-id": "t1", "info": {"severity": "info", "name": "T"},
                "ip": "192.0.2.10", "port": 80, "host": "192.0.2.10", "matched-at": "http://192.0.2.10/",
            }, "{}", 1, "x.jsonl")]
            parse_results.write_nuclei_evidence(conn, "r1", "b1", "scan-1", "", recs)
            conn.commit()
            conn.close()
            state2 = campaign.sync_campaign("lab", db)
            by_ip2 = {h["ip"]: h for h in state2["hosts"]}
            self.assertEqual(by_ip2["192.0.2.10"]["status"], "nuclei_observed")
            self.assertEqual(by_ip2["192.0.2.10"]["evidence_count"], 1)
            self.assertFalse(any(h["status"] in {"verified", "exploited", "controlled"} for h in state2["hosts"]))

    def test_unreachable_target_and_no_template_coverage_gap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "v.db"
            conn = sqlite3.connect(str(db))
            conn.executescript(SCHEMA.read_text(encoding="utf-8"))
            conn.close()
            assets = {
                "scan_id": "scan-unreachable",
                "stats": {"hosts_total": 1, "hosts_up": 0, "hosts_down": 1, "services_open": 0},
                "hosts": [],
            }
            candidates = {"scan_id": "scan-unreachable", "candidates": []}
            plan = {"batches": [], "summary": {"batches": 0, "selected_templates": 0, "selected_targets": 0}}
            state = campaign.init_campaign(
                "lab-unreachable", assets, candidates, db, plan=plan, targets=["192.0.2.50"]
            )
            by_ip = {h["ip"]: h for h in state["hosts"]}
            self.assertEqual(by_ip["192.0.2.50"]["status"], "unreachable")
            self.assertFalse(by_ip["192.0.2.50"]["data"]["reachable"])
            self.assertEqual(state["summary"]["by_status"], {"unreachable": 1})
            gaps = [g for g in state["coverage_gaps"] if g["reason"] == "no_eligible_templates"]
            self.assertEqual(len(gaps), 1)
            self.assertEqual(gaps[0]["detail"]["hosts"], [])

            state2 = campaign.sync_campaign("lab-unreachable", db, plan=plan)
            self.assertEqual({h["ip"]: h["status"] for h in state2["hosts"]}, {"192.0.2.50": "unreachable"})
            self.assertEqual(
                len([g for g in state2["coverage_gaps"] if g["reason"] == "no_eligible_templates"]), 1
            )

    def test_no_nuclei_hits_coverage_gap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "v.db"
            conn = sqlite3.connect(str(db))
            conn.executescript(SCHEMA.read_text(encoding="utf-8"))
            conn.close()
            assets = {
                "scan_id": "scan-hits",
                "stats": {"hosts_total": 1, "hosts_up": 1, "hosts_down": 0, "services_open": 1},
                "hosts": [{
                    "ip": "192.0.2.60", "hostnames": [], "services": [{"port": 80, "state": "open", "service": "http"}],
                }],
            }
            candidates = {"scan_id": "scan-hits", "candidates": []}
            plan = {"batches": [{"batch_id": "b1"}], "summary": {"batches": 1}}
            state = campaign.init_campaign("lab-hits", assets, candidates, db, plan=plan)
            self.assertEqual(state["coverage_gaps"], [])
            self.assertEqual(state["hosts"][0]["status"], "fingerprinted")

            conn = sqlite3.connect(str(db))
            conn.execute(
                "INSERT INTO nuclei_run(run_id,scan_id,mode,status,started_at,run_dir) VALUES ('r-no-hits','scan-hits','test','done','now','x')"
            )
            conn.commit()
            conn.close()
            state2 = campaign.sync_campaign("lab-hits", db, plan=plan)
            gaps = [g for g in state2["coverage_gaps"] if g["reason"] == "no_nuclei_hits"]
            self.assertEqual(len(gaps), 1)
            self.assertEqual(gaps[0]["detail"]["run_ids"], ["r-no-hits"])
            state3 = campaign.sync_campaign("lab-hits", db, plan=plan)
            self.assertEqual(
                len([g for g in state3["coverage_gaps"] if g["reason"] == "no_nuclei_hits"]), 1
            )


if __name__ == "__main__":
    unittest.main()
