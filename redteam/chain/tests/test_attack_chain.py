from __future__ import annotations

import io
import json
import sqlite3
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

CHAIN_DIR = Path(__file__).resolve().parents[1]
ROOT = CHAIN_DIR.parent
sys.path.insert(0, str(CHAIN_DIR))
import attack_chain  # noqa: E402
import confirm_capability  # noqa: E402

SCHEMA = ROOT / "vulnkb" / "schema.sql"
HOST = "192.0.2.10"
OTHER_HOST = "192.0.2.11"
SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64
SHA_D = "d" * 64


class AttackChainTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "vulnkb.sqlite"
        conn = sqlite3.connect(str(self.db))
        conn.executescript(SCHEMA.read_text(encoding="utf-8"))
        conn.execute(
            """INSERT INTO campaign_host(campaign_id,ip,hostname,status,open_ports,candidate_count,
               evidence_count,updated_at,data_json) VALUES (?,?,?,?,?,?,?,?,?)""",
            ("camp-1", HOST, "", "nuclei_observed", 2, 1, 1, "now", json.dumps({"services": [{"port": 1524}]})),
        )
        conn.commit()
        conn.close()
        self._insert_evidence("ev-1", "camp-1", HOST, SHA_A)
        self._insert_evidence("ev-other-host", "camp-1", OTHER_HOST, SHA_B)
        self._insert_evidence("ev-other-scan", "camp-2", HOST, SHA_C)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _insert_evidence(self, evidence_id: str, scan_id: str, host: str, sha256: str) -> None:
        conn = sqlite3.connect(str(self.db))
        conn.execute(
            """INSERT INTO evidence(evidence_id,scan_id,host,kind,sha256,created_at,source)
               VALUES (?,?,?,?,?,?,?)""",
            (evidence_id, scan_id, host, "tcp_transcript", sha256, "2026-01-01T00:00:00Z", "operator"),
        )
        conn.commit()
        conn.close()

    def _insert_nuclei_evidence(self) -> None:
        conn = sqlite3.connect(str(self.db))
        conn.execute(
            "INSERT INTO nuclei_run(run_id,scan_id,status,started_at,run_dir) VALUES (?,?,?,?,?)",
            ("run-1", "camp-1", "done", "2026-01-01T00:00:00Z", "runs/run-1"),
        )
        conn.execute(
            """INSERT INTO nuclei_evidence(run_id,batch_id,line_number,scan_id,ip,host,matched_at,
               raw_jsonl_path,raw_line_sha256,status,created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (
                "run-1", "b0001", 1, "camp-1", HOST, HOST, f"{HOST}:1524",
                "runs/run-1/b0001/nuclei.jsonl", SHA_D, "observed_unverified",
                "2026-01-01T00:00:00Z",
            ),
        )
        conn.commit()
        conn.close()

    def test_default_is_claimed_and_record_refuses_verified(self) -> None:
        rec = attack_chain.record_capability("camp-1", HOST, "uid0_shell", "evidence:ev-1", self.db)
        self.assertEqual(rec["status"], "claimed")
        self.assertEqual(rec["verified_at"], "")
        with self.assertRaises(ValueError):
            attack_chain.record_capability(
                "camp-1", HOST, "uid0_shell", "evidence:ev-1", self.db, status="verified"
            )
        state = attack_chain.compute_chains("camp-1", self.db)
        host = state["hosts"][0]
        self.assertEqual(state["summary"]["verified_capabilities"], 0)
        self.assertEqual(state["summary"]["claimed_capabilities"], 1)
        self.assertEqual(host["unlocked_chains"], [])
        self.assertEqual(host["held_capabilities"], [])

    def test_structured_evidence_must_exist_and_match_host_and_scan(self) -> None:
        for ref in (
            "evidence:ev-missing",
            "evidence:ev-other-host",
            "evidence:ev-other-scan",
            "finding-1:sha256:abc",
            f"finding:11:{SHA_A}",
            "todo:operator-approval",
        ):
            with self.subTest(ref=ref), self.assertRaises(ValueError):
                attack_chain.record_capability("camp-1", HOST, "uid0_shell", ref, self.db)

    def test_nuclei_evidence_ref_is_validated(self) -> None:
        self._insert_nuclei_evidence()
        rec = attack_chain.record_capability(
            "camp-1", HOST, "execute_command", "nuclei:run-1:b0001:1", self.db
        )
        self.assertEqual(rec["status"], "claimed")
        self.assertEqual(rec["evidence_kind"], "nuclei")
        self.assertEqual(rec["evidence_id"], "run-1:b0001:1")
        self.assertEqual(rec["evidence_sha256"], SHA_D)
        with self.assertRaises(ValueError):
            attack_chain.record_capability(
                "camp-1", OTHER_HOST, "execute_command", "nuclei:run-1:b0001:1", self.db
            )
        with self.assertRaises(ValueError):
            attack_chain.record_capability(
                "camp-1", HOST, "execute_command", "nuclei:run-1:b0001:2", self.db
            )

    def test_operator_confirmation_unlocks_chain_only_after_confirm(self) -> None:
        rec = attack_chain.record_capability(
            "camp-1", HOST, "valid_credentials", "evidence:ev-1", self.db
        )
        before = attack_chain.compute_chains("camp-1", self.db)
        rules_before = {c["rule_id"] for c in before["hosts"][0]["unlocked_chains"]}
        self.assertNotIn("lateral.smb.from-credentials", rules_before)

        preview = attack_chain.confirm_capability(
            "camp-1", rec["id"], self.db, evidence_ref="evidence:ev-1",
            verified_by="tester", confirm=False,
        )
        self.assertFalse(preview["confirmed"])
        self.assertEqual(
            attack_chain.list_capabilities("camp-1", self.db)[0]["status"], "claimed"
        )

        result = attack_chain.confirm_capability(
            "camp-1", rec["id"], self.db, evidence_ref="evidence:ev-1",
            verified_by="tester", note="reviewed", confirm=True,
        )
        self.assertTrue(result["confirmed"])
        cap = result["capability"]
        self.assertEqual(cap["status"], "verified")
        self.assertEqual(cap["verified_by"], "tester")
        self.assertTrue(cap["verified_at"])
        self.assertEqual(cap["evidence_kind"], "evidence")
        self.assertEqual(cap["evidence_id"], "ev-1")
        self.assertEqual(cap["evidence_sha256"], SHA_A)
        self.assertIn("reviewed", cap["note"])

        after = attack_chain.compute_chains("camp-1", self.db)
        host = after["hosts"][0]
        self.assertEqual(after["summary"]["verified_capabilities"], 1)
        self.assertEqual({c["verb"] for c in host["held_capabilities"]}, {"valid_credentials"})
        rules_after = {c["rule_id"] for c in host["unlocked_chains"]}
        self.assertIn("lateral.smb.from-credentials", rules_after)

        again = attack_chain.confirm_capability(
            "camp-1", rec["id"], self.db, evidence_ref="evidence:ev-1",
            verified_by="tester", confirm=True,
        )
        self.assertTrue(again["confirmed"])
        self.assertTrue(again.get("idempotent"))
        with self.assertRaises(ValueError):
            attack_chain.confirm_capability("camp-2", rec["id"], self.db, confirm=True)
        with self.assertRaises(ValueError):
            attack_chain.confirm_capability(
                "camp-1", rec["id"], self.db, evidence_ref="evidence:ev-other-host", confirm=True
            )

    def test_operator_finding_attestation_cli(self) -> None:
        rec = attack_chain.record_capability("camp-1", HOST, "uid0_shell", "evidence:ev-1", self.db)
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = confirm_capability.main(
                [
                    "--scan-id", "camp-1",
                    "--capability-id", str(rec["id"]),
                    "--evidence-id", f"finding:11:{SHA_B}",
                    "--verified-by", "cli-operator",
                    "--note", "operator checked transcript",
                    "--confirm",
                    "--db", str(self.db),
                ]
            )
        self.assertEqual(code, 0, err.getvalue())
        payload = json.loads(out.getvalue())
        self.assertTrue(payload["confirmed"])
        cap = payload["capability"]
        self.assertEqual(cap["status"], "verified")
        self.assertEqual(cap["evidence_kind"], "finding")
        self.assertEqual(cap["evidence_id"], "11")
        self.assertEqual(cap["evidence_sha256"], SHA_B)
        self.assertEqual(cap["evidence_ref"], f"finding:11:{SHA_B}")

        # A finding reference without an explicit 64-hex transcript hash is rejected.
        rec2 = attack_chain.record_capability(
            "camp-1", HOST, "http_endpoint", "evidence:ev-1", self.db
        )
        with self.assertRaises(ValueError):
            attack_chain.confirm_capability(
                "camp-1", rec2["id"], self.db, evidence_ref="finding:12", confirm=True
            )

    def test_unknown_host_and_empty_evidence_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            attack_chain.record_capability("camp-1", "198.51.100.9", "uid0_shell", "evidence:ev-1", self.db)
        with self.assertRaises(ValueError):
            attack_chain.record_capability("camp-1", HOST, "uid0_shell", "", self.db)

    def test_legacy_migration_is_idempotent(self) -> None:
        legacy_db = Path(self.tmp.name) / "legacy.sqlite"
        conn = sqlite3.connect(str(legacy_db))
        conn.executescript(
            """
            CREATE TABLE host_capability (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                campaign_id TEXT NOT NULL,
                host TEXT NOT NULL,
                verb TEXT NOT NULL,
                object TEXT NOT NULL DEFAULT '',
                evidence_ref TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'verified',
                note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                UNIQUE(campaign_id, host, verb, object, evidence_ref)
            );
            INSERT INTO host_capability(campaign_id,host,verb,object,evidence_ref,status,note,created_at)
            VALUES ('camp-1','192.0.2.10','uid0_shell','','legacy free text','verified','', 'now');
            """
        )
        conn.commit()
        conn.close()
        first = attack_chain._connect(legacy_db)
        try:
            row = first.execute("SELECT * FROM host_capability").fetchone()
            cols = {r["name"] for r in first.execute("PRAGMA table_info(host_capability)")}
            self.assertEqual(row["status"], "claimed")
            self.assertEqual(row["verified_at"], "")
            self.assertTrue(set(attack_chain.CAPABILITY_COLUMNS).issubset(cols))
        finally:
            first.close()
        second = attack_chain._connect(legacy_db)
        try:
            row2 = second.execute("SELECT * FROM host_capability").fetchone()
            self.assertEqual(row2["status"], "claimed")
            self.assertEqual(row2["evidence_ref"], "legacy free text")
        finally:
            second.close()


if __name__ == "__main__":
    unittest.main()
