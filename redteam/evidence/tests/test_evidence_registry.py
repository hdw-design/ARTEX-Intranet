from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

EVIDENCE_DIR = Path(__file__).resolve().parents[1]
ROOT = EVIDENCE_DIR.parent
sys.path.insert(0, str(EVIDENCE_DIR))
import evidence_registry  # noqa: E402

SCHEMA = ROOT / "vulnkb" / "schema.sql"
HOST = "192.0.2.10"


class EvidenceRegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "vulnkb.sqlite"
        conn = sqlite3.connect(str(self.db))
        conn.executescript(SCHEMA.read_text(encoding="utf-8"))
        conn.execute(
            """INSERT INTO campaign_host(campaign_id,ip,hostname,status,open_ports,candidate_count,
               evidence_count,updated_at,data_json) VALUES (?,?,?,?,?,?,?,?,?)""",
            ("camp-1", HOST, "", "fingerprinted", 1, 0, 0, "now", "{}"),
        )
        conn.commit()
        conn.close()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_register_text_redacts_and_hashes(self) -> None:
        transcript = (
            "HTTP/1.1 200 OK\r\n"
            "Authorization: Bearer SECRET_TOKEN_123\r\n"
            "Set-Cookie: session=COOKIE_SECRET_ABC; HttpOnly\r\n"
            "\r\n"
            "password=SUPERSECRET_456\n"
            "GET /x?token=QUERY_SECRET_789&x=1\n"
            "unique marker TEST-MARKER-42\n"
        )
        raw_sha = hashlib.sha256(transcript.encode("utf-8")).hexdigest()
        result = evidence_registry.register_evidence(
            "camp-1", HOST, 1524, "tcp", "tcp_transcript", "root shell id output",
            transcript=transcript, declared_sha256=raw_sha, tool="nc", db_path=self.db,
        )
        self.assertTrue(result["evidence_id"].startswith("ev-"))
        self.assertEqual(result["evidence_ref"], f"evidence:{result['evidence_id']}")
        self.assertEqual(result["sha256"], raw_sha)
        self.assertTrue(result["redacted"])
        excerpt = result["transcript_excerpt"]
        self.assertIn("TEST-MARKER-42", excerpt)
        self.assertIn("[REDACTED]", excerpt)
        for secret in ("SECRET_TOKEN_123", "COOKIE_SECRET_ABC", "SUPERSECRET_456", "QUERY_SECRET_789"):
            self.assertNotIn(secret, excerpt)
        self.assertEqual(result["raw_path"], "")
        self.assertEqual(result["source"], "agent")

        fetched = evidence_registry.get_evidence(result["evidence_id"], self.db)
        self.assertEqual(fetched["sha256"], raw_sha)
        self.assertEqual(fetched["transcript_excerpt"], excerpt)
        self.assertEqual(len(evidence_registry.list_evidence("camp-1", db_path=self.db)), 1)

    def test_declared_hash_base64_and_size_limits(self) -> None:
        payload = b"\x00\x01binary-TEST-MARKER-99\xff"
        encoded = base64.b64encode(payload).decode("ascii")
        result = evidence_registry.register_evidence(
            "camp-1", HOST, None, "other", "command_output", "binary output",
            transcript_base64=encoded, declared_sha256=hashlib.sha256(payload).hexdigest(),
            db_path=self.db,
        )
        self.assertEqual(result["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertIn("binary transcript", result["transcript_excerpt"])
        self.assertFalse(result["redacted"])

        with self.assertRaises(ValueError):
            evidence_registry.register_evidence(
                "camp-1", HOST, None, "other", "command_output", "bad hash",
                transcript_base64=encoded, declared_sha256="0" * 64, db_path=self.db,
            )
        with self.assertRaises(ValueError):
            evidence_registry.register_evidence(
                "camp-1", HOST, None, "other", "command_output", "too large",
                transcript="x" * (evidence_registry.MAX_TRANSCRIPT_BYTES + 1), db_path=self.db,
            )
        with self.assertRaises(ValueError):
            evidence_registry.register_evidence(
                "camp-1", HOST, None, "other", "command_output", "empty",
                transcript="", db_path=self.db,
            )
        with self.assertRaises(ValueError):
            evidence_registry.register_evidence(
                "camp-1", HOST, None, "other", "command_output", "both",
                transcript="abc", transcript_base64=encoded, db_path=self.db,
            )

    def test_host_must_belong_to_campaign(self) -> None:
        with self.assertRaises(ValueError):
            evidence_registry.register_evidence(
                "camp-1", "198.51.100.7", 80, "tcp", "debug", "cross-host",
                transcript="test", db_path=self.db,
            )
        with self.assertRaises(ValueError):
            evidence_registry.get_evidence("ev-does-not-exist", self.db)
        with self.assertRaises(ValueError):
            evidence_registry.register_evidence(
                "camp-1", HOST, 0, "tcp", "tcp_transcript", "bad port",
                transcript="test", db_path=self.db,
            )


if __name__ == "__main__":
    unittest.main()
