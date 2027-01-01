from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ENGAGEMENT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ENGAGEMENT_DIR))
import start_engagement  # noqa: E402


class EngagementTests(unittest.TestCase):
    def test_validate_and_target_scope(self) -> None:
        data = start_engagement.validate_engagement(
            {
                "engagement_id": "eng-lab-20261231",
                "scope_cidrs": ["192.0.2.10/32", "192.0.2.11/32"],
                "allowed_tiers": ["safe-auto", "needs-approval"],
                "allow_disruptive": False,
                "expose_to_docker": True,
                "targets": [{"ip": "192.0.2.10", "role": "web"}, {"ip": "192.0.2.11", "role": "db"}],
                "artex_url": "http://127.0.0.1:18787",
                "bridge_port": 8791,
            }
        )
        self.assertEqual(data["scope_cidrs"], ["192.0.2.10/32", "192.0.2.11/32"])
        self.assertEqual(data["allowed_tiers"], ["needs-approval", "safe-auto"])
        self.assertEqual([t["ip"] for t in data["targets"]], ["192.0.2.10", "192.0.2.11"])
        with self.assertRaises(ValueError):
            start_engagement.validate_engagement(
                {
                    "engagement_id": "eng-bad",
                    "scope_cidrs": ["192.0.2.0/24"],
                    "allowed_tiers": ["safe-auto"],
                    "targets": [{"ip": "198.51.100.7", "role": "outside"}],
                }
            )
        with self.assertRaises(ValueError):
            start_engagement.validate_engagement(
                {"engagement_id": "eng-bad", "scope_cidrs": ["192.0.2.0/24"], "allowed_tiers": ["needs-approval"]}
            )

    def test_bridge_policy_comparison(self) -> None:
        engagement = start_engagement.validate_engagement(
            {
                "engagement_id": "eng-policy",
                "scope_cidrs": ["192.0.2.10/32", "192.0.2.11/32"],
                "allowed_tiers": ["safe-auto", "needs-approval"],
                "allow_disruptive": False,
            }
        )
        health = {
            "allowed_scopes": ["192.0.2.10/32", "192.0.2.11/32"],
            "allowed_tiers": ["safe-auto", "needs-approval"],
            "disruptive_enabled": False,
        }
        ok, why = start_engagement.bridge_policy_matches(health, engagement)
        self.assertTrue(ok, why)
        health["allowed_scopes"] = ["192.0.2.10/32"]
        ok, why = start_engagement.bridge_policy_matches(health, engagement)
        self.assertFalse(ok)
        self.assertIn("scopes differ", why)

    def test_create_and_load_engagement_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            old_root = start_engagement.ENGAGEMENTS
            try:
                start_engagement.ENGAGEMENTS = Path(td)
                args = type("Args", (), {
                    "engagement_id": "eng-file-1",
                    "scope": ["192.0.2.0/24"],
                    "tiers": ["safe-auto"],
                    "target": ["192.0.2.10=web"],
                    "operator": "tester",
                    "llm_profile_id": 1,
                    "task_timeout_seconds": 1800,
                    "artex_url": "http://127.0.0.1:18787",
                    "bridge_port": 8791,
                    "notes": "unit fixture",
                    "allow_disruptive": False,
                    "expose_to_docker": False,
                    "force": False,
                })()
                result = start_engagement.create_engagement(args)
                self.assertTrue(result["ok"])
                loaded = start_engagement.load_engagement("eng-file-1")
                self.assertEqual(loaded["operator"], "tester")
                self.assertEqual(loaded["targets"], [{"ip": "192.0.2.10", "role": "web"}])
                self.assertEqual(loaded["allowed_tiers"], ["safe-auto"])
                with self.assertRaises(FileExistsError):
                    start_engagement.create_engagement(args)
            finally:
                start_engagement.ENGAGEMENTS = old_root


if __name__ == "__main__":
    unittest.main()
