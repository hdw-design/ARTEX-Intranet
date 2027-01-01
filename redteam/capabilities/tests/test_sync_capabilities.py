from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

CAP_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CAP_DIR))
import sync_capabilities as sync  # noqa: E402


def make_zip(path: Path, files: dict[str, bytes]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_manifest(path: Path, artifacts: list[dict]) -> None:
    path.write_text(json.dumps({"schema_version": 1, "artifacts": artifacts}), encoding="utf-8")


class CapabilitySyncTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.manifest = self.root / "artifacts.json"
        self.state = self.root / "state" / "installed.json"
        self.installed = self.root / "installed"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def artifact_entry(self, version: str, zip_path: Path, artifact_id: str = "demo-pack") -> dict:
        return {
            "id": artifact_id,
            "version": version,
            "format": "zip",
            "source": {"type": "file", "path": str(zip_path)},
            "sha256": sha256(zip_path),
        }

    def test_fetch_verify_and_rollback(self) -> None:
        v1 = self.root / "payloads" / "v1.zip"
        v2 = self.root / "payloads" / "v2.zip"
        make_zip(v1, {"wordlists/a.txt": b"one\n"})
        make_zip(v2, {"wordlists/a.txt": b"two\n"})
        write_manifest(self.manifest, [self.artifact_entry("1.0.0", v1)])
        result = sync.fetch_artifact("demo-pack", self.manifest, self.state, self.installed)
        self.assertTrue(result["ok"])
        self.assertEqual(result["active"], "1.0.0")
        installed_file = Path(result["path"]) / "wordlists" / "a.txt"
        self.assertEqual(installed_file.read_text(encoding="utf-8"), "one\n")

        write_manifest(self.manifest, [self.artifact_entry("2.0.0", v2)])
        result2 = sync.fetch_artifact("demo-pack", self.manifest, self.state, self.installed)
        self.assertEqual(result2["active"], "2.0.0")
        self.assertEqual((Path(result2["path"]) / "wordlists" / "a.txt").read_text(encoding="utf-8"), "two\n")
        self.assertEqual(len(result2["history"]), 1)
        self.assertEqual(result2["history"][0]["version"], "1.0.0")

        rolled = sync.rollback_artifact("demo-pack", self.state)
        self.assertTrue(rolled["ok"])
        self.assertEqual(rolled["active"], "1.0.0")
        state = sync.load_state(self.state)
        self.assertEqual(state["artifacts"]["demo-pack"]["active"], "1.0.0")
        self.assertTrue(state["artifacts"]["demo-pack"]["path"].endswith("demo-pack\\1.0.0") or state["artifacts"]["demo-pack"]["path"].endswith("demo-pack/1.0.0"))
        with self.assertRaises(sync.SyncError):
            sync.rollback_artifact("demo-pack", self.state)

    def test_checksum_mismatch_fails_without_install(self) -> None:
        payload = self.root / "payloads" / "bad.zip"
        make_zip(payload, {"a.txt": b"data"})
        entry = self.artifact_entry("1.0.0", payload)
        entry["sha256"] = "0" * 64
        write_manifest(self.manifest, [entry])
        with self.assertRaises(sync.SyncError):
            sync.fetch_artifact("demo-pack", self.manifest, self.state, self.installed)
        self.assertFalse((self.installed / "demo-pack" / "1.0.0").exists())
        self.assertFalse(self.state.exists())

    def test_zip_traversal_is_rejected(self) -> None:
        payload = self.root / "payloads" / "evil.zip"
        make_zip(payload, {"../escaped.txt": b"bad", "ok.txt": b"ok"})
        write_manifest(self.manifest, [self.artifact_entry("1.0.0", payload)])
        with self.assertRaises(sync.SyncError):
            sync.fetch_artifact("demo-pack", self.manifest, self.state, self.installed)
        self.assertFalse((self.root / "escaped.txt").exists())
        self.assertFalse((self.installed / "demo-pack" / "1.0.0").exists())

    def test_plan_maps_requests_to_artifacts(self) -> None:
        payload = self.root / "payloads" / "v1.zip"
        make_zip(payload, {"a.txt": b"data"})
        write_manifest(self.manifest, [self.artifact_entry("1.0.0", payload)])
        catalog = self.root / "catalog.json"
        catalog.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "capabilities": [
                        {
                            "id": "ad.kerberos_enum",
                            "status": "missing",
                            "provision_artifacts": ["demo-pack"],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        requests = self.root / "requests.jsonl"
        requests.write_text(
            json.dumps({"request_id": "capreq-1", "capability_id": "ad.kerberos_enum", "target": "192.0.2.10"}) + "\n",
            encoding="utf-8",
        )
        plan = sync.plan_provisioning(catalog, self.manifest, requests, self.state)
        self.assertEqual(plan["count"], 1)
        item = plan["requests"][0]
        self.assertTrue(item["artifacts"][0]["in_manifest"])
        self.assertIsNone(item["artifacts"][0]["installed_version"])
        self.assertTrue(item["artifacts_ready"])

        sync.fetch_artifact("demo-pack", self.manifest, self.state, self.installed)
        plan2 = sync.plan_provisioning(catalog, self.manifest, requests, self.state)
        item2 = plan2["requests"][0]
        self.assertEqual(item2["artifacts"][0]["installed_version"], "1.0.0")


if __name__ == "__main__":
    unittest.main()
