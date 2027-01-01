from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock
from pathlib import Path
from types import SimpleNamespace
from typing import Any

BRIDGE_DIR = Path(__file__).resolve().parents[1]
ROOT = BRIDGE_DIR.parents[1]
sys.path.insert(0, str(BRIDGE_DIR))

import server as bridge_server  # noqa: E402

SCHEMA = ROOT / "redteam" / "vulnkb" / "schema.sql"
TOKEN = "test-token-" + "a" * 32
TARGET = "192.0.2.10"
CVE = "CVE-2011-2523"


class FakeBridge(bridge_server.RedteamBridge):
    """No subprocess/network execution: writes the expected artifacts."""

    def __init__(self, config: bridge_server.BridgeConfig) -> None:
        super().__init__(config)
        self.calls: list[list[str]] = []
        self.run_id: str | None = None

    def _run_cli(self, args: list[str], timeout: int, allow_codes: tuple[int, ...] = (0,)) -> Any:
        self.calls.append(list(args))
        script = Path(args[0]).name

        def cp(stdout: str = "") -> Any:
            return SimpleNamespace(returncode=0, stdout=stdout, stderr="")

        if script == "nmap_runner.py":
            out_dir = Path(args[args.index("--out-dir") + 1])
            name = args[args.index("--name") + 1]
            out_dir.mkdir(parents=True, exist_ok=True)
            scenario = getattr(self, "scenario", "normal")
            if scenario == "unreachable":
                assets = {
                    "schema_version": 1,
                    "scan_id": self._current_scan_id(out_dir),
                    "hosts": [],
                    "stats": {"hosts_total": 1, "hosts_up": 0, "hosts_down": 1, "services_open": 0, "scripts_seen": 0},
                }
            elif scenario == "no_ports":
                assets = {
                    "schema_version": 1,
                    "scan_id": self._current_scan_id(out_dir),
                    "hosts": [{"ip": TARGET, "status": "up", "hostnames": [], "services": []}],
                    "stats": {"hosts_total": 1, "hosts_up": 1, "hosts_down": 0, "services_open": 0, "scripts_seen": 0},
                }
            else:
                assets = {
                    "schema_version": 1,
                    "scan_id": self._current_scan_id(out_dir),
                    "hosts": [
                        {
                            "ip": TARGET,
                            "status": "up",
                            "hostnames": [],
                            "services": [
                                {
                                    "port": 21,
                                    "protocol": "tcp",
                                    "state": "open",
                                    "service": "ftp",
                                    "product": "vsftpd",
                                    "version": "2.3.4",
                                    "extrainfo": "",
                                    "cpes": ["cpe:/a:vsftpd:vsftpd:2.3.4"],
                                    "scripts": [],
                                },
                                {
                                    "port": 1524,
                                    "protocol": "tcp",
                                    "state": "open",
                                    "service": "bindshell",
                                    "product": "Metasploitable root shell",
                                    "version": "",
                                    "extrainfo": "",
                                    "cpes": [],
                                    "scripts": [],
                                },
                            ],
                        }
                    ],
                    "stats": {"hosts_total": 1, "hosts_up": 1, "hosts_down": 0, "services_open": 2, "scripts_seen": 0},
                }
            (out_dir / f"{name}.normalized.json").write_text(json.dumps(assets), encoding="utf-8")
            return cp("{}")

        if script == "match_assets.py":
            out = Path(args[args.index("--out") + 1])
            scan_id = args[args.index("--scan-id") + 1]
            data = {
                "schema_version": 1,
                "scan_id": scan_id,
                "summary": {"candidates": 1, "unique_cves": 1},
                "candidates": [
                    {
                        "scan_id": scan_id,
                        "service_key": f"{TARGET}:21/tcp",
                        "ip": TARGET,
                        "port": 21,
                        "product": "vsftpd",
                        "version": "2.3.4",
                        "cve_id": CVE,
                        "confidence": "high",
                        "stage": "L1-needs-approval-template",
                        "reasons": [{"kind": "cpe-exact"}],
                        "nuclei_templates": [
                            {
                                "template_id": CVE,
                                "severity": "critical",
                                "auto_tier": "needs-approval",
                            }
                        ],
                        "exploit_refs": [{"external_id": "17491"}],
                    }
                ],
            }
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(data), encoding="utf-8")
            return cp("")

        if script == "plan_nuclei.py":
            out = Path(args[args.index("--out") + 1])
            cand_path = Path(args[args.index("--candidates-json") + 1])
            cand = json.loads(cand_path.read_text(encoding="utf-8"))
            plan = {
                "schema_version": 1,
                "scan_id": cand["scan_id"],
                "selection": {"allowed_tiers": ["needs-approval", "safe-auto"]},
                "summary": {"batches": 1, "selected_templates": 1, "selected_targets": 1},
                "batches": [
                    {
                        "batch_id": "b0001",
                        "lane": "direct-node",
                        "target": f"{TARGET}:21",
                        "candidate_cves": [CVE],
                        "template_ids": [CVE],
                        "templates": [
                            {
                                "template_id": CVE,
                                "severity": "critical",
                                "auto_tier": "needs-approval",
                            }
                        ],
                        "highest_risk_tier": "needs-approval",
                    }
                ],
            }
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(plan), encoding="utf-8")
            return cp("")

        if script == "run_nuclei.py":
            run_dir = Path(args[args.index("--run-dir") + 1])
            plan = json.loads(Path(args[args.index("--plan") + 1]).read_text(encoding="utf-8"))
            run_id = run_dir.name
            self.run_id = run_id
            batch_dir = run_dir / "b0001"
            batch_dir.mkdir(parents=True, exist_ok=True)
            raw_path = batch_dir / "nuclei.jsonl"
            raw_path.write_text(
                json.dumps(
                    {
                        "template-id": CVE,
                        "info": {"name": "test", "severity": "critical"},
                        "type": "tcp",
                        "host": TARGET,
                        "port": "21",
                        "matched-at": f"{TARGET}:21",
                        "request": "USER anonymous",
                        "response": "230 test response",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            run_info = {
                "schema_version": 1,
                "run_id": run_id,
                "scan_id": plan["scan_id"],
                "mode": "fake",
                "total_batches": 1,
                "total_results": 1,
                "batches": [{"batch_id": "b0001", "target": f"{TARGET}:21", "exit_code": 0}],
            }
            (run_dir / "run.json").write_text(json.dumps(run_info), encoding="utf-8")
            conn = sqlite3.connect(str(self.cfg.db_path))
            conn.execute(
                """INSERT OR REPLACE INTO nuclei_run(run_id,scan_id,task_id,mode,status,started_at,
                   finished_at,summary_json,run_dir) VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    run_id, plan["scan_id"], "artex-mcp", "fake", "done",
                    "2026-01-01T00:00:00Z", "2026-01-01T00:00:01Z",
                    json.dumps(run_info), str(run_dir),
                ),
            )
            conn.execute(
                """INSERT INTO nuclei_evidence(run_id,batch_id,line_number,scan_id,task_id,template_id,
                   template_path,name,severity,result_type,host,matched_at,ip,port,url,matcher_name,
                   extracted_results_json,has_request,has_response,request_sha256,response_sha256,
                   raw_jsonl_path,raw_line_sha256,status,created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    run_id, "b0001", 1, plan["scan_id"], "artex-mcp", CVE, "/templates/x.yaml",
                    "Fake critical", "critical", "tcp", TARGET, f"{TARGET}:21", TARGET, 21,
                    f"{TARGET}:21", "", '["2.3.4"]', 1, 1, "a" * 64, "b" * 64,
                    str(raw_path), "c" * 64, "observed_unverified", "2026-01-01T00:00:00Z",
                ),
            )
            conn.commit()
            conn.close()
            return cp("")

        if script == "campaign.py":
            campaign_id = args[args.index("--campaign-id") + 1]
            conn = sqlite3.connect(str(self.cfg.db_path))
            conn.execute(
                "INSERT OR IGNORE INTO campaign_scan(campaign_id,scan_id,created_at) VALUES (?,?,?)",
                (campaign_id, campaign_id, "2026-01-01T00:00:00Z"),
            )
            conn.execute(
                """INSERT OR REPLACE INTO campaign_host(campaign_id,ip,hostname,status,open_ports,
                   candidate_count,evidence_count,updated_at,data_json)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    campaign_id, TARGET, "", "nuclei_observed", 2, 1, 1,
                    "2026-01-01T00:00:00Z",
                    json.dumps({"services": [{"port": 21, "service": "ftp"}]}),
                ),
            )
            conn.commit()
            conn.close()
            state = {
                "campaign_id": campaign_id,
                "summary": {"hosts": 1, "by_status": {"nuclei_observed": 1}},
                "hosts": [
                    {
                        "ip": TARGET,
                        "hostname": "",
                        "status": "nuclei_observed",
                        "open_ports": 2,
                        "candidate_count": 1,
                        "evidence_count": 1,
                        "updated_at": "2026-01-01T00:00:00Z",
                    }
                ],
                "steps": [],
            }
            return cp(json.dumps(state))

        raise AssertionError(f"unexpected script {script}")

    @staticmethod
    def _current_scan_id(out_dir: Path) -> str:
        return out_dir.name


class ConfigAndPolicyTests(unittest.TestCase):
    def test_scope_and_port_validation(self) -> None:
        scopes = bridge_server.parse_allowed_scopes("198.51.100.0/24")
        self.assertEqual(bridge_server.validate_targets(["198.51.100.10"], scopes, 8),
                         ["198.51.100.10"])
        with self.assertRaises(bridge_server.BridgeError) as ctx:
            bridge_server.validate_targets(["203.0.113.10"], scopes, 8)
        self.assertEqual(ctx.exception.code, "scope_denied")
        with self.assertRaises(bridge_server.BridgeError):
            bridge_server.validate_targets(["example.com"], scopes, 8)
        wide = bridge_server.parse_allowed_scopes("198.51.100.0/24")
        with self.assertRaises(bridge_server.BridgeError) as ctx2:
            bridge_server.validate_targets(["198.51.100.0/24"], wide, 8)
        self.assertEqual(ctx2.exception.code, "scope_denied")
        self.assertEqual(bridge_server.validate_ports("21,22,8000-8002", 10), "21,22,8000-8002")
        with self.assertRaises(bridge_server.BridgeError):
            bridge_server.validate_ports("1-100", 10)
        with self.assertRaises(bridge_server.BridgeError):
            bridge_server.validate_ports("http", 10)

    def test_scope_ports_configuration(self) -> None:
        scopes = bridge_server.parse_allowed_scopes("198.51.100.0/24,203.0.113.0/24")
        parsed = bridge_server.parse_scope_ports(
            json.dumps(
                {
                    "198.51.100.7/32": "80,443,8000-8002",
                    "203.0.113.0/24": [22, 445],
                }
            ),
            scopes,
        )
        self.assertEqual(
            bridge_server.allowed_ports_for_host(parsed, "198.51.100.7"),
            frozenset({80, 443, 8000, 8001, 8002}),
        )
        self.assertIsNone(bridge_server.allowed_ports_for_host(parsed, "198.51.100.8"))
        self.assertEqual(
            bridge_server.allowed_ports_for_host(parsed, "203.0.113.9"),
            frozenset({22, 445}),
        )
        additive = bridge_server.parse_scope_ports(
            {
                "198.51.100.0/24": "80",
                "198.51.100.7/32": "443",
                "198.51.100.9/32": "all",
            },
            scopes,
        )
        self.assertEqual(
            bridge_server.allowed_ports_for_host(additive, "198.51.100.7"),
            frozenset({80, 443}),
        )
        self.assertEqual(
            bridge_server.allowed_ports_for_host(additive, "198.51.100.8"),
            frozenset({80}),
        )
        self.assertIsNone(bridge_server.allowed_ports_for_host(additive, "198.51.100.9"))
        self.assertEqual(bridge_server.parse_scope_ports("", scopes), ())
        self.assertEqual(bridge_server.parse_scope_ports("{}", scopes), ())
        for bad in (
            "not-json",
            json.dumps({"203.0.114.0/24": "80"}),
            json.dumps({"198.51.100.7/32": "http"}),
            json.dumps({"198.51.100.7/32": []}),
            json.dumps({"198.51.100.7/32": [True]}),
            json.dumps({"198.51.100.7/32": "0-10"}),
        ):
            with self.assertRaises(bridge_server.BridgeConfigError):
                bridge_server.parse_scope_ports(bad, scopes)
        cfg = bridge_server.BridgeConfig.from_env(
            {
                "REDTEAM_ALLOWED_SCOPES": "198.51.100.0/24",
                "REDTEAM_BRIDGE_TOKEN": TOKEN,
                "REDTEAM_SCOPE_PORTS": json.dumps({"198.51.100.7/32": "80,443"}),
            }
        )
        self.assertEqual(
            bridge_server.allowed_ports_for_host(cfg.scope_ports, "198.51.100.7"),
            frozenset({80, 443}),
        )

    def test_tier_policy(self) -> None:
        self.assertEqual(bridge_server.parse_allowed_tiers("safe-auto"), frozenset({"safe-auto"}))
        self.assertIn("needs-approval", bridge_server.parse_allowed_tiers("safe-auto,needs-approval"))
        with self.assertRaises(bridge_server.BridgeConfigError):
            bridge_server.parse_allowed_tiers("needs-approval")
        with self.assertRaises(bridge_server.BridgeConfigError):
            bridge_server.parse_allowed_tiers("safe-auto,forbidden-auto")

    def test_l2_isolation_config_validation(self) -> None:
        scopes = bridge_server.parse_allowed_scopes("192.0.2.0/24")
        raw = json.dumps(
            {
                "192.0.2.10": {
                    "gateway": "192.0.2.254",
                    "interface": "eth4",
                    "host_mac": "00-50-56-C0-00-08",
                }
            }
        )
        parsed = bridge_server.parse_l2_isolations(raw, scopes)
        self.assertEqual(
            parsed["192.0.2.10"],
            {"gateway": "192.0.2.254", "interface": "eth4", "host_mac": "00:50:56:c0:00:08"},
        )
        with self.assertRaises(bridge_server.BridgeConfigError):
            bridge_server.parse_l2_isolations(
                json.dumps({"198.51.100.2": {"gateway": "192.0.2.254", "interface": "eth4", "host_mac": "00:50:56:c0:00:08"}}),
                scopes,
            )
        with self.assertRaises(bridge_server.BridgeConfigError):
            bridge_server.normalize_mac("not-a-mac")

    def test_smb_credentials_file_is_parsed_without_being_exposed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "smb-credentials.json"
            path.write_text(
                json.dumps({TARGET: {"username": "HOST\\local", "password": "fixture-secret"}}),
                encoding="utf-8-sig",
            )
            cfg = bridge_server.BridgeConfig.from_env(
                {
                    "REDTEAM_ALLOWED_SCOPES": "192.0.2.0/24",
                    "REDTEAM_BRIDGE_TOKEN": TOKEN,
                    "REDTEAM_AD_CONTAINER": "fake-container",
                    "REDTEAM_SMB_CREDENTIALS_FILE": str(path),
                }
            )
            self.assertEqual(
                cfg.smb_credentials[TARGET],
                {"username": "HOST\\local", "password": "fixture-secret"},
            )
            self.assertNotIn("fixture-secret", repr(cfg))
            bad = Path(td) / "bad.json"
            bad.write_text(json.dumps({TARGET: {"username": "u"}}), encoding="utf-8")
            with self.assertRaises(bridge_server.BridgeConfigError):
                bridge_server.BridgeConfig.from_env(
                    {
                        "REDTEAM_ALLOWED_SCOPES": "192.0.2.0/24",
                        "REDTEAM_BRIDGE_TOKEN": TOKEN,
                        "REDTEAM_SMB_CREDENTIALS_FILE": str(bad),
                    }
                )

    def test_ad_worker_image_precedence_and_validation(self) -> None:
        base = {
            "REDTEAM_ALLOWED_SCOPES": "192.0.2.0/24",
            "REDTEAM_BRIDGE_TOKEN": TOKEN,
            "REDTEAM_AD_CONTAINER": "legacy-panel",
        }
        cfg = bridge_server.BridgeConfig.from_env(
            {**base, "REDTEAM_AD_WORKER_IMAGE": "artex-redteam-worker:0.1.0"}
        )
        self.assertEqual(cfg.ad_worker_mode, "image")
        self.assertEqual(cfg.ad_worker_image, "artex-redteam-worker:0.1.0")
        self.assertEqual(cfg.ad_container, "legacy-panel")
        fallback = bridge_server.BridgeConfig.from_env(base)
        self.assertEqual(fallback.ad_worker_mode, "container")
        with self.assertRaises(bridge_server.BridgeConfigError):
            bridge_server.BridgeConfig.from_env(
                {**base, "REDTEAM_AD_WORKER_IMAGE": "bad image; rm -rf"}
            )

    def test_config_requires_token(self) -> None:
        env = {
            "REDTEAM_ALLOWED_SCOPES": "192.0.2.0/24",
            "REDTEAM_BRIDGE_TOKEN": "short",
        }
        with self.assertRaises(bridge_server.BridgeConfigError):
            bridge_server.BridgeConfig.from_env(env)

    def test_disruptive_tools_default_off_and_env_parsing(self) -> None:
        base = {
            "REDTEAM_ALLOWED_SCOPES": "192.0.2.0/24",
            "REDTEAM_BRIDGE_TOKEN": TOKEN,
        }
        self.assertFalse(bridge_server.BridgeConfig.from_env(base).allow_disruptive)
        self.assertTrue(
            bridge_server.BridgeConfig.from_env({**base, "REDTEAM_ALLOW_DISRUPTIVE": "1"}).allow_disruptive
        )
        with self.assertRaises(bridge_server.BridgeConfigError):
            bridge_server.BridgeConfig.from_env({**base, "REDTEAM_ALLOW_DISRUPTIVE": "maybe"})


class BridgeProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        db = self.root / "redteam" / "vulnkb" / "data" / "vulnkb.sqlite"
        db.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db))
        conn.executescript(SCHEMA.read_text(encoding="utf-8"))
        conn.close()
        cap_dir = self.root / "redteam" / "capabilities"
        cap_dir.mkdir(parents=True, exist_ok=True)
        (cap_dir / "catalog.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "capabilities": [
                        {
                            "id": "recon.nmap_service",
                            "name": "Scoped Nmap",
                            "category": "recon",
                            "status": "available",
                            "summary": "Scoped service scan",
                            "tool": "redteam_nmap_scan",
                            "risk_tier": "safe-auto",
                            "protocols": ["tcp"],
                            "requires": ["nmap"],
                            "suggested_tools": [],
                        },
                        {
                            "id": "ad.kerberos_enum",
                            "name": "AD Kerberos enumeration",
                            "category": "ad",
                            "status": "available",
                            "summary": "Read-only directory attribute clues",
                            "tool": "redteam_ad_readonly",
                            "risk_tier": "needs-approval",
                            "protocols": ["kerberos"],
                            "requires": ["impacket", "domain target"],
                            "suggested_tools": ["impacket", "netexec"],
                        },
                        {
                            "id": "credential.password_spray",
                            "name": "Credential validation / password spraying",
                            "category": "credentials",
                            "status": "missing",
                            "summary": "Low-and-slow credential testing with lockout safeguards",
                            "risk_tier": "needs-approval",
                            "protocols": ["smb", "ldap"],
                            "requires": ["operator approval", "credential candidates"],
                            "suggested_tools": ["netexec"],
                            "provision_artifacts": ["netexec"],
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        config = bridge_server.BridgeConfig(
            workspace=self.root,
            token=TOKEN,
            allowed_scopes=bridge_server.parse_allowed_scopes("192.0.2.0/24"),
            allowed_tiers=frozenset({"safe-auto", "needs-approval"}),
            db_path=db,
            nmap_exe=sys.executable,
            nuclei_image="artex-worker-intranet:0.7.3",
        )
        self.bridge = FakeBridge(config)
        self.httpd = bridge_server.make_server(self.bridge, "127.0.0.1", 0)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3)
        self.tmp.cleanup()

    def rpc(self, method: str, params: dict[str, Any] | None = None, *, token: str = TOKEN, rid: int = 1) -> dict[str, Any]:
        payload = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}
        req = urllib.request.Request(
            self.base + "/mcp",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def call_tool(self, name: str, arguments: dict[str, Any], rid: int = 10) -> dict[str, Any]:
        response = self.rpc("tools/call", {"name": name, "arguments": arguments}, rid=rid)
        result = response["result"]
        return {"isError": result["isError"], "data": json.loads(result["content"][0]["text"])}

    def test_initialize_auth_and_tools_list(self) -> None:
        init = self.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t"}})
        self.assertEqual(init["result"]["protocolVersion"], "2025-06-18")
        self.assertEqual(init["result"]["serverInfo"]["name"], "artex-redteam-bridge")
        tools = self.rpc("tools/list")["result"]["tools"]
        self.assertEqual(
            {t["name"] for t in tools},
            {
                "redteam_nmap_scan", "redteam_match_assets", "redteam_plan_nuclei",
                "redteam_run_nuclei", "redteam_get_evidence", "redteam_register_evidence",
                "redteam_ad_readonly", "redteam_smb_readonly", "redteam_smb_security",
                "redteam_windows_services",
                "redteam_campaign_sync",
                "redteam_campaign_status",
                "redteam_capabilities", "redteam_request_capability",
                "redteam_record_capability", "redteam_attack_state",
            },
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.rpc("tools/list", token="wrong-token-" + "x" * 32)
        self.assertEqual(ctx.exception.code, 401)
        # Notification is accepted without a response body.
        req = urllib.request.Request(
            self.base + "/mcp",
            data=json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            self.assertEqual(resp.status, 202)
            self.assertEqual(resp.read(), b"")

    def test_full_autonomous_tool_chain_and_scope_denial(self) -> None:
        scan = self.call_tool("redteam_nmap_scan", {"targets": [TARGET], "profile": "service", "ports": "21,1524"})
        self.assertFalse(scan["isError"], scan)
        scan_id = scan["data"]["scan_id"]
        self.assertTrue(scan_id.startswith("rt-"))
        self.assertEqual(scan["data"]["status"], "services_found")
        self.assertEqual(scan["data"]["hosts_up"], 1)
        self.assertEqual(scan["data"]["services_open"], 2)
        nmap_call = self.bridge.calls[0]
        self.assertIn("banner,http-title,http-headers", nmap_call)
        self.assertIn("--no-os", nmap_call)
        self.assertNotIn("--allow-risk-scripts", nmap_call)
        self.assertNotIn("--host-timeout", nmap_call)
        self.assertEqual(scan["data"]["hosts"][0]["open_port_count"], 2)

        matched = self.call_tool("redteam_match_assets", {"scan_id": scan_id})
        self.assertFalse(matched["isError"], matched)
        self.assertEqual(matched["data"]["priority_candidates"][0]["cve_id"], CVE)
        self.assertEqual(matched["data"]["priority_candidates"][0]["nuclei_templates"][0]["auto_tier"], "needs-approval")
        self.assertEqual(matched["data"]["unmatched_services"][0]["service"], f"{TARGET}:1524/tcp")

        planned = self.call_tool("redteam_plan_nuclei", {"scan_id": scan_id})
        self.assertFalse(planned["isError"], planned)
        self.assertEqual(planned["data"]["batch_count"], 1)
        self.assertEqual(planned["data"]["batches"][0]["template_ids"], [CVE])
        self.assertIn("--include-needs-approval", self.bridge.calls[-1])

        ran = self.call_tool("redteam_run_nuclei", {"scan_id": scan_id})
        self.assertFalse(ran["isError"], ran)
        self.assertEqual(ran["data"]["total_results"], 1)
        self.assertEqual(ran["data"]["hits"][0]["template_id"], CVE)
        self.assertEqual(ran["data"]["hits"][0]["status"], "observed_unverified")
        self.assertTrue(ran["data"]["hits"][0]["has_request"])
        self.assertTrue(ran["data"]["hits"][0]["has_response"])

        evidence = self.call_tool("redteam_get_evidence", {"scan_id": scan_id})
        self.assertFalse(evidence["isError"], evidence)
        excerpt = evidence["data"]["evidence"][0]
        self.assertEqual(
            excerpt["evidence_ref"], f"nuclei:{evidence['data']['run_id']}:b0001:1"
        )
        self.assertEqual(excerpt["request_excerpt"], "USER anonymous")
        self.assertEqual(excerpt["response_excerpt"], "230 test response")
        self.assertEqual(excerpt["status"], "observed_unverified")

        synced = self.call_tool("redteam_campaign_sync", {"scan_id": scan_id})
        self.assertFalse(synced["isError"], synced)
        self.assertEqual(synced["data"]["action"], "init")
        self.assertEqual(synced["data"]["hosts"][0]["status"], "nuclei_observed")
        status = self.call_tool("redteam_campaign_status", {"scan_id": scan_id})
        self.assertFalse(status["isError"], status)
        self.assertEqual(status["data"]["hosts"][0]["candidate_count"], 1)

        denied = self.call_tool("redteam_nmap_scan", {"targets": ["198.51.100.5"]}, rid=20)
        self.assertTrue(denied["isError"])
        self.assertEqual(denied["data"]["error"]["code"], "scope_denied")
        self.assertEqual(len(self.bridge.calls), 6)

        traversal = self.call_tool("redteam_match_assets", {"scan_id": "../../secret"}, rid=21)
        self.assertTrue(traversal["isError"])
        self.assertEqual(traversal["data"]["error"]["code"], "invalid_argument")

        extra = self.call_tool("redteam_plan_nuclei", {"scan_id": scan_id, "include_needs_approval": True}, rid=22)
        self.assertTrue(extra["isError"])
        self.assertEqual(extra["data"]["error"]["code"], "invalid_argument")

    def test_scan_status_semantics(self) -> None:
        self.bridge.scenario = "unreachable"
        unreachable = self.call_tool("redteam_nmap_scan", {"targets": [TARGET]}, rid=70)
        self.assertFalse(unreachable["isError"], unreachable)
        self.assertEqual(unreachable["data"]["status"], "host_unreachable")
        self.assertEqual(unreachable["data"]["hosts_up"], 0)
        self.assertEqual(unreachable["data"]["services_open"], 0)

        self.bridge.scenario = "no_ports"
        no_ports = self.call_tool("redteam_nmap_scan", {"targets": [TARGET]}, rid=71)
        self.assertFalse(no_ports["isError"], no_ports)
        self.assertEqual(no_ports["data"]["status"], "no_open_ports")
        self.assertEqual(no_ports["data"]["hosts_up"], 1)
        self.assertEqual(no_ports["data"]["services_open"], 0)

        self.bridge.scenario = "normal"
        found = self.call_tool("redteam_nmap_scan", {"targets": [TARGET]}, rid=72)
        self.assertFalse(found["isError"], found)
        self.assertEqual(found["data"]["status"], "services_found")
        self.assertEqual(found["data"]["services_open"], 2)

    def test_no_templates_and_no_run_semantics(self) -> None:
        scan = self.call_tool("redteam_nmap_scan", {"targets": [TARGET]}, rid=80)
        scan_id = scan["data"]["scan_id"]
        self.call_tool("redteam_match_assets", {"scan_id": scan_id}, rid=81)
        planned = self.call_tool("redteam_plan_nuclei", {"scan_id": scan_id}, rid=82)
        self.assertEqual(planned["data"]["batch_count"], 1)
        meta_path = self.root / "redteam" / "bridge" / "state" / f"{scan_id}.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        plan_path = self.root / meta["plan_path"]
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
        plan["batches"] = []
        plan["summary"] = {"batches": 0, "selected_templates": 0, "selected_targets": 0}
        plan_path.write_text(json.dumps(plan), encoding="utf-8")

        skipped = self.call_tool("redteam_run_nuclei", {"scan_id": scan_id}, rid=83)
        self.assertFalse(skipped["isError"], skipped)
        self.assertEqual(skipped["data"]["status"], "skipped_no_templates")
        self.assertIsNone(skipped["data"]["run_id"])
        self.assertEqual(skipped["data"]["hits"], [])
        self.assertFalse(any("run_nuclei.py" in c[0] for c in self.bridge.calls))

        evidence = self.call_tool("redteam_get_evidence", {"scan_id": scan_id}, rid=84)
        self.assertFalse(evidence["isError"], evidence)
        self.assertEqual(evidence["data"]["status"], "no_run")
        self.assertIsNone(evidence["data"]["run_id"])
        self.assertEqual(evidence["data"]["evidence"], [])

        explicit_missing = self.call_tool(
            "redteam_get_evidence", {"scan_id": scan_id, "run_id": "rt-missing"}, rid=85
        )
        self.assertTrue(explicit_missing["isError"], explicit_missing)
        self.assertEqual(explicit_missing["data"]["error"]["code"], "not_found")

    def test_register_generic_evidence_roundtrip_and_capability_claim(self) -> None:
        scan = self.call_tool("redteam_nmap_scan", {"targets": [TARGET]}, rid=100)
        scan_id = scan["data"]["scan_id"]
        self.call_tool("redteam_match_assets", {"scan_id": scan_id}, rid=101)
        self.call_tool("redteam_campaign_sync", {"scan_id": scan_id}, rid=102)
        transcript = (
            "root@target:~# id\nuid=0(root) gid=0(root)\n"
            "Authorization: Bearer EVIDENCE_SECRET_123\n"
            "unique marker EVIDENCE-MARKER-42\n"
        )
        registered = self.call_tool(
            "redteam_register_evidence",
            {
                "scan_id": scan_id,
                "host": TARGET,
                "port": 1524,
                "protocol": "tcp",
                "kind": "tcp_transcript",
                "summary": "root bind shell transcript",
                "transcript": transcript,
                "tool": "nc",
                "declared_sha256": hashlib.sha256(transcript.encode("utf-8")).hexdigest(),
            },
            rid=103,
        )
        self.assertFalse(registered["isError"], registered)
        evidence_id = registered["data"]["evidence_id"]
        evidence_ref = registered["data"]["evidence_ref"]
        self.assertEqual(evidence_ref, f"evidence:{evidence_id}")
        self.assertTrue(registered["data"]["redacted"])
        self.assertIn("EVIDENCE-MARKER-42", registered["data"]["transcript_excerpt"])
        self.assertNotIn("EVIDENCE_SECRET_123", registered["data"]["transcript_excerpt"])

        fetched = self.call_tool(
            "redteam_get_evidence", {"scan_id": scan_id, "evidence_id": evidence_id}, rid=104
        )
        self.assertFalse(fetched["isError"], fetched)
        self.assertEqual(fetched["data"]["status"], "evidence")
        self.assertEqual(fetched["data"]["evidence"][0]["evidence_id"], evidence_id)
        self.assertEqual(fetched["data"]["evidence"][0]["evidence_ref"], evidence_ref)

        recorded = self.call_tool(
            "redteam_record_capability",
            {
                "scan_id": scan_id,
                "host": TARGET,
                "verb": "uid0_shell",
                "evidence_ref": evidence_ref,
            },
            rid=105,
        )
        self.assertFalse(recorded["isError"], recorded)
        self.assertEqual(recorded["data"]["capability"]["status"], "claimed")
        state = self.call_tool("redteam_attack_state", {"scan_id": scan_id}, rid=106)
        self.assertEqual(state["data"]["summary"]["verified_capabilities"], 0)
        self.assertEqual(state["data"]["summary"]["claimed_capabilities"], 1)
        self.assertEqual(state["data"]["hosts"][0]["unlocked_chains"], [])

        confirmed = bridge_server.attack_chain.confirm_capability(
            scan_id,
            recorded["data"]["capability"]["id"],
            self.bridge.cfg.db_path,
            verified_by="test-operator",
            confirm=True,
        )
        self.assertTrue(confirmed["confirmed"])
        state2 = self.call_tool("redteam_attack_state", {"scan_id": scan_id}, rid=107)
        self.assertEqual(state2["data"]["summary"]["verified_capabilities"], 1)
        self.assertIn(
            "post.pivot.from-shell",
            {c["rule_id"] for c in state2["data"]["hosts"][0]["unlocked_chains"]},
        )

        cross_host = self.call_tool(
            "redteam_register_evidence",
            {
                "scan_id": scan_id,
                "host": "198.51.100.7",
                "protocol": "tcp",
                "kind": "tcp_transcript",
                "summary": "cross host",
                "transcript": "x",
            },
            rid=108,
        )
        self.assertTrue(cross_host["isError"], cross_host)
        bad_hash = self.call_tool(
            "redteam_register_evidence",
            {
                "scan_id": scan_id,
                "host": TARGET,
                "protocol": "tcp",
                "kind": "tcp_transcript",
                "summary": "bad hash",
                "transcript": "x",
                "declared_sha256": "0" * 64,
            },
            rid=109,
        )
        self.assertTrue(bad_hash["isError"], bad_hash)

    def test_ad_readonly_bridge_tool_scope_config_and_evidence(self) -> None:
        scan = self.call_tool("redteam_nmap_scan", {"targets": [TARGET]}, rid=120)
        scan_id = scan["data"]["scan_id"]
        self.call_tool("redteam_match_assets", {"scan_id": scan_id}, rid=121)
        self.call_tool("redteam_campaign_sync", {"scan_id": scan_id}, rid=122)
        self.bridge.cfg.ad_username = "test@example.test"
        self.bridge.cfg.ad_password = "fixture-ad-secret"
        self.bridge.cfg.ad_container = "fake-ad-container"
        self.bridge.cfg.ad_domain = "example.test"
        with mock.patch.object(
            bridge_server.run_ad_readonly,
            "run_request",
            return_value={"ok": True, "overview": {"users": {"count": 1}}},
        ) as run_request:
            result = self.call_tool(
                "redteam_ad_readonly",
                {"scan_id": scan_id, "host": TARGET, "mode": "overview"},
                rid=123,
            )
        self.assertFalse(result["isError"], result)
        data = result["data"]
        self.assertEqual(data["host"], TARGET)
        self.assertEqual(data["mode"], "overview")
        self.assertTrue(data["evidence_ref"].startswith("evidence:"))
        self.assertNotIn("fixture-ad-secret", json.dumps(result))
        sent = run_request.call_args.args[0]
        self.assertEqual(sent["password"], "fixture-ad-secret")
        self.assertEqual(sent["domain"], "example.test")
        self.assertEqual(run_request.call_args.kwargs["container"], "fake-ad-container")
        conn = sqlite3.connect(str(self.bridge.cfg.db_path))
        row = conn.execute(
            "SELECT host,kind,tool FROM evidence WHERE evidence_id=?",
            (data["evidence_id"],),
        ).fetchone()
        conn.close()
        self.assertEqual(row, (TARGET, "command_output", "redteam_ad_readonly"))
        audit_text = (
            self.root / "redteam" / "bridge" / "state" / "audit.jsonl"
        ).read_text(encoding="utf-8")
        self.assertNotIn("fixture-ad-secret", audit_text)

        denied = self.call_tool(
            "redteam_ad_readonly",
            {"scan_id": scan_id, "host": "198.51.100.7", "mode": "overview"},
            rid=124,
        )
        self.assertTrue(denied["isError"], denied)
        self.assertEqual(denied["data"]["error"]["code"], "scope_denied")

    def test_windows_services_tool_reads_existing_scan(self) -> None:
        scan = self.call_tool("redteam_nmap_scan", {"targets": [TARGET]}, rid=130)
        scan_id = scan["data"]["scan_id"]
        result = self.call_tool("redteam_windows_services", {"scan_id": scan_id}, rid=131)
        self.assertFalse(result["isError"], result)
        self.assertEqual(result["data"]["scan_id"], scan_id)
        self.assertEqual(result["data"]["status"], "no_windows_services")
        self.assertEqual(result["data"]["summary"]["hosts"], 1)
        self.assertEqual(result["data"]["hosts"][0]["ip"], TARGET)

    def test_smb_security_tool_runs_fixed_probe_and_registers_evidence(self) -> None:
        scan = self.call_tool("redteam_nmap_scan", {"targets": [TARGET]}, rid=150)
        scan_id = scan["data"]["scan_id"]
        self.call_tool("redteam_match_assets", {"scan_id": scan_id}, rid=151)
        self.call_tool("redteam_campaign_sync", {"scan_id": scan_id}, rid=152)
        result = self.call_tool(
            "redteam_smb_security", {"scan_id": scan_id, "host": TARGET}, rid=153
        )
        self.assertFalse(result["isError"], result)
        self.assertEqual(result["data"]["host"], TARGET)
        self.assertEqual(result["data"]["signing"], "unknown")
        self.assertTrue(result["data"]["evidence_ref"].startswith("evidence:"))
        last_call = self.bridge.calls[-1]
        self.assertIn("--scripts", last_call)
        self.assertEqual(last_call[last_call.index("--scripts") + 1], "smb2-security-mode,smb2-capabilities")
        self.assertEqual(last_call[last_call.index("--ports") + 1], "445")

    def test_ad_readonly_ldapdomaindump_mode_routes_to_worker(self) -> None:
        scan = self.call_tool("redteam_nmap_scan", {"targets": [TARGET]}, rid=131)
        scan_id = scan["data"]["scan_id"]
        self.call_tool("redteam_match_assets", {"scan_id": scan_id}, rid=132)
        self.call_tool("redteam_campaign_sync", {"scan_id": scan_id}, rid=133)
        self.bridge.cfg.ad_username = "test@example.test"
        self.bridge.cfg.ad_password = "fixture-ad-secret"
        self.bridge.cfg.ad_container = "fake-ad-container"
        self.bridge.cfg.ad_domain = "example.test"
        with mock.patch.object(
            bridge_server.run_ad_readonly,
            "run_request",
            return_value={
                "ok": True,
                "source_format": "ldapdomaindump",
                "files": {"domain_users.json": "[]"},
            },
        ) as run_request:
            result = self.call_tool(
                "redteam_ad_readonly",
                {"scan_id": scan_id, "host": TARGET, "mode": "ldapdomaindump"},
                rid=134,
            )
        self.assertFalse(result["isError"], result)
        self.assertEqual(result["data"]["mode"], "ldapdomaindump")
        self.assertEqual(result["data"]["source_format"], "ldapdomaindump")
        self.assertTrue(result["data"]["evidence_ref"].startswith("evidence:"))
        sent = run_request.call_args.args[0]
        self.assertEqual(sent["mode"], "ldapdomaindump")
        self.assertNotIn("fixture-ad-secret", json.dumps(result))

    def test_smb_readonly_uses_host_profile_and_registers_evidence(self) -> None:
        scan = self.call_tool("redteam_nmap_scan", {"targets": [TARGET]}, rid=140)
        scan_id = scan["data"]["scan_id"]
        self.call_tool("redteam_match_assets", {"scan_id": scan_id}, rid=141)
        self.call_tool("redteam_campaign_sync", {"scan_id": scan_id}, rid=142)
        self.bridge.cfg.ad_container = "fake-container"
        self.bridge.cfg.smb_credentials = {
            TARGET: {"username": "HOST\\local", "password": "fixture-smb-secret"}
        }
        with mock.patch.object(
            bridge_server.run_ad_readonly,
            "run_request",
            return_value={"ok": True, "shares": [{"name": "share"}], "share_entries": [{"name": "file.txt"}]},
        ) as run_request:
            result = self.call_tool(
                "redteam_smb_readonly",
                {"scan_id": scan_id, "host": TARGET, "share": "share"},
                rid=143,
            )
        self.assertFalse(result["isError"], result)
        data = result["data"]
        self.assertEqual(data["credential_source"], "host-profile")
        self.assertTrue(data["evidence_ref"].startswith("evidence:"))
        self.assertNotIn("fixture-smb-secret", json.dumps(result))
        sent = run_request.call_args.args[0]
        self.assertEqual(sent["mode"], "smb-shares")
        self.assertEqual(sent["username"], "HOST\\local")
        self.assertEqual(sent["password"], "fixture-smb-secret")
        audit_text = (
            self.root / "redteam" / "bridge" / "state" / "audit.jsonl"
        ).read_text(encoding="utf-8")
        self.assertNotIn("fixture-smb-secret", audit_text)

    def test_smb_readonly_acl_mode_sends_fixed_worker_mode(self) -> None:
        scan = self.call_tool("redteam_nmap_scan", {"targets": [TARGET]}, rid=144)
        scan_id = scan["data"]["scan_id"]
        self.call_tool("redteam_match_assets", {"scan_id": scan_id}, rid=145)
        self.call_tool("redteam_campaign_sync", {"scan_id": scan_id}, rid=146)
        self.bridge.cfg.ad_container = "fake-container"
        self.bridge.cfg.smb_credentials = {
            TARGET: {"username": "HOST\\local", "password": "fixture-smb-secret"}
        }
        fake = {
            "ok": True,
            "status": "acl_observed",
            "checked_count": 1,
            "observed_count": 1,
            "denied_count": 0,
            "shares": [{
                "name": "share",
                "ok": True,
                "status": "acl_observed",
                "security_descriptor": {"dacl_status": "present"},
            }],
        }
        with mock.patch.object(
            bridge_server.run_ad_readonly,
            "run_request",
            return_value=fake,
        ) as run_request:
            result = self.call_tool(
                "redteam_smb_readonly",
                {"scan_id": scan_id, "host": TARGET, "mode": "acl", "share": "share"},
                rid=147,
            )
        self.assertFalse(result["isError"], result)
        self.assertEqual(result["data"]["mode"], "acl")
        self.assertEqual(result["data"]["status"], "acl_observed")
        self.assertTrue(result["data"]["evidence_ref"].startswith("evidence:"))
        sent = run_request.call_args.args[0]
        self.assertEqual(sent["mode"], "smb-acl")
        self.assertEqual(sent["share"], "share")
        self.assertNotIn("fixture-smb-secret", json.dumps(result))

    def test_capability_catalog_and_gap_request(self) -> None:
        listed = self.call_tool("redteam_capabilities", {"query": "kerberos"}, rid=30)
        self.assertFalse(listed["isError"], listed)
        self.assertEqual(listed["data"]["count"], 1)
        self.assertEqual(listed["data"]["capabilities"][0]["id"], "ad.kerberos_enum")
        self.assertEqual(listed["data"]["capabilities"][0]["status"], "available")
        self.assertEqual(listed["data"]["capabilities"][0]["tool"], "redteam_ad_readonly")

        available = self.call_tool("redteam_capabilities", {"category": "recon"}, rid=31)
        self.assertEqual(available["data"]["capabilities"][0]["tool"], "redteam_nmap_scan")

        gap = self.call_tool(
            "redteam_request_capability",
            {"capability_id": "credential.password_spray", "reason": "Need password spraying for the authorized domain task", "target": TARGET},
            rid=32,
        )
        self.assertFalse(gap["isError"], gap)
        self.assertEqual(gap["data"]["status"], "operator_action_required")
        self.assertTrue(gap["data"]["request_id"].startswith("capreq-"))
        requests_file = self.root / "redteam" / "capabilities" / "state" / "requests.jsonl"
        self.assertTrue(requests_file.is_file())
        record = json.loads(requests_file.read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(record["capability_id"], "credential.password_spray")
        self.assertEqual(record["target"], TARGET)

        already = self.call_tool(
            "redteam_request_capability",
            {"capability_id": "recon.nmap_service", "reason": "Need scoped scanning", "target": TARGET},
            rid=33,
        )
        self.assertEqual(already["data"]["status"], "available")
        self.assertEqual(already["data"]["tool"], "redteam_nmap_scan")

        denied = self.call_tool(
            "redteam_request_capability",
            {"capability_id": "credential.password_spray", "reason": "Out of scope test", "target": "198.51.100.5"},
            rid=34,
        )
        self.assertTrue(denied["isError"])
        self.assertEqual(denied["data"]["error"]["code"], "scope_denied")

    def test_capability_ledger_and_attack_state(self) -> None:
        scan = self.call_tool("redteam_nmap_scan", {"targets": [TARGET], "profile": "service"}, rid=40)
        scan_id = scan["data"]["scan_id"]
        self.call_tool("redteam_match_assets", {"scan_id": scan_id}, rid=41)
        synced = self.call_tool("redteam_campaign_sync", {"scan_id": scan_id}, rid=42)
        self.assertFalse(synced["isError"], synced)

        conn = sqlite3.connect(str(self.bridge.cfg.db_path))
        conn.executemany(
            """INSERT INTO evidence(evidence_id,scan_id,host,kind,sha256,created_at,source)
               VALUES (?,?,?,?,?,?,?)""",
            [
                ("ev-fixture-1", scan_id, TARGET, "tcp_transcript", "a" * 64, "2026-01-01T00:00:00Z", "operator"),
                ("ev-cross-host", scan_id, "198.51.100.7", "tcp_transcript", "b" * 64, "2026-01-01T00:00:00Z", "operator"),
            ],
        )
        conn.commit()
        conn.close()

        recorded = self.call_tool(
            "redteam_record_capability",
            {
                "scan_id": scan_id,
                "host": TARGET,
                "verb": "uid0_shell",
                "evidence_ref": "evidence:ev-fixture-1",
                "note": "independent root shell verification",
            },
            rid=43,
        )
        self.assertFalse(recorded["isError"], recorded)
        self.assertEqual(recorded["data"]["capability"]["status"], "claimed")
        self.assertEqual(recorded["data"]["capability"]["evidence_kind"], "evidence")
        self.assertEqual(recorded["data"]["capability"]["evidence_id"], "ev-fixture-1")
        self.assertEqual(recorded["data"]["capability"]["evidence_sha256"], "a" * 64)

        refused_verified = self.call_tool(
            "redteam_record_capability",
            {
                "scan_id": scan_id,
                "host": TARGET,
                "verb": "uid0_shell",
                "evidence_ref": "evidence:ev-fixture-1",
                "status": "verified",
            },
            rid=44,
        )
        self.assertTrue(refused_verified["isError"], refused_verified)
        self.assertEqual(refused_verified["data"]["error"]["code"], "invalid_argument")

        for bad_ref in ("raw-free-text-hash", "evidence:ev-missing", "evidence:ev-cross-host"):
            bad = self.call_tool(
                "redteam_record_capability",
                {
                    "scan_id": scan_id,
                    "host": TARGET,
                    "verb": "http_endpoint",
                    "evidence_ref": bad_ref,
                },
                rid=45,
            )
            self.assertTrue(bad["isError"], bad)
            self.assertEqual(bad["data"]["error"]["code"], "invalid_argument")

        claimed = self.call_tool(
            "redteam_record_capability",
            {
                "scan_id": scan_id,
                "host": TARGET,
                "verb": "valid_credentials",
                "evidence_ref": "evidence:ev-fixture-1",
            },
            rid=46,
        )
        self.assertFalse(claimed["isError"], claimed)
        self.assertEqual(claimed["data"]["capability"]["status"], "claimed")

        state = self.call_tool("redteam_attack_state", {"scan_id": scan_id}, rid=47)
        self.assertFalse(state["isError"], state)
        host = state["data"]["hosts"][0]
        self.assertEqual(state["data"]["summary"]["verified_capabilities"], 0)
        self.assertEqual(state["data"]["summary"]["claimed_capabilities"], 2)
        self.assertEqual(host["held_capabilities"], [])
        self.assertEqual(host["unlocked_chains"], [])

        confirmed = bridge_server.attack_chain.confirm_capability(
            scan_id,
            recorded["data"]["capability"]["id"],
            self.bridge.cfg.db_path,
            verified_by="test-operator",
            note="reviewed fixture transcript",
            confirm=True,
        )
        self.assertTrue(confirmed["confirmed"])
        self.assertEqual(confirmed["capability"]["status"], "verified")

        state2 = self.call_tool("redteam_attack_state", {"scan_id": scan_id}, rid=48)
        self.assertFalse(state2["isError"], state2)
        host2 = state2["data"]["hosts"][0]
        self.assertEqual(state2["data"]["summary"]["verified_capabilities"], 1)
        self.assertEqual(state2["data"]["summary"]["claimed_capabilities"], 1)
        self.assertEqual({c["verb"] for c in host2["held_capabilities"]}, {"uid0_shell"})
        rules2 = {c["rule_id"] for c in host2["unlocked_chains"]}
        self.assertIn("post.pivot.from-shell", rules2)
        self.assertIn("credential.access.from-shell", rules2)
        self.assertNotIn("lateral.smb.from-credentials", rules2)

        invalid = self.call_tool(
            "redteam_record_capability",
            {
                "scan_id": scan_id,
                "host": TARGET,
                "verb": "uid0_shell",
                "evidence_ref": "",
            },
            rid=49,
        )
        self.assertTrue(invalid["isError"])

    def test_plan_tier_is_rechecked_before_execution(self) -> None:
        config = bridge_server.BridgeConfig(
            workspace=self.root,
            token=TOKEN,
            allowed_scopes=bridge_server.parse_allowed_scopes("192.0.2.0/24"),
            allowed_tiers=frozenset({"safe-auto"}),
            db_path=self.bridge.cfg.db_path,
            nmap_exe=sys.executable,
        )
        denied_bridge = FakeBridge(config)
        # Pretend an older operator policy produced a plan that now exceeds the current policy.
        plan = {
            "scan_id": "rt-old",
            "batches": [{"templates": [{"template_id": CVE, "auto_tier": "needs-approval"}]}],
        }
        with self.assertRaises(bridge_server.BridgeError) as ctx:
            denied_bridge._validate_plan_tiers(plan)
        self.assertEqual(ctx.exception.code, "policy_denied")
        self.assertEqual(denied_bridge.cfg.allowed_tiers, frozenset({"safe-auto"}))

    def test_scope_ports_restrict_nmap_fixed_ports_and_plans(self) -> None:
        scopes = bridge_server.parse_allowed_scopes("192.0.2.0/24")
        config = bridge_server.BridgeConfig(
            workspace=self.root,
            token=TOKEN,
            allowed_scopes=scopes,
            allowed_tiers=frozenset({"safe-auto"}),
            scope_ports=bridge_server.parse_scope_ports(
                json.dumps({TARGET: "21,80"}), scopes
            ),
            db_path=self.bridge.cfg.db_path,
            nmap_exe=sys.executable,
        )
        restricted = FakeBridge(config)
        with self.assertRaises(bridge_server.BridgeError) as denied:
            restricted.redteam_nmap_scan(
                {"targets": [TARGET], "profile": "service", "ports": "21,22"}
            )
        self.assertEqual(denied.exception.code, "scope_denied")
        with self.assertRaises(bridge_server.BridgeError) as implicit:
            restricted.redteam_nmap_scan({"targets": [TARGET], "profile": "service"})
        self.assertEqual(implicit.exception.code, "scope_denied")
        with self.assertRaises(bridge_server.BridgeError) as discovery:
            restricted.redteam_nmap_scan({"targets": [TARGET], "profile": "discovery"})
        self.assertEqual(discovery.exception.code, "scope_denied")
        scanned = restricted.redteam_nmap_scan(
            {"targets": [TARGET], "profile": "service", "ports": "21,80"}
        )
        self.assertTrue(scanned.get("ok"))
        with self.assertRaises(bridge_server.BridgeError) as fixed:
            restricted._require_fixed_port(TARGET, 445, "SMB read-only")
        self.assertEqual(fixed.exception.code, "scope_denied")
        restricted._require_fixed_port(TARGET, 80, "HTTP")
        with self.assertRaises(bridge_server.BridgeError) as plan_denied:
            restricted._validate_plan_scope_ports(
                {"batches": [{"target": f"http://{TARGET}:22/"}]}
            )
        self.assertEqual(plan_denied.exception.code, "scope_denied")
        restricted._validate_plan_scope_ports(
            {"batches": [{"target": f"http://{TARGET}:80/"}]}
        )
        with self.assertRaises(bridge_server.BridgeError) as out_of_scope:
            restricted._validate_plan_scope_ports(
                {"batches": [{"target": "http://203.0.113.5:80/"}]}
            )
        self.assertEqual(out_of_scope.exception.code, "scope_denied")

    def test_audit_records_start_begin_result_and_redacts(self) -> None:
        listed = self.call_tool("redteam_capabilities", {"status": "all"}, rid=50)
        self.assertFalse(listed["isError"], listed)
        requested = self.call_tool(
            "redteam_request_capability",
            {"capability_id": "credential.password_spray", "reason": "audit test", "target": TARGET},
            rid=51,
        )
        self.assertFalse(requested["isError"], requested)
        lines = [
            json.loads(line)
            for line in (self.root / "redteam" / "bridge" / "state" / "audit.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
            if line.strip()
        ]
        self.assertTrue(any(e.get("tool") == "bridge.start" and e.get("phase") == "start" for e in lines))
        self.assertTrue(
            any(e.get("tool") == "redteam_capabilities" and e.get("phase") == "result" for e in lines)
        )
        phases = [
            e.get("phase") for e in lines if e.get("tool") == "redteam_request_capability"
        ]
        self.assertIn("begin", phases)
        self.assertIn("result", phases)
        redacted = bridge_server._redact_audit_value(
            {
                "authorization": "Bearer secret-value",
                "cookie": "session=secret",
                "nested": {"api_key": "secret-key", "credential": "secret-cred", "note": "visible"},
                "items": [{"token": "secret-token"}, {"safe": "visible"}],
            }
        )
        self.assertEqual(redacted["authorization"], "[REDACTED]")
        self.assertEqual(redacted["cookie"], "[REDACTED]")
        self.assertEqual(redacted["nested"]["api_key"], "[REDACTED]")
        self.assertEqual(redacted["nested"]["credential"], "[REDACTED]")
        self.assertEqual(redacted["nested"]["note"], "visible")
        self.assertEqual(redacted["items"][0]["token"], "[REDACTED]")
        self.assertEqual(redacted["items"][1]["safe"], "visible")

    def test_audit_failure_is_visible_and_write_tools_fail_closed(self) -> None:
        broken = self.root / "audit-is-a-directory"
        broken.mkdir()
        self.bridge.audit_path = broken

        read_only = self.call_tool("redteam_capabilities", {"status": "all"}, rid=60)
        self.assertFalse(read_only["isError"], read_only)
        self.assertFalse(read_only["data"].get("audit_ok", True))
        self.assertTrue(read_only["data"].get("audit_error"))

        before_calls = len(self.bridge.calls)
        refused = self.call_tool("redteam_nmap_scan", {"targets": [TARGET]}, rid=61)
        self.assertTrue(refused["isError"], refused)
        self.assertEqual(refused["data"]["error"]["code"], "audit_error")
        self.assertEqual(len(self.bridge.calls), before_calls)

        req = urllib.request.Request(
            self.base + "/health", headers={"Authorization": f"Bearer {TOKEN}"}
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            health = json.loads(resp.read().decode("utf-8"))
        self.assertFalse(health["audit_ok"])
        self.assertTrue(health["last_audit_error"])

    def test_disruptive_tools_are_hidden_and_denied_by_default(self) -> None:
        names = {tool["name"] for tool in self.bridge.tools}
        self.assertNotIn("redteam_l2_isolate", names)
        self.assertNotIn("redteam_l2_restore", names)
        denied = self.call_tool(
            "redteam_l2_isolate", {"target": TARGET, "duration_seconds": 5}, rid=90
        )
        self.assertTrue(denied["isError"], denied)
        self.assertEqual(denied["data"]["error"]["code"], "policy_denied")

        req = urllib.request.Request(
            self.base + "/health", headers={"Authorization": f"Bearer {TOKEN}"}
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            health = json.loads(resp.read().decode("utf-8"))
        self.assertFalse(health["disruptive_enabled"])
        self.assertEqual(health["tools"], len(self.bridge.tools))

        enabled_config = bridge_server.BridgeConfig(
            workspace=self.root,
            token=TOKEN,
            allowed_scopes=bridge_server.parse_allowed_scopes("192.0.2.0/24"),
            allowed_tiers=frozenset({"safe-auto"}),
            db_path=self.bridge.cfg.db_path,
            nmap_exe=sys.executable,
            allow_disruptive=True,
        )
        enabled_bridge = FakeBridge(enabled_config)
        enabled_names = {tool["name"] for tool in enabled_bridge.tools}
        self.assertIn("redteam_l2_isolate", enabled_names)
        self.assertIn("redteam_l2_restore", enabled_names)

    def test_health_version_metadata(self) -> None:
        req = urllib.request.Request(
            self.base + "/health", headers={"Authorization": f"Bearer {TOKEN}"}
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            health = json.loads(resp.read().decode("utf-8"))
        self.assertEqual(health["bridge_version"], bridge_server.BRIDGE_VERSION)
        self.assertTrue(health["git_commit"])
        self.assertEqual(health["nuclei_image"], self.bridge.cfg.nuclei_image)
        self.assertIn("vulnkb", health)
        self.assertFalse(health["vulnkb"]["manifest_present"])


if __name__ == "__main__":
    unittest.main()
