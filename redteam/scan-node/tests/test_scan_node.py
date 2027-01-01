from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import nmap_normalize  # noqa: E402
import nmap_runner  # noqa: E402
import windows_services  # noqa: E402

SAMPLE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV 192.0.2.10" start="1700000000" startstr="Tue Nov 14 22:13:20 2023" version="7.95" xmloutputversion="1.05">
<host starttime="1700000000" endtime="1700000005">
  <status state="up" reason="syn-ack" reason_ttl="64"/>
  <address addr="192.0.2.10" addrtype="ipv4"/>
  <address addr="00:11:22:33:44:55" addrtype="mac" vendor="Example"/>
  <hostnames><hostname name="demo.internal" type="PTR"/></hostnames>
  <ports>
    <port protocol="tcp" portid="21">
      <state state="open" reason="syn-ack" reason_ttl="64"/>
      <service name="ftp" product="vsftpd" version="2.3.4" extrainfo="backdoor" ostype="Unix" method="probed" conf="10">
        <cpe>cpe:/a:vsftpd:vsftpd:2.3.4</cpe>
      </service>
      <script id="ftp-anon" output="Anonymous FTP login allowed"/>
    </port>
    <port protocol="tcp" portid="22"><state state="closed" reason="reset"/></port>
  </ports>
  <hostscript><script id="smb-os-discovery" output="Windows"/></hostscript>
  <os><osmatch name="Linux 2.6.x" accuracy="98" line="1"><osclass type="general purpose"><cpe>cpe:/o:linux:linux_kernel:2.6</cpe></osclass></osmatch></os>
</host>
<runstats><finished time="1700000006" timestr="Tue Nov 14 22:13:26 2023" elapsed="6.00" summary="Nmap done" exit="success"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>
"""


class ScanNodeTests(unittest.TestCase):
    def test_normalize_nmap_xml(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.xml"
            p.write_text(SAMPLE_XML, encoding="utf-8")
            doc = nmap_normalize.normalize_nmap_xml(p)
        self.assertEqual(doc["schema_version"], 1)
        self.assertEqual(doc["stats"]["hosts_up"], 1)
        self.assertEqual(doc["stats"]["services_open"], 1)
        host = doc["hosts"][0]
        self.assertEqual(host["ip"], "192.0.2.10")
        self.assertEqual(host["hostnames"], ["demo.internal"])
        self.assertEqual(len(host["services"]), 1)  # closed port skipped
        svc = host["services"][0]
        self.assertEqual(svc["port"], 21)
        self.assertEqual(svc["state"], "open")
        self.assertEqual(svc["product"], "vsftpd")
        self.assertEqual(svc["version"], "2.3.4")
        self.assertEqual(svc["cpes"], ["cpe:/a:vsftpd:vsftpd:2.3.4"])
        self.assertEqual(svc["scripts"][0]["id"], "ftp-anon")
        self.assertEqual(host["os_matches"][0]["cpes"], ["cpe:/o:linux:linux_kernel:2.6"])
        self.assertEqual(len(doc["source"]["xml_sha256"]), 64)

    def test_runner_scope_validation_and_dry_run(self) -> None:
        args = nmap_runner.argparse.Namespace(
            targets=["192.0.2.10"], targets_file=None, scope=["192.0.2.0/24"], scope_file=None,
            profile="service", ports="21,22", scripts=None, allow_risk_scripts=False,
            max_rate=50, max_retries=1, host_timeout="30s", no_os=True,
            out_dir=Path("unused"), name="test", nmap="nmap", timeout=30, overwrite=False, dry_run=True,
        )
        result = nmap_runner.run_scan(args)
        self.assertTrue(result["dry_run"])
        self.assertIn("-sV", result["argv"])
        self.assertIn("safe and not broadcast,discovery and not broadcast", result["argv"])
        self.assertIn("192.0.2.10", result["argv"])
        with self.assertRaises(ValueError):
            nmap_runner.validate_targets(["198.51.100.7"], nmap_runner.parse_scope(["192.0.2.0/24"]))
        with self.assertRaises(ValueError):
            nmap_runner.validate_targets(["--script=vuln"], [])
        # risk script category is refused without explicit flag
        args.scripts = "vuln"
        args.dry_run = True
        with self.assertRaises(ValueError):
            nmap_runner.run_scan(args)
        args.allow_risk_scripts = True
        self.assertTrue(nmap_runner.run_scan(args)["dry_run"])

    def test_windows_service_exposure_mapping(self) -> None:
        normalized = {
            "hosts": [{
                "ip": "192.0.2.10", "status": "up",
                "services": [
                    {"port": 5985, "state": "open", "service": "http", "product": "Microsoft HTTPAPI httpd", "version": "2.0"},
                    {"port": 5986, "state": "open", "service": "https"},
                    {"port": 3389, "state": "open", "service": "ms-wbt-server"},
                    {"port": 1433, "state": "open", "service": "ms-sql-s"},
                    {"port": 445, "state": "open", "service": "microsoft-ds"},
                    {"port": 22, "state": "open", "service": "ssh"},
                    {"port": 5985, "state": "closed", "service": "http"},
                ],
            }]
        }
        result = windows_services.analyze(normalized)
        summary = result["summary"]
        self.assertEqual(summary["exposure_counts"], {
            "mssql": 1, "rdp": 1, "smb": 1, "winrm-http": 1, "winrm-https": 1,
        })
        self.assertEqual(summary["hosts_with"]["winrm-http"], ["192.0.2.10"])
        self.assertEqual(summary["hosts_with"]["mssql"], ["192.0.2.10"])
        self.assertEqual(len(result["hosts"][0]["exposures"]), 5)

    def test_smb_security_parsing(self) -> None:
        not_required = windows_services.analyze_smb_security({
            "hosts": [{"ip": "192.0.2.10", "services": [{
                "port": 445, "state": "open", "scripts": [{
                    "id": "smb2-security-mode",
                    "output": "3.1.1:\n    Message signing enabled but not required",
                }],
            }]}]
        })
        self.assertEqual(not_required["signing"], "not_required")
        required = windows_services.analyze_smb_security({
            "hosts": [{"ip": "192.0.2.11", "services": [{
                "port": 445, "state": "open", "scripts": [{
                    "id": "smb2-security-mode",
                    "output": "3.1.1:\n    Message signing enabled and required",
                }],
            }]}]
        })
        self.assertEqual(required["signing"], "required")

    def test_runner_real_localhost_optional(self) -> None:
        nmap_exe = nmap_runner.find_nmap(None)
        with tempfile.TemporaryDirectory() as td:
            args = nmap_runner.argparse.Namespace(
                targets=["127.0.0.1"], targets_file=None, scope=["127.0.0.0/8"], scope_file=None,
                profile="service", ports="8787", scripts="banner", allow_risk_scripts=False,
                max_rate=50, max_retries=1, host_timeout="20s", no_os=True,
                out_dir=Path(td), name="localhost-test", nmap=nmap_exe, timeout=60, overwrite=False, dry_run=False,
            )
            try:
                result = nmap_runner.run_scan(args)
            except Exception as exc:
                if "not found" in str(exc).lower():
                    self.skipTest("nmap not installed")
                raise
            self.assertEqual(result["exit_code"], 0)
            norm = json.loads(Path(result["normalized_path"]).read_text(encoding="utf-8"))
            self.assertGreaterEqual(norm["stats"]["hosts_total"], 1)


if __name__ == "__main__":
    unittest.main()
