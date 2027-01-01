from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import legacy  # noqa: E402
import match_assets  # noqa: E402

SCHEMA = ROOT / "schema.sql"


class LegacyFingerprintUnitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rules = legacy.load_fingerprint_rules()
        cls.products = legacy.load_eol_catalog()

    def test_tomcat_old_version_is_detected_and_eol(self) -> None:
        svc = {
            "state": "open", "service": "http", "product": "Apache Tomcat", "version": "8.5.51",
            "cpes": ["cpe:/a:apache:tomcat:8.5.51"],
            "scripts": [{"id": "http-title", "output": "Apache Tomcat/8.5.51"}],
        }
        app, rule = legacy.detect_app(svc, self.rules)
        self.assertIsNotNone(app)
        assert app is not None and rule is not None
        self.assertEqual(rule["id"], "apache_tomcat")
        self.assertEqual(app["category"], "web_middleware")
        self.assertEqual(app["version"], "8.5.51")
        self.assertEqual(app["confidence"], "high")
        eol = legacy.lookup_eol(app, rule, self.products, today="2027-01-01")
        self.assertEqual(eol["status"], "eol")
        self.assertEqual(eol["eol_date"], "2024-03-31")
        self.assertEqual(eol["cycle"], "8.5")

    def test_php_version_from_header_regex(self) -> None:
        svc = {
            "state": "open", "service": "http", "product": "", "version": "", "cpes": [],
            "scripts": [{"id": "http-headers", "output": "HTTP/1.1 200 OK\r\nX-Powered-By: PHP/7.4.3\r\n"}],
        }
        app, rule = legacy.detect_app(svc, self.rules)
        self.assertIsNotNone(app)
        assert app is not None and rule is not None
        self.assertEqual(rule["id"], "php")
        self.assertEqual(app["version"], "7.4.3")
        self.assertEqual(app["version_source"], "regex")
        eol = legacy.lookup_eol(app, rule, self.products, today="2027-01-01")
        self.assertEqual(eol["status"], "eol")
        self.assertEqual(eol["eol_date"], "2022-11-28")

    def test_oa_title_fingerprint_scores_login_and_sensitive(self) -> None:
        svc = {
            "state": "open", "service": "http", "product": "", "version": "", "cpes": [],
            "scripts": [{"id": "http-title", "output": "泛微协同管理应用平台 e-cology 9.0"}],
        }
        app, rule = legacy.detect_app(svc, self.rules)
        self.assertIsNotNone(app)
        assert app is not None and rule is not None
        self.assertEqual(rule["id"], "weaver_ecology")
        self.assertEqual(app["category"], "oa")
        self.assertEqual(app["confidence"], "low")
        eol = legacy.lookup_eol(app, rule, self.products, today="2027-01-01")
        self.assertEqual(eol["status"], "unknown")
        score, reasons = legacy.score_legacy(rule, app, eol, [])
        self.assertEqual(score, 4)
        self.assertIn("login_surface", reasons)
        self.assertIn("sensitive_category:oa", reasons)

    def test_current_nginx_cycle_is_supported(self) -> None:
        svc = {"state": "open", "service": "http", "product": "nginx", "version": "1.30.9", "cpes": []}
        app, rule = legacy.detect_app(svc, self.rules)
        self.assertIsNotNone(app)
        eol = legacy.lookup_eol(app, rule, self.products, today="2027-01-01")
        self.assertEqual(eol["status"], "supported")
        self.assertIsNone(eol.get("eol_date"))

    def test_jenkins_generic_cycle_does_not_claim_support(self) -> None:
        rule = next(r for r in self.rules if r["id"] == "jenkins")
        old = {"product": "Jenkins", "category": "devops", "rule_id": "jenkins",
               "confidence": "low", "version": "2.150.1"}
        eol = legacy.lookup_eol(old, rule, self.products, today="2027-01-01")
        self.assertEqual(eol["status"], "unknown")
        new = {**old, "version": "2.580.3"}
        eol2 = legacy.lookup_eol(new, rule, self.products, today="2027-01-01")
        self.assertEqual(eol2["status"], "supported")
        self.assertEqual(eol2["cycle"], "2.580")

    def test_unknown_service_has_no_guess(self) -> None:
        svc = {"state": "open", "service": "tcp", "product": "custom-app", "version": "1.0",
               "cpes": [], "scripts": [{"id": "http-title", "output": "Hello"}]}
        app, rule = legacy.detect_app(svc, self.rules)
        self.assertIsNone(app)
        self.assertIsNone(rule)


class LegacyMatchDocumentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = self.root / "vulnkb.sqlite"
        self.conn = sqlite3.connect(self.db)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA.read_text(encoding="utf-8"))
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute(
            "INSERT INTO vuln_source(name,version,source_hash,imported_at) VALUES ('nuclei-templates','test','x','now')"
        )
        for tid, tier, severity in [("ecology-detect", "safe-auto", "info"),
                                    ("tomcat-scripts", "safe-auto", "info")]:
            self.conn.execute(
                """INSERT INTO template_entry(template_id,name,severity,protocols_json,auto_tier,execution_lane,
                   signed,source_file,source_hash,size_bytes,imported_at,source_name)
                   VALUES (?,?,?,?,?,?,1,?,'h',1,'now','nuclei-templates')""",
                (tid, tid, severity, json.dumps(["http"]), tier, "worker-http-proxy", tid + ".yaml"),
            )
        self.conn.execute(
            """INSERT INTO vuln_entry(cve_id,title,cvss_severity,cwe_ids_json,refs_json,source_name,imported_at)
               VALUES ('CVE-2099-0001','tomcat demo candidate','high','[]','[]','nuclei-templates','now')"""
        )
        self.conn.execute(
            """INSERT INTO cpe_range(cve_id,criteria,part,vendor,product,version_end_excluding,vulnerable,source_name)
               VALUES ('CVE-2099-0001','cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*','a','apache','tomcat','8.5.52',1,'nvd')"""
        )
        self.conn.commit()

    def tearDown(self) -> None:
        self.conn.close()
        self.tmp.cleanup()

    def test_services_list_and_candidate_legacy_fields(self) -> None:
        doc = {"scan_id": "scan-legacy", "hosts": [{"ip": "192.0.2.30", "services": [
            {"port": 80, "protocol": "tcp", "state": "open", "service": "http",
             "product": "Apache Tomcat", "version": "8.5.51",
             "cpes": ["cpe:/a:apache:tomcat:8.5.51"],
             "scripts": [{"id": "http-title", "output": "Apache Tomcat/8.5.51"}]},
            {"port": 8081, "protocol": "tcp", "state": "open", "service": "http",
             "product": "", "version": "", "cpes": [],
             "scripts": [{"id": "http-title", "output": "泛微协同管理应用平台 e-cology"}]},
        ]}]}
        result = match_assets.match_document(doc, self.conn)
        self.assertEqual(result["summary"]["services_checked"], 2)
        self.assertEqual(result["summary"]["app_services"], 2)
        self.assertEqual(result["summary"]["app_services_eol"], 1)
        services = result["services"]
        self.assertEqual(services[0]["app_guess"], "Apache Tomcat")
        self.assertEqual(services[0]["eol_status"], "eol")
        self.assertEqual(services[0]["legacy_score"], 6)  # eol 3 + login_surface 2 + legacy_component 1
        self.assertIn("tomcat-scripts", [t["template_id"] for t in services[0]["nuclei_templates"]])
        self.assertEqual(services[1]["app_guess"], "泛微 e-cology")
        self.assertIn("ecology-detect", [t["template_id"] for t in services[1]["nuclei_templates"]])
        tomcat_candidates = [c for c in result["candidates"] if c["cve_id"] == "CVE-2099-0001"]
        self.assertEqual(len(tomcat_candidates), 1)
        legacy_info = tomcat_candidates[0]["legacy"]
        self.assertEqual(legacy_info["app_guess"], "Apache Tomcat")
        self.assertEqual(legacy_info["eol_status"], "eol")
        self.assertEqual(legacy_info["legacy_score"], 6)


if __name__ == "__main__":
    unittest.main()
