#!/usr/bin/env python3
"""Match normalized Nmap service fingerprints against NVD CPE ranges and enrich
candidates with Nuclei template IDs / ExploitDB references.

Outputs L0 candidate correlations only. A candidate is NOT a confirmed
vulnerability; later stages must run Nuclei/independent validation.
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from version_utils import canonical_cpe, cpe23_fields, slug, version_in_cpe_range  # noqa: E402
import legacy as legacy_fp  # noqa: E402

DEFAULT_DB = Path(__file__).resolve().parent / "data" / "vulnkb.sqlite"

# Nmap product/service names -> possible NVD CPE product identifiers. Keep this
# small and conservative; exact Nmap CPE matches are preferred.
PRODUCT_ALIASES: dict[str, set[str]] = {
    "apache_httpd": {"http_server", "httpd", "apache_http_server"},
    "apache_http_server": {"http_server", "httpd"},
    "httpd": {"http_server", "apache_http_server"},
    "apache_tomcat": {"tomcat", "tomcat_catalina"},
    "tomcat": {"tomcat"},
    "samba_smbd": {"samba"},
    "smbd": {"samba"},
    "samba": {"samba"},
    "openssh": {"openssh"},
    "openssh_for_windows": {"openssh"},
    "vsftpd": {"vsftpd"},
    "proftpd": {"proftpd"},
    "postgresql": {"postgresql"},
    "postgresql_db": {"postgresql"},
    "mysql": {"mysql", "mysql_server"},
    "mariadb": {"mariadb"},
    "nginx": {"nginx"},
    "lighttpd": {"lighttpd"},
    "tigervnc": {"tigervnc"},
    "putty": {"putty"},
    "microsoft_smb": {"smb", "server_message_block"},
}
# Nmap CPE vendor name -> NVD CPE vendor aliases occasionally differ.
VENDOR_ALIASES: dict[str, set[str]] = {
    "vsftpd": {"vsftpd_project"},
    "apache_http_server": {"apache"},
}
CONF_RANK = {"low": 1, "medium": 2, "high": 3}
SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 0}
STAGE_PRIORITY = {
    "L2-exploit-approved": 5,
    "L1-safe-auto-template": 4,
    "L1-needs-approval-template": 3,
    "L3-edb-manual-evidence-needed": 2,
    "L0-nvd-candidate-only": 1,
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _clean_cpe_version(v: str | None) -> str | None:
    if v in (None, "", "*", "-"):
        return None
    return str(v).replace("\\", "")


def _concrete_version(v: str | None) -> str | None:
    """Return a usable single version string, or None for Nmap range guesses.

    Examples kept: '2.3.4', '4.7p1 Debian 8ubuntu1' -> '4.7p1',
    '5.0.51a-3ubuntu5'. Examples refused: '3.X - 4.X', '8.3.0 - 8.3.7'.
    Matching an application version against an unrelated OS CPE is refused
    separately by requiring part in ('a', 'h') for service fingerprints.
    """
    if not v:
        return None
    s = str(v).strip()
    if not s or not s[0].isdigit():
        return None
    if re.search(r"(?i)\bx\b|x\.x|\s-\s|\s~\s|,|\bor\b", s):
        return None
    return s.split()[0]


def _product_set(service: dict[str, Any]) -> set[str]:
    names = {slug(service.get("product")), slug(service.get("service"))}
    out: set[str] = set()
    for n in names:
        if not n:
            continue
        out.add(n)
        out.update(PRODUCT_ALIASES.get(n, set()))
        # Strip common Nmap product suffixes, e.g. "PostgreSQL DB" -> postgres.
        for suffix in ("_db", "_server", "_httpd", "_smbd"):
            if n.endswith(suffix):
                out.add(n[: -len(suffix)])
    return {x for x in out if x and x not in {"unknown", "tcp", "udp", "ssl", "http", "https"}}


def _template_refs(conn: sqlite3.Connection, cve_id: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        """SELECT te.template_id,te.name,te.severity,te.auto_tier,te.signed,te.execution_lane,te.risky_tags_json
           FROM template_cve tc JOIN template_entry te ON te.template_id=tc.template_id
           WHERE tc.cve_id=?""", (cve_id,),
    ).fetchall()
    out = [
        {"template_id": r[0], "name": r[1], "severity": r[2], "auto_tier": r[3],
         "signed": bool(r[4]), "execution_lane": r[5], "risky_tags": json.loads(r[6])}
        for r in rows
    ]
    out.sort(key=lambda x: (-SEVERITY_RANK.get(x["severity"], 0), x["template_id"]))
    return out


def _exploit_refs(conn: sqlite3.Connection, cve_id: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        """SELECT er.external_id,er.title,er.edb_type,er.platform,er.file_path,er.source_url,er.edb_verified
           FROM exploit_cve ec JOIN exploit_ref er
             ON er.source_name=ec.source_name AND er.external_id=ec.external_id
           WHERE ec.source_name='exploitdb' AND ec.cve_id=?
           ORDER BY COALESCE(er.edb_verified,0) DESC, CAST(er.external_id AS INTEGER)""", (cve_id,),
    ).fetchall()
    return [
        {"source": "exploitdb", "external_id": r[0], "title": r[1], "type": r[2],
         "platform": r[3], "file_path": r[4], "source_url": r[5], "edb_verified": r[6]}
        for r in rows
    ]


def _stage_for(templates: list[dict[str, Any]], exploits: list[dict[str, Any]]) -> str:
    tiers = {t["auto_tier"] for t in templates}
    if "exploit-approved" in tiers:
        return "L2-exploit-approved"
    if "safe-auto" in tiers:
        return "L1-safe-auto-template"
    if templates:
        return "L1-needs-approval-template"
    if exploits:
        return "L3-edb-manual-evidence-needed"
    return "L0-nvd-candidate-only"


def _row_reason(kind: str, row: sqlite3.Row, version: str | None, **extra: Any) -> dict[str, Any]:
    reason = {
        "kind": kind, "cve_id": row["cve_id"], "criteria": row["criteria"],
        "part": row["part"], "vendor": row["vendor"], "product": row["product"],
        "fixed_version": row["version"], "asset_version": version,
        "version_start_including": row["version_start_including"],
        "version_start_excluding": row["version_start_excluding"],
        "version_end_including": row["version_end_including"],
        "version_end_excluding": row["version_end_excluding"],
    }
    reason.update(extra)
    return reason


def match_service(conn: sqlite3.Connection, service: dict[str, Any]) -> list[dict[str, Any]]:
    """Return candidate dicts (without service metadata) for one normalized service."""
    if str(service.get("state", "open")).lower() != "open":
        return []
    version_field = _concrete_version(service.get("version"))
    cpes_raw = service.get("cpes") or []
    if isinstance(cpes_raw, str):
        cpes_raw = [cpes_raw]
    exact_cpes = [c for c in (canonical_cpe(x) for x in cpes_raw) if c]
    found: dict[str, dict[str, Any]] = {}

    def consider(cve_id: str, confidence: str, reason: dict[str, Any]) -> None:
        item = found.get(cve_id)
        if item is None:
            found[cve_id] = {"confidence": confidence, "reasons": [reason]}
            return
        if CONF_RANK[confidence] > CONF_RANK[item["confidence"]]:
            item["confidence"] = confidence
        # Deduplicate identical reasons while capping pathological CPE lists.
        key_repr = json.dumps(reason, sort_keys=True, ensure_ascii=False)
        if len(item["reasons"]) < 24 and all(
            json.dumps(r, sort_keys=True, ensure_ascii=False) != key_repr for r in item["reasons"]
        ):
            item["reasons"].append(reason)

    # 1) Exact Nmap CPE vendor/product match: highest confidence.
    matched_exact_product = False
    for cpe in exact_cpes:
        fields = cpe23_fields(cpe)
        if not fields:
            continue
        vendor, product, part = fields["vendor"].lower(), fields["product"].lower(), fields["part"].lower()
        if vendor in {"*", "-"} or product in {"*", "-"}:
            continue
        # Nmap service cpes often also carry a generic OS CPE such as
        # cpe:/o:linux:linux_kernel. It must not be matched with the service's
        # application version (that caused thousands of false Linux CVEs on an
        # OpenSSH port). Service matches use application/hardware CPEs only.
        if part not in {"a", "h"}:
            continue
        cpe_version = _clean_cpe_version(fields["version"])
        version = cpe_version or version_field
        vendors = sorted({vendor} | VENDOR_ALIASES.get(vendor, set()))
        vmarks = ",".join("?" for _ in vendors)
        rows = conn.execute(
            f"""SELECT * FROM cpe_range
                WHERE vulnerable=1 AND vendor IN ({vmarks}) AND product=? AND part IN (?, '*', '-')""",
            (*vendors, product, part),
        ).fetchall()
        if rows:
            matched_exact_product = True
        for row in rows:
            if version_in_cpe_range(
                version, row["version"], row["version_start_including"], row["version_start_excluding"],
                row["version_end_including"], row["version_end_excluding"],
            ):
                wildcard_unbounded = (
                    _clean_cpe_version(row["version"]) is None
                    and not any(row[k] for k in ("version_start_including", "version_start_excluding",
                                                 "version_end_including", "version_end_excluding"))
                )
                conf = "medium" if wildcard_unbounded else "high"
                consider(row["cve_id"], conf, _row_reason("cpe-exact", row, version, asset_cpe=cpe))

    # 2) Product-name fallback only when service has no exact CPE product hit and
    #    has a concrete version. Product-only matches are explicitly medium/low.
    if not matched_exact_product and version_field:
        products = sorted(_product_set(service))
        if products:
            placeholders = ",".join("?" for _ in products)
            rows = conn.execute(
                f"""SELECT * FROM cpe_range
                    WHERE vulnerable=1 AND product IN ({placeholders}) AND part IN ('a','o','*','-')""",
                products,
            ).fetchall()
            for row in rows:
                if version_in_cpe_range(
                    version_field, row["version"], row["version_start_including"], row["version_start_excluding"],
                    row["version_end_including"], row["version_end_excluding"],
                ):
                    fixed = _clean_cpe_version(row["version"])
                    # Product-only + a concrete version matched a version range
                    # (or fixed version) => medium confidence by design.
                    conf = "medium"
                    consider(row["cve_id"], conf, _row_reason(
                        "product-version-range", row, version_field,
                        asset_product=service.get("product"), matched_product=row["product"],
                    ))

    results: list[dict[str, Any]] = []
    for cve_id, info in found.items():
        templates = _template_refs(conn, cve_id)
        exploits = _exploit_refs(conn, cve_id)
        results.append({
            "cve_id": cve_id, "confidence": info["confidence"], "reasons": info["reasons"],
            "nuclei_templates": templates, "exploit_refs": exploits,
            "stage": _stage_for(templates, exploits),
        })
    results.sort(key=lambda x: (-CONF_RANK[x["confidence"]], -STAGE_PRIORITY[x["stage"]], x["cve_id"]))
    return results


def _iter_services(doc: dict[str, Any]):
    for host in doc.get("hosts", []) or []:
        if not isinstance(host, dict):
            continue
        ip = host.get("ip")
        if not isinstance(ip, str) or not ip:
            continue
        for svc in host.get("services", []) or []:
            if not isinstance(svc, dict):
                continue
            if str(svc.get("state", "open")).lower() != "open":
                continue
            service = dict(svc)
            service["ip"] = ip
            yield service


def match_document(doc: dict[str, Any], conn: sqlite3.Connection, scan_id: str | None = None,
                   task_id: str = "", rules: list[dict[str, Any]] | None = None,
                   eol_products: dict[str, Any] | None = None) -> dict[str, Any]:
    started = time.time()
    source = doc.get("source") if isinstance(doc.get("source"), dict) else {}
    if not scan_id:
        scan_id = str(doc.get("scan_id") or source.get("scan_id") or "")
    if not scan_id:
        scan_id = "scan-" + ((source.get("xml_sha256") or "")[:12] or "manual")
    generated = utc_now()
    if rules is None:
        rules = legacy_fp.load_fingerprint_rules()
    if eol_products is None:
        eol_products = legacy_fp.load_eol_catalog()
    candidates: list[dict[str, Any]] = []
    app_services: list[dict[str, Any]] = []
    services_seen = 0
    hosts_with_services: set[str] = set()
    for svc in _iter_services(doc):
        services_seen += 1
        ip = svc["ip"]
        hosts_with_services.add(ip)
        port = svc.get("port")
        proto = str(svc.get("protocol") or "tcp").lower()
        try:
            port_i = int(port) if port is not None else None
        except (TypeError, ValueError):
            port_i = None
        service_key = f"{ip}:{port}/{proto}"
        matches = match_service(conn, svc)
        enrichment = legacy_fp.enrich_service(svc, conn, rules, eol_products, matches)
        legacy_info = enrichment["legacy"] if enrichment else None
        if enrichment and legacy_info:
            app_services.append({
                "scan_id": scan_id, "task_id": task_id, "service_key": service_key,
                "ip": ip, "port": port_i, "protocol": proto,
                "service": svc.get("service"), "product": svc.get("product"),
                "version": svc.get("version"), "extrainfo": svc.get("extrainfo"),
                "cpe": (svc.get("cpes") or [None])[0] if isinstance(svc.get("cpes"), list) else svc.get("cpes"),
                **legacy_info,
                "app": enrichment["app"], "eol": enrichment["eol"],
                "nuclei_templates": enrichment["templates"],
                "cve_candidate_count": len(matches),
                "cve_ids": sorted({m["cve_id"] for m in matches})[:10],
            })
        for m in matches:
            candidates.append({
                "scan_id": scan_id, "task_id": task_id, "service_key": service_key,
                "ip": ip, "port": port_i, "protocol": proto,
                "service": svc.get("service"), "product": svc.get("product"),
                "version": svc.get("version"), "extrainfo": svc.get("extrainfo"),
                "cpe": (svc.get("cpes") or [None])[0] if isinstance(svc.get("cpes"), list) else svc.get("cpes"),
                "cpes": svc.get("cpes") or [],
                "legacy": legacy_info,
                **m,
            })
    app_services.sort(key=lambda s: (-int(s.get("legacy_score") or 0), str(s.get("ip")), int(s.get("port") or 0)))
    by_conf = Counter(c["confidence"] for c in candidates)
    by_stage = Counter(c["stage"] for c in candidates)
    summary = {
        "hosts": len(doc.get("hosts", []) or []), "hosts_with_services": len(hosts_with_services),
        "services_checked": services_seen, "candidates": len(candidates),
        "unique_cves": len({c["cve_id"] for c in candidates}),
        "by_confidence": dict(sorted(by_conf.items())), "by_stage": dict(sorted(by_stage.items())),
        "with_nuclei_template": sum(bool(c["nuclei_templates"]) for c in candidates),
        "with_exploitdb_ref": sum(bool(c["exploit_refs"]) for c in candidates),
        "app_services": len(app_services),
        "app_services_eol": sum(1 for s in app_services if s.get("eol_status") == "eol"),
        "legacy_high": sum(1 for s in app_services if int(s.get("legacy_score") or 0) >= 5),
    }
    return {
        "schema_version": 1, "scan_id": scan_id, "task_id": task_id, "generated_at": generated,
        "source": source, "summary": summary, "candidates": candidates,
        "services": app_services,
        "elapsed_seconds": round(time.time() - started, 3),
    }


def write_candidates(conn: sqlite3.Connection, result: dict[str, Any]) -> int:
    scan_id = result["scan_id"]
    rows = []
    for c in result["candidates"]:
        rows.append((
            scan_id, c.get("task_id", ""), c["service_key"], c["ip"], c["port"], c["protocol"],
            c.get("service"), c.get("product"), c.get("version"), c.get("cpe"), c["cve_id"],
            c["confidence"], json.dumps(c["reasons"], ensure_ascii=False),
            json.dumps(c["nuclei_templates"], ensure_ascii=False),
            json.dumps(c["exploit_refs"], ensure_ascii=False), c["stage"], "candidate",
            result["generated_at"],
        ))
    with conn:
        conn.execute("DELETE FROM asset_candidate WHERE scan_id=?", (scan_id,))
        conn.executemany(
            """INSERT OR REPLACE INTO asset_candidate(
                scan_id,task_id,service_key,ip,port,protocol,service,product,version,cpe,cve_id,
                confidence,reasons_json,nuclei_templates_json,exploit_refs_json,stage,status,created_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", rows,
        )
    return len(rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--assets", required=True, type=Path, help="normalized Nmap JSON (schema_version 1)")
    ap.add_argument("--db", type=Path, default=DEFAULT_DB)
    ap.add_argument("--out", type=Path, default=None, help="candidate JSON output path (default stdout only)")
    ap.add_argument("--scan-id", default=None)
    ap.add_argument("--task-id", default="")
    ap.add_argument("--no-db-write", action="store_true", help="do not store asset_candidate rows")
    args = ap.parse_args(argv)
    try:
        doc = json.loads(args.assets.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            raise ValueError("assets JSON must be an object")
        conn = sqlite3.connect(str(args.db.resolve()))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        result = match_document(doc, conn, args.scan_id, args.task_id)
        if not args.no_db_write:
            write_candidates(conn, result)
        conn.close()
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    text = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    print(json.dumps(result["summary"], ensure_ascii=False, indent=2), file=sys.stderr if not args.out else sys.stdout)
    if args.out:
        print(f"written: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
