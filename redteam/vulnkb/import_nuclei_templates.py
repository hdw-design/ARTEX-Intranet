#!/usr/bin/env python3
"""Import Nuclei template *metadata* into a local SQLite VulnKB index.

Only reads YAML metadata; never executes a template or sends network traffic.
The conservative ``auto_tier`` is an initial policy hint, not proof that a
template is non-destructive. M3's execution layer must still enforce HTTP
method/template-hash/risk checks.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import yaml

SOURCE_NAME = "nuclei-templates"
DEFAULT_DB = Path(__file__).resolve().parent / "data" / "vulnkb.sqlite"
DEFAULT_REPORT = Path(__file__).resolve().parent / "data" / "nuclei_templates_report.json"
DEFAULT_POLICY = Path(__file__).resolve().parent / "template_policy.json"
SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"

SKIP_DIRS = {".git", ".github", "helpers", "profiles", "workflows"}
KNOWN_PROTOCOLS = {
    "http", "requests", "network", "dns", "ssl", "websocket", "headless",
    "file", "whois", "code", "javascript", "cloud", "dast", "tcp", "udp",
    "flow",
}

# Clearly destructive: never auto-run.
FORBIDDEN_TAGS = {
    "dos", "ddos", "wiper", "ransomware", "destructive",
}
# Require explicit approval before automatic execution. Detection templates
# whose only action is a read-only GET often have none of these.
NEEDS_APPROVAL_TAGS = {
    "intrusive", "brute-force", "bruteforce", "fuzz", "fuzzing", "oast",
    "headless", "default-login", "default-logins", "authenticated", "login",
    "dast", "deserialization", "upload", "file-upload", "rce", "exploit",
}
RISKY_ANY_TAG = FORBIDDEN_TAGS | NEEDS_APPROVAL_TAGS

DIGEST_RE = re.compile(r"(?m)^#\s*digest:\s*([0-9a-fA-F:]+)\s*$")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _dedupe(values: Iterable[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for value in values:
        v = str(value).strip()
        if v and v not in seen:
            seen.add(v)
            out.append(v)
    return out


def as_list(value: Any, *, split_commas: bool = False) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        raw: list[Any] = []
        for item in value:
            if isinstance(item, (list, tuple, set)):
                raw.extend(item)
            else:
                raw.append(item)
    else:
        raw = [value]
    out: list[str] = []
    for item in raw:
        if item is None:
            continue
        s = str(item).strip()
        if not s:
            continue
        if split_commas and "," in s:
            out.extend(part.strip() for part in s.split(",") if part.strip())
        else:
            out.append(s)
    return _dedupe(out)


def normalize_tags(value: Any) -> list[str]:
    parts: list[str] = []
    for item in as_list(value, split_commas=True):
        parts.extend(p.strip().lower() for p in re.split(r"[\s,]+", item) if p.strip())
    return _dedupe(parts)


def normalize_cves(value: Any, template_id: str) -> list[str]:
    cves: list[str] = []
    for item in as_list(value, split_commas=True):
        for match in CVE_RE.findall(item):
            cves.append(match.upper())
    if CVE_RE.fullmatch(template_id.strip()):
        cves.append(template_id.strip().upper())
    return _dedupe(cves)


def to_float(value: Any) -> float | None:
    if value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def detect_protocols(data: dict[str, Any], relative_path: str) -> tuple[list[str], bool]:
    keys = {str(k).lower() for k in data.keys()}
    uses_flow = "flow" in keys
    protocols: list[str] = []
    for key in keys & KNOWN_PROTOCOLS:
        if key == "requests":
            protocols.append("http")
        elif key == "flow":
            continue
        else:
            protocols.append(key)
    if not protocols:
        # Fallback: first path segment when the top-level key is unusual.
        top = relative_path.split("/", 1)[0].lower()
        if top in KNOWN_PROTOCOLS and top not in {"requests", "flow"}:
            protocols.append("http" if top == "requests" else top)
    return sorted(set(protocols)) or ["unknown"], uses_flow


def auto_tier_for(template_id: str, tags: list[str], protocols: list[str],
                  signed: bool, policy: dict[str, set[str]]) -> tuple[str, list[str]]:
    risky = sorted(set(tags) & RISKY_ANY_TAG)
    tid = template_id.lower()
    if tid in policy["forbidden"] or set(tags) & FORBIDDEN_TAGS:
        return "forbidden-auto", risky
    if tid in policy["exploit_approved"]:
        return "exploit-approved", risky
    if tid in policy["force_safe"]:
        return "safe-auto", risky
    if tid in policy["force_approval"]:
        return "needs-approval", risky
    non_http = [p for p in protocols if p not in {"http"}]
    if not signed or risky or non_http or protocols == ["unknown"]:
        return "needs-approval", risky
    return "safe-auto", risky


def load_policy(path: Path | None) -> dict[str, set[str]]:
    result = {
        "forbidden": set(), "exploit_approved": set(),
        "force_approval": set(), "force_safe": set(),
    }
    if path is None or not path.exists():
        return result
    raw = json.loads(path.read_text(encoding="utf-8"))

    def lower_set(key: str) -> set[str]:
        return {str(x).strip().lower() for x in raw.get(key, []) if str(x).strip()}

    result["forbidden"] = lower_set("forbidden_ids")
    result["exploit_approved"] = lower_set("exploit_approved_ids")
    result["force_approval"] = lower_set("force_needs_approval_ids")
    result["force_safe"] = lower_set("force_safe_auto_ids")
    return result


def iter_template_files(templates_dir: Path):
    for path in sorted(templates_dir.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in {".yaml", ".yml"}:
            continue
        rel = path.relative_to(templates_dir)
        if any(part in SKIP_DIRS for part in rel.parts[:-1]):
            continue
        yield path, rel.as_posix()


def import_templates(templates_dir: Path, db_path: Path, policy_path: Path | None = DEFAULT_POLICY,
                     report_path: Path | None = DEFAULT_REPORT, source_version: str = "unknown") -> dict[str, Any]:
    started = time.time()
    templates_dir = templates_dir.resolve()
    db_path = db_path.resolve()
    if not templates_dir.is_dir():
        raise FileNotFoundError(f"templates directory not found: {templates_dir}")
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if report_path is not None:
        report_path.parent.mkdir(parents=True, exist_ok=True)
    policy = load_policy(policy_path.resolve() if policy_path else None)
    schema = SCHEMA_PATH.read_text(encoding="utf-8")
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(schema)
    now = utc_now()
    stats = {
        "templates_dir": str(templates_dir), "db_path": str(db_path),
        "source_version": source_version, "source_name": SOURCE_NAME,
        "schema_version": 1, "started_at": now,
    }
    severity: Counter[str] = Counter()
    protocols_count: Counter[str] = Counter()
    tier_count: Counter[str] = Counter()
    lane_count: Counter[str] = Counter()
    skipped_non_template = 0
    errors: list[dict[str, str]] = []
    total_errors = 0
    duplicate_ids: list[str] = []
    seen_ids: set[str] = set()
    aggregate = hashlib.sha256()

    try:
        checksum_path = templates_dir / "templates-checksum.txt"
        manifest_hash = hashlib.sha256(checksum_path.read_bytes()).hexdigest() if checksum_path.exists() else ""
        conn.execute("DELETE FROM vuln_source WHERE name = ?", (SOURCE_NAME,))
        conn.execute(
            "INSERT INTO vuln_source(name, version, source_hash, imported_at, metadata_json) VALUES (?,?,?,?,?)",
            (SOURCE_NAME, source_version, manifest_hash, now, json.dumps({"templates_dir": str(templates_dir)})),
        )

        for path, rel in iter_template_files(templates_dir):
            try:
                raw_bytes = path.read_bytes()
                text = raw_bytes.decode("utf-8")
                data = yaml.safe_load(text)
            except UnicodeDecodeError as exc:
                skipped_non_template += 1
                errors.append({"file": rel, "error": f"encoding: {exc}"})
                total_errors += 1
                continue
            except yaml.YAMLError as exc:
                skipped_non_template += 1
                errors.append({"file": rel, "error": f"yaml: {str(exc).splitlines()[0][:240]}"})
                total_errors += 1
                continue
            except OSError as exc:
                skipped_non_template += 1
                errors.append({"file": rel, "error": f"io: {exc}"})
                total_errors += 1
                continue

            if not isinstance(data, dict):
                skipped_non_template += 1
                continue
            template_id = data.get("id")
            info = data.get("info")
            if not isinstance(template_id, str) or not template_id.strip() or not isinstance(info, dict):
                skipped_non_template += 1
                continue
            template_id = template_id.strip()
            if template_id in seen_ids:
                duplicate_ids.append(template_id)
                continue
            seen_ids.add(template_id)

            file_hash = hashlib.sha256(raw_bytes).hexdigest()
            aggregate.update(f"{rel}\0{file_hash}\n".encode("utf-8"))
            digest_match = DIGEST_RE.search(text)
            digest = digest_match.group(1) if digest_match else None
            signed = digest is not None
            protocols, uses_flow = detect_protocols(data, rel)
            tags = normalize_tags(info.get("tags"))
            authors = as_list(info.get("author"), split_commas=True)
            classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
            cves = normalize_cves(classification.get("cve-id"), template_id)
            cwes = _dedupe(x.upper() for x in as_list(classification.get("cwe-id"), split_commas=True))
            metadata = info.get("metadata") if isinstance(info.get("metadata"), dict) else {}
            references = as_list(info.get("reference"), split_commas=False)
            cpes = as_list(classification.get("cpe"), split_commas=False)
            tier, risky_tags = auto_tier_for(template_id, tags, protocols, signed, policy)
            lane = "worker-http-proxy" if protocols == ["http"] else "external-node-or-review"
            description = info.get("description")
            if not isinstance(description, str):
                description = None if description is None else str(description)
            severity_value = str(info.get("severity", "unknown")).strip().lower() or "unknown"
            row = (
                template_id, str(info.get("name", template_id)).strip(), severity_value,
                json.dumps(authors, ensure_ascii=False), description,
                json.dumps(protocols), json.dumps(tags), json.dumps(cves), json.dumps(cwes),
                to_float(classification.get("cvss-score")), classification.get("cvss-metrics"),
                to_float(classification.get("epss-score")), to_float(classification.get("epss-percentile")),
                json.dumps(references, ensure_ascii=False), json.dumps(cpes, ensure_ascii=False),
                json.dumps(metadata, ensure_ascii=False, default=str), int(signed), digest, int(uses_flow),
                json.dumps(risky_tags), tier, lane, rel, file_hash, len(raw_bytes), now, SOURCE_NAME,
            )
            conn.execute(
                """INSERT OR REPLACE INTO template_entry(
                    template_id,name,severity,authors_json,description,protocols_json,tags_json,
                    cve_ids_json,cwe_ids_json,cvss_score,cvss_metrics,epss_score,epss_percentile,
                    references_json,cpes_json,metadata_json,signed,digest,uses_flow,risky_tags_json,
                    auto_tier,execution_lane,source_file,source_hash,size_bytes,imported_at,source_name
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", row,
            )
            conn.executemany("INSERT OR IGNORE INTO template_protocol(template_id,protocol) VALUES (?,?)",
                             [(template_id, p) for p in protocols])
            conn.executemany("INSERT OR IGNORE INTO template_tag(template_id,tag) VALUES (?,?)",
                             [(template_id, t) for t in tags])
            conn.executemany("INSERT OR IGNORE INTO template_cve(template_id,cve_id) VALUES (?,?)",
                             [(template_id, c) for c in cves])
            severity[severity_value] += 1
            for p in protocols:
                protocols_count[p] += 1
            tier_count[tier] += 1
            lane_count[lane] += 1

        content_hash = aggregate.hexdigest()
        conn.execute("UPDATE vuln_source SET metadata_json = ? WHERE name = ?",
                     (json.dumps({"templates_dir": str(templates_dir), "content_hash": content_hash,
                                  "manifest_checksum_sha256": manifest_hash}), SOURCE_NAME))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        parsed = len(seen_ids)
        total_templates = parsed
        cur = conn.execute(
            "SELECT COUNT(*), SUM(CASE WHEN signed=1 THEN 1 ELSE 0 END), "
            "COUNT(DISTINCT CASE WHEN cve_ids_json <> '[]' THEN template_id END) FROM template_entry WHERE source_name=?",
            (SOURCE_NAME,),
        )
        db_counts = cur.fetchone()
        unique_cves = conn.execute("SELECT COUNT(DISTINCT cve_id) FROM template_cve tc JOIN template_entry te USING(template_id) WHERE te.source_name=?", (SOURCE_NAME,)).fetchone()[0]
        conn.close()

    report = {
        **stats, "finished_at": utc_now(), "elapsed_seconds": round(time.time() - started, 3),
        "templates_parsed": parsed, "templates_in_db": db_counts[0],
        "signed_templates": db_counts[1] or 0, "unsigned_templates": parsed - (db_counts[1] or 0),
        "templates_with_cve": db_counts[2] or 0, "unique_cves": unique_cves,
        "skipped_non_template_or_parse_error": skipped_non_template,
        "parse_error_total": total_errors, "duplicate_ids": len(duplicate_ids),
        "severity_counts": dict(sorted(severity.items())),
        "protocol_counts": dict(sorted(protocols_count.items())),
        "auto_tier_counts": dict(sorted(tier_count.items())),
        "execution_lane_counts": dict(sorted(lane_count.items())),
        "content_hash": content_hash, "manifest_checksum_sha256": manifest_hash,
        "errors_sample": errors[:50],
    }
    if report_path is not None:
        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--templates-dir", required=True, type=Path,
                        help="extracted nuclei-templates root, or dir containing http/ network/ etc.")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB, help=f"SQLite output (default: {DEFAULT_DB})")
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT, help="JSON summary report path")
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY, help="manual tier override JSON")
    parser.add_argument("--source-version", default="unknown", help="recorded snapshot/release label, e.g. worker-0.7.3-nuclei-templates")
    args = parser.parse_args(argv)
    try:
        report = import_templates(args.templates_dir, args.db, args.policy, args.report, args.source_version)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({k: report[k] for k in (
        "templates_parsed", "templates_in_db", "signed_templates", "unsigned_templates",
        "templates_with_cve", "unique_cves", "skipped_non_template_or_parse_error",
        "parse_error_total", "duplicate_ids", "severity_counts", "protocol_counts",
        "auto_tier_counts", "execution_lane_counts", "elapsed_seconds", "content_hash",
    )}, ensure_ascii=False, indent=2))
    print(f"DB: {report['db_path']}")
    print(f"Report: {args.report}")
    try:
        from build_manifest import write_manifest
        manifest = write_manifest(args.db)
        print(f"Manifest: {manifest['manifest_path']}")
    except Exception as exc:
        print(f"ERROR: manifest not updated: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
