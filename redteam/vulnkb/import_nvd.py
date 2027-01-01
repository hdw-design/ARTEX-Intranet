#!/usr/bin/env python3
"""Import NVD CVE JSON 2.0 feed snapshots (offline, metadata/CPE ranges only)."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import sqlite3
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

sys.path.insert(0, str(Path(__file__).resolve().parent))
from version_utils import cpe23_fields  # noqa: E402

SOURCE_NAME = "nvd"
DEFAULT_DB = Path(__file__).resolve().parent / "data" / "vulnkb.sqlite"
DEFAULT_REPORT = Path(__file__).resolve().parent / "data" / "nvd_import_report.json"
SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"
CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _pick_text(items: Any, lang: str = "en") -> str | None:
    if not isinstance(items, list):
        return None
    fallback = None
    for item in items:
        if not isinstance(item, dict):
            continue
        val = item.get("value")
        if not isinstance(val, str) or not val.strip():
            continue
        if item.get("lang", "").lower().startswith(lang):
            return val.strip()
        fallback = fallback or val.strip()
    return fallback


def _iter_nodes(nodes: Any, inherited_operator: str | None = None) -> Iterator[tuple[dict[str, Any], str | None]]:
    if not isinstance(nodes, list):
        return
    for node in nodes:
        if not isinstance(node, dict):
            continue
        op = node.get("operator") if isinstance(node.get("operator"), str) else inherited_operator
        matches = node.get("cpeMatch")
        if isinstance(matches, list):
            for match in matches:
                if isinstance(match, dict):
                    yield match, op
        if isinstance(node.get("children"), list):
            yield from _iter_nodes(node.get("children"), op)


def iter_cpe_matches(cve: dict[str, Any]) -> Iterator[dict[str, Any]]:
    configs = cve.get("configurations")
    if not isinstance(configs, list):
        return
    for conf in configs:
        if not isinstance(conf, dict):
            continue
        for match, op in _iter_nodes(conf.get("nodes")):
            if not match.get("vulnerable", True):
                continue
            parsed = cpe23_fields(match.get("criteria", ""))
            if parsed is None:
                continue
            yield {
                "criteria": match.get("criteria"),
                "part": parsed["part"], "vendor": parsed["vendor"], "product": parsed["product"],
                "version": parsed["version"], "update_ver": parsed["update_ver"],
                "edition": parsed["edition"], "language": parsed["language"],
                "sw_edition": parsed["sw_edition"], "target_sw": parsed["target_sw"],
                "target_hw": parsed["target_hw"], "other": parsed["other"],
                "version_start_including": match.get("versionStartIncluding"),
                "version_start_excluding": match.get("versionStartExcluding"),
                "version_end_including": match.get("versionEndIncluding"),
                "version_end_excluding": match.get("versionEndExcluding"),
                "vulnerable": 1 if match.get("vulnerable", True) else 0,
                "node_operator": op,
            }


def _cvss(cve: dict[str, Any]) -> tuple[float | None, str | None, str | None]:
    metrics = cve.get("metrics") if isinstance(cve.get("metrics"), dict) else {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if not isinstance(entries, list) or not entries:
            continue
        ordered = sorted(
            [e for e in entries if isinstance(e, dict)],
            key=lambda e: (0 if str(e.get("type", "")).lower() == "primary" else 1,
                           -(float(e.get("cvssData", {}).get("baseScore", 0) or 0))),
        )
        for entry in ordered:
            data = entry.get("cvssData") if isinstance(entry.get("cvssData"), dict) else {}
            score = data.get("baseScore", entry.get("baseScore"))
            if score is None:
                continue
            try:
                score_f = float(score)
            except (TypeError, ValueError):
                continue
            severity = data.get("baseSeverity") or entry.get("baseSeverity")
            return score_f, (str(severity).lower() if severity else None), data.get("vectorString")
    return None, None, None


def _cwe_ids(cve: dict[str, Any]) -> list[str]:
    out: list[str] = []
    weaknesses = cve.get("weaknesses")
    if not isinstance(weaknesses, list):
        return out
    for w in weaknesses:
        if not isinstance(w, dict):
            continue
        for desc in w.get("description", []) or []:
            if isinstance(desc, dict) and isinstance(desc.get("value"), str):
                for m in CWE_RE.findall(desc["value"]):
                    v = m.upper()
                    if v not in out:
                        out.append(v)
    return out


def _refs(cve: dict[str, Any]) -> list[str]:
    refs = cve.get("references")
    if not isinstance(refs, list):
        return []
    out: list[str] = []
    for ref in refs:
        if isinstance(ref, dict) and isinstance(ref.get("url"), str) and ref["url"] not in out:
            out.append(ref["url"])
    return out


def _expand_inputs(inputs: Iterable[Path]) -> list[Path]:
    files: list[Path] = []
    for p in inputs:
        if p.is_dir():
            files.extend(sorted([x for x in p.iterdir() if x.is_file() and (x.name.endswith(".json.gz") or x.name.endswith(".json"))]))
        elif p.is_file():
            files.append(p)
        else:
            raise FileNotFoundError(f"input not found: {p}")
    return files


def _load_feed(path: Path) -> tuple[dict[str, Any], bytes]:
    raw = path.read_bytes()
    if path.name.lower().endswith(".gz"):
        payload = gzip.decompress(raw)
    else:
        payload = raw
    return json.loads(payload.decode("utf-8")), raw


def import_nvd(inputs: list[Path], db_path: Path = DEFAULT_DB,
               report_path: Path | None = DEFAULT_REPORT, source_label: str = "") -> dict[str, Any]:
    """Import all supplied NVD 2.0 feed files as one replaceable 'nvd' snapshot.

    Every invocation replaces the previous NVD rows. Pass the whole intended
    set of feed files/directories each time so older years are not dropped.
    """
    started = time.time()
    files = _expand_inputs([p.resolve() for p in inputs])
    if not files:
        raise ValueError("no .json/.json.gz NVD feed files found")
    db_path = db_path.resolve()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if report_path is not None:
        report_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA synchronous = NORMAL")
    conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
    now = utc_now()
    aggregate = hashlib.sha256()
    severity: Counter[str] = Counter()
    per_file: list[dict[str, Any]] = []
    total_entries = 0
    total_ranges = 0
    skipped_matches = 0
    errors: list[dict[str, str]] = []
    timestamps: list[str] = []
    try:
        conn.execute("BEGIN")
        conn.execute("DELETE FROM vuln_source WHERE name = ?", (SOURCE_NAME,))
        conn.execute(
            "INSERT INTO vuln_source(name,version,source_hash,imported_at,metadata_json) VALUES (?,?,?,?,?)",
            (SOURCE_NAME, source_label or "pending", aggregate.hexdigest(), now, "{}"),
        )
        insert_entry = """INSERT INTO vuln_entry(
            cve_id,title,description,cvss_score,cvss_severity,cvss_metrics,cwe_ids_json,refs_json,
            published,last_modified,vuln_status,source_name,imported_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)"""
        insert_cpe = """INSERT INTO cpe_range(
            cve_id,criteria,part,vendor,product,version,update_ver,edition,language,sw_edition,
            target_sw,target_hw,other,version_start_including,version_start_excluding,
            version_end_including,version_end_excluding,vulnerable,node_operator,source_name
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"""
        for path in files:
            file_entries = 0
            file_ranges = 0
            try:
                feed, raw = _load_feed(path)
            except Exception as exc:
                errors.append({"file": str(path), "error": f"load: {exc}"})
                continue
            aggregate.update(path.name.encode("utf-8"))
            aggregate.update(b"\0")
            aggregate.update(hashlib.sha256(raw).digest())
            ts = feed.get("timestamp")
            if isinstance(ts, str) and ts:
                timestamps.append(ts)
            vulns = feed.get("vulnerabilities")
            if not isinstance(vulns, list):
                errors.append({"file": str(path), "error": "not an NVD 2.0 feed (missing vulnerabilities[])"})
                continue
            entries: list[tuple[Any, ...]] = []
            cpes: list[tuple[Any, ...]] = []
            for item in vulns:
                cve = item.get("cve") if isinstance(item, dict) else None
                if not isinstance(cve, dict):
                    continue
                cve_id = cve.get("id")
                if not isinstance(cve_id, str) or not cve_id.upper().startswith("CVE-"):
                    continue
                cve_id = cve_id.upper()
                desc = _pick_text(cve.get("descriptions"))
                score, sev, vector = _cvss(cve)
                title = (desc or cve_id).splitlines()[0][:240]
                entries.append((
                    cve_id, title, desc, score, sev, vector,
                    json.dumps(_cwe_ids(cve)), json.dumps(_refs(cve), ensure_ascii=False),
                    cve.get("published"), cve.get("lastModified"), cve.get("vulnStatus"),
                    SOURCE_NAME, now,
                ))
                if sev:
                    severity[sev] += 1
                for m in iter_cpe_matches(cve):
                    cpes.append((
                        cve_id, m["criteria"], m["part"], m["vendor"], m["product"], m["version"],
                        m["update_ver"], m["edition"], m["language"], m["sw_edition"], m["target_sw"],
                        m["target_hw"], m["other"], m["version_start_including"], m["version_start_excluding"],
                        m["version_end_including"], m["version_end_excluding"], m["vulnerable"],
                        m["node_operator"], SOURCE_NAME,
                    ))
            conn.executemany(insert_entry, entries)
            conn.executemany(insert_cpe, cpes)
            file_entries = len(entries)
            file_ranges = len(cpes)
            total_entries += file_entries
            total_ranges += file_ranges
            per_file.append({"file": str(path), "entries": file_entries, "cpe_ranges": file_ranges,
                             "bytes": len(raw), "timestamp": ts})
        if errors and total_entries == 0:
            raise ValueError("all NVD inputs failed: " + "; ".join(e["error"] for e in errors[:3]))
        content_hash = aggregate.hexdigest()
        label = source_label or f"nvd-snapshot-{max(timestamps)[:10] if timestamps else 'unknown'}"
        conn.execute("UPDATE vuln_source SET version=?, source_hash=?, metadata_json=? WHERE name=?",
                     (label, content_hash, json.dumps({"files": per_file, "timestamps": timestamps}, ensure_ascii=False), SOURCE_NAME))
        conn.commit()
        with_cpe = conn.execute("SELECT COUNT(DISTINCT cve_id) FROM cpe_range WHERE source_name=? AND vulnerable=1", (SOURCE_NAME,)).fetchone()[0]
        db_entries = conn.execute("SELECT COUNT(*) FROM vuln_entry WHERE source_name=?", (SOURCE_NAME,)).fetchone()[0]
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    report = {
        "source_name": SOURCE_NAME, "db_path": str(db_path), "started_at": now,
        "finished_at": utc_now(), "elapsed_seconds": round(time.time() - started, 3),
        "files": per_file, "entries_inserted": total_entries, "entries_in_db": db_entries,
        "cpe_ranges_inserted": total_ranges,
        "entries_with_vulnerable_cpe_in_db": with_cpe,
        "severity_counts": dict(sorted(severity.items())),
        "source_version": label, "content_hash": content_hash, "errors": errors,
    }
    if report_path is not None:
        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", nargs="+", required=True, type=Path, help="NVD 2.0 .json/.json.gz feeds or dirs")
    ap.add_argument("--db", type=Path, default=DEFAULT_DB)
    ap.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    ap.add_argument("--source-label", default="")
    args = ap.parse_args(argv)
    try:
        report = import_nvd(args.input, args.db, args.report, args.source_label)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({k: report[k] for k in (
        "source_version", "entries_in_db", "entries_inserted", "cpe_ranges_inserted",
        "entries_with_vulnerable_cpe_in_db", "severity_counts", "elapsed_seconds", "content_hash",
    )}, ensure_ascii=False, indent=2))
    print(f"DB: {report['db_path']}\nReport: {args.report}")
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
