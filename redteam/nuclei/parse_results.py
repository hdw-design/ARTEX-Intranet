#!/usr/bin/env python3
"""Parse Nuclei JSONL results into normalized, hash-backed evidence records.

Hits are *observed_unverified* until a separate verification/review stage marks
them otherwise. Raw JSONL (including request/response when Nuclei emits it)
stays in the run directory; the DB stores pointers and hashes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_DB = Path(__file__).resolve().parents[1] / "vulnkb" / "data" / "vulnkb.sqlite"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _sha256_text(value: str | None) -> str | None:
    if not value:
        return None
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def normalize_record(obj: dict[str, Any], raw_line: str, line_number: int, raw_path: str) -> dict[str, Any]:
    info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
    tags = info.get("tags")
    if isinstance(tags, str):
        tags = [x.strip() for x in tags.split(",") if x.strip()]
    elif not isinstance(tags, list):
        tags = []
    request = obj.get("request")
    response = obj.get("response")
    if isinstance(request, (dict, list)):
        request_text = json.dumps(request, ensure_ascii=False, sort_keys=True)
        has_request = bool(request)
    else:
        request_text = request if isinstance(request, str) else None
        has_request = bool(request_text)
    if isinstance(response, (dict, list)):
        response_text = json.dumps(response, ensure_ascii=False, sort_keys=True)
        has_response = bool(response)
    else:
        response_text = response if isinstance(response, str) else None
        has_response = bool(response_text)
    extracted = obj.get("extracted-results")
    if not isinstance(extracted, list):
        extracted = [] if extracted is None else [extracted]
    port = obj.get("port")
    try:
        port_i = int(port) if port is not None and str(port).strip() != "" else None
    except (TypeError, ValueError):
        port_i = None
    return {
        "template_id": obj.get("template-id") or obj.get("templateID") or "",
        "template_path": obj.get("template-path") or "",
        "name": info.get("name") or obj.get("name") or "",
        "severity": str(info.get("severity") or obj.get("severity") or "unknown").lower(),
        "tags": tags,
        "result_type": obj.get("type") or "",
        "host": obj.get("host") or "",
        "matched_at": obj.get("matched-at") or "",
        "ip": obj.get("ip") or "",
        "port": port_i,
        "url": obj.get("url") or "",
        "matcher_name": obj.get("matcher-name") or "",
        "extracted_results": extracted,
        "timestamp": obj.get("timestamp") or "",
        "has_request": has_request, "has_response": has_response,
        "request_sha256": _sha256_text(request_text),
        "response_sha256": _sha256_text(response_text),
        "raw_jsonl_path": raw_path, "line_number": line_number,
        "raw_line_sha256": hashlib.sha256(raw_line.encode("utf-8", errors="replace")).hexdigest(),
        "status": "observed_unverified",
    }


def parse_jsonl(path: Path) -> dict[str, Any]:
    path = path.resolve()
    raw_sha = _sha256_file(path) if path.exists() else None
    records: list[dict[str, Any]] = []
    total_lines = 0
    nonempty_lines = 0
    errors: list[dict[str, Any]] = []
    if path.exists():
        with path.open("r", encoding="utf-8", errors="replace") as f:
            for line_no, line in enumerate(f, start=1):
                total_lines += 1
                stripped = line.strip()
                if not stripped:
                    continue
                nonempty_lines += 1
                try:
                    obj = json.loads(stripped)
                    if not isinstance(obj, dict):
                        raise ValueError("not a JSON object")
                    records.append(normalize_record(obj, stripped, line_no, str(path)))
                except Exception as exc:
                    errors.append({"line": line_no, "error": str(exc)[:240]})
    return {
        "schema_version": 1, "path": str(path), "raw_sha256": raw_sha,
        "file_exists": path.exists(), "total_lines": total_lines, "nonempty_lines": nonempty_lines,
        "results": records, "parse_errors": errors,
    }


def write_nuclei_evidence(conn: sqlite3.Connection, run_id: str, batch_id: str, scan_id: str,
                          task_id: str, records: list[dict[str, Any]]) -> int:
    now = utc_now()
    rows = []
    for r in records:
        rows.append((
            run_id, batch_id, r["line_number"], scan_id, task_id, r["template_id"], r["template_path"],
            r["name"], r["severity"], r["result_type"], r["host"], r["matched_at"], r["ip"], r["port"],
            r["url"], r["matcher_name"], json.dumps(r["extracted_results"], ensure_ascii=False),
            r["timestamp"], int(r["has_request"]), int(r["has_response"]), r["request_sha256"],
            r["response_sha256"], r["raw_jsonl_path"], r["raw_line_sha256"], r["status"], now,
        ))
    with conn:
        conn.executemany(
            """INSERT OR REPLACE INTO nuclei_evidence(
                run_id,batch_id,line_number,scan_id,task_id,template_id,template_path,name,severity,
                result_type,host,matched_at,ip,port,url,matcher_name,extracted_results_json,timestamp_raw,
                has_request,has_response,request_sha256,response_sha256,raw_jsonl_path,raw_line_sha256,
                status,created_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", rows,
        )
    return len(rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jsonl", required=True, type=Path)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)
    try:
        parsed = parse_jsonl(args.jsonl)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    text = json.dumps(parsed, ensure_ascii=False, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
        print(json.dumps({"results": len(parsed["results"]), "parse_errors": len(parsed["parse_errors"]),
                          "raw_sha256": parsed["raw_sha256"], "out": str(args.out)}, ensure_ascii=False, indent=2))
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
