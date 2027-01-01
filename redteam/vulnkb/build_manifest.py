#!/usr/bin/env python3
"""Build the VulnKB manifest used by /health and engagement reports.

The manifest is a small JSON sidecar next to the (gitignored) SQLite database.
It records table counts, source versions and the SHA-256 of the database file.
The 1.1 GB database is hashed here once, not on every /health request.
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

ROOT = Path(__file__).resolve().parent
DEFAULT_DB = ROOT / "data" / "vulnkb.sqlite"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def build_manifest(db_path: Path = DEFAULT_DB) -> dict[str, Any]:
    db_path = Path(db_path).resolve()
    if not db_path.is_file():
        raise FileNotFoundError(f"VulnKB database not found: {db_path}")
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        counts: dict[str, int] = {}
        for key, table in (
            ("cve", "vuln_entry"),
            ("cpe_ranges", "cpe_range"),
            ("edb", "exploit_ref"),
            ("edb_cve_links", "exploit_cve"),
            ("nuclei_templates", "template_entry"),
        ):
            counts[key] = int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
        sources = [
            {
                "name": row["name"],
                "version": row["version"],
                "source_hash": row["source_hash"],
                "imported_at": row["imported_at"],
            }
            for row in conn.execute(
                "SELECT name,version,source_hash,imported_at FROM vuln_source ORDER BY name"
            ).fetchall()
        ]
    finally:
        conn.close()
    imported_at = max((s["imported_at"] for s in sources if s.get("imported_at")), default="")
    return {
        "schema_version": 1,
        "generated_at": utc_now(),
        "imported_at": imported_at,
        "db_file": db_path.name,
        "db_bytes": db_path.stat().st_size,
        "db_sha256": _sha256_file(db_path),
        "counts": counts,
        "sources": sources,
    }


def write_manifest(db_path: Path = DEFAULT_DB, out_path: Path | None = None) -> dict[str, Any]:
    db_path = Path(db_path).resolve()
    out_path = Path(out_path).resolve() if out_path else db_path.parent / "manifest.json"
    manifest = build_manifest(db_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_suffix(out_path.suffix + ".tmp")
    tmp.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(out_path)
    result = dict(manifest)
    result["manifest_path"] = str(out_path)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        manifest = write_manifest(args.db, args.out)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1
    print(json.dumps({
        "ok": True,
        "manifest_path": manifest["manifest_path"],
        "generated_at": manifest["generated_at"],
        "imported_at": manifest["imported_at"],
        "counts": manifest["counts"],
        "db_sha256": manifest["db_sha256"],
        "db_bytes": manifest["db_bytes"],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
