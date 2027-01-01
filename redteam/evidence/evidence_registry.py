#!/usr/bin/env python3
"""Generic bridge-owned evidence registry (P1-2).

Stores bounded, redacted excerpts for evidence that does not fit the HTTP
traffic model (raw TCP transcripts, command output, finding references, ...).
The full transcript is never written by this module: only its SHA-256, a
bounded redacted excerpt and provenance metadata are stored.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import secrets
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_DB = Path(__file__).resolve().parents[1] / "vulnkb" / "data" / "vulnkb.sqlite"
SCHEMA_PATH = Path(__file__).resolve().parents[1] / "vulnkb" / "schema.sql"
MAX_TRANSCRIPT_BYTES = 64 * 1024
MAX_EXCERPT_CHARS = 4000
MAX_SUMMARY_CHARS = 1000
KINDS = {"nuclei", "tcp_transcript", "http_exchange", "command_output", "finding_ref"}
PROTOCOLS = {"tcp", "udp", "http", "https", "other"}
SOURCES = {"agent", "operator"}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
EVIDENCE_ID_RE = re.compile(r"^ev-[A-Za-z0-9._-]{6,80}$")

_SECRET_LINE_RE = re.compile(
    r"(?im)^(\s*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|"
    r"api[_-]?key|password|passwd|pwd|token|access[_-]?token|refresh[_-]?token|"
    r"secret|client[_-]?secret)\s*[:=]\s*)(.+)$"
)
_SECRET_JSON_RE = re.compile(
    r'(?i)("(?:authorization|cookie|set-cookie|password|passwd|pwd|token|'
    r'access_token|refresh_token|secret|client_secret|api_key)"\s*:\s*")([^"]*)(")'
)
_SECRET_QUERY_RE = re.compile(
    r"(?i)([?&](?:token|access_token|refresh_token|api_key|password|passwd|pwd|secret)="
    r")([^&\s]+)"
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _clean_text(value: Any, what: str, minimum: int, maximum: int) -> str:
    text = str(value or "").strip()
    if len(text) < minimum:
        raise ValueError(f"{what} is required and must be at least {minimum} characters")
    if len(text) > maximum:
        raise ValueError(f"{what} is too long (max {maximum} characters)")
    return text


def _connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(Path(db_path).resolve()))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
    return conn


def redact_text(text: str) -> tuple[str, int]:
    """Mask credential-looking values and return (redacted_text, hit_count)."""
    redacted, n1 = _SECRET_LINE_RE.subn(lambda m: m.group(1) + "[REDACTED]", text)
    redacted, n2 = _SECRET_JSON_RE.subn(
        lambda m: m.group(1) + "[REDACTED]" + m.group(3), redacted
    )
    redacted, n3 = _SECRET_QUERY_RE.subn(
        lambda m: m.group(1) + "[REDACTED]", redacted
    )
    return redacted, n1 + n2 + n3


def _evidence_id() -> str:
    return "ev-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)


def register_evidence(
    scan_id: str,
    host: str,
    port: int | None,
    protocol: str,
    kind: str,
    summary: str,
    *,
    transcript: str | None = None,
    transcript_base64: str | None = None,
    declared_sha256: str = "",
    tool: str = "",
    target: str = "",
    source: str = "agent",
    sensitivity: str = "unclassified",
    db_path: Path = DEFAULT_DB,
) -> dict[str, Any]:
    scan_id = _clean_text(scan_id, "scan_id", 1, 120)
    host = _clean_text(host, "host", 2, 120)
    protocol = str(protocol or "").strip().lower()
    if protocol not in PROTOCOLS:
        raise ValueError(f"protocol must be one of {sorted(PROTOCOLS)}")
    kind = str(kind or "").strip().lower()
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {sorted(KINDS)}")
    source = str(source or "agent").strip().lower()
    if source not in SOURCES:
        raise ValueError(f"source must be one of {sorted(SOURCES)}")
    summary = str(summary or "").strip()
    if len(summary) > MAX_SUMMARY_CHARS:
        raise ValueError(f"summary is too long (max {MAX_SUMMARY_CHARS} characters)")
    if port in (None, ""):
        port_value: int | None = None
    else:
        try:
            port_value = int(port)
        except (TypeError, ValueError) as exc:
            raise ValueError("port must be an integer") from exc
        if not 1 <= port_value <= 65535:
            raise ValueError("port must be between 1 and 65535")
    if transcript is not None and transcript_base64 is not None:
        raise ValueError("provide exactly one of transcript or transcript_base64")
    if transcript is None and transcript_base64 is None:
        raise ValueError("transcript or transcript_base64 is required")
    if transcript_base64 is not None:
        raw_b64 = str(transcript_base64).strip()
        try:
            data = base64.b64decode(raw_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("transcript_base64 is not valid base64") from exc
        if len(data) > MAX_TRANSCRIPT_BYTES:
            raise ValueError(f"transcript exceeds {MAX_TRANSCRIPT_BYTES} bytes")
        if not data:
            raise ValueError("transcript must not be empty")
        sha256 = hashlib.sha256(data).hexdigest()
        excerpt = f"[binary transcript: {len(data)} bytes]"
        redacted = 0
    else:
        text = str(transcript)
        data = text.encode("utf-8")
        if len(data) > MAX_TRANSCRIPT_BYTES:
            raise ValueError(f"transcript exceeds {MAX_TRANSCRIPT_BYTES} bytes")
        if not data:
            raise ValueError("transcript must not be empty")
        sha256 = hashlib.sha256(data).hexdigest()
        redacted_text, hits = redact_text(text)
        excerpt = redacted_text[:MAX_EXCERPT_CHARS]
        if len(redacted_text) > MAX_EXCERPT_CHARS:
            excerpt += "\n...[truncated]"
        redacted = 1 if hits else 0
    declared = str(declared_sha256 or "").strip().lower()
    if declared:
        if not SHA256_RE.fullmatch(declared):
            raise ValueError("declared_sha256 must be 64 hex characters")
        if declared != sha256:
            raise ValueError("declared_sha256 does not match the transcript bytes")
    tool = _clean_text(tool, "tool", 0, 80) if tool else ""
    target = str(target or "").strip()[:200] or host
    sensitivity = str(sensitivity or "unclassified").strip()[:40] or "unclassified"

    conn = _connect(db_path)
    try:
        membership = conn.execute(
            "SELECT 1 FROM campaign_host WHERE campaign_id=? AND ip=? LIMIT 1",
            (scan_id, host),
        ).fetchone()
        if membership is None:
            raise ValueError(
                f"host {host} is not part of scan/campaign {scan_id}; call redteam_campaign_sync first"
            )
        evidence_id = _evidence_id()
        now = utc_now()
        with conn:
            conn.execute(
                """INSERT INTO evidence(evidence_id,scan_id,campaign_id,host,target,port,protocol,
                       kind,tool,command_summary,sha256,transcript_excerpt,raw_path,created_at,
                       source,sensitivity,redacted)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    evidence_id, scan_id, scan_id, host, target, port_value, protocol,
                    kind, tool, summary, sha256, excerpt, "", now,
                    source, sensitivity, redacted,
                ),
            )
        row = conn.execute("SELECT * FROM evidence WHERE evidence_id=?", (evidence_id,)).fetchone()
    finally:
        conn.close()
    return _row_to_dict(row)


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    result = dict(row)
    result["redacted"] = bool(result.get("redacted"))
    result["evidence_ref"] = f"evidence:{result['evidence_id']}"
    return result


def get_evidence(evidence_id: str, db_path: Path = DEFAULT_DB) -> dict[str, Any]:
    evidence_id = str(evidence_id or "").strip()
    if not EVIDENCE_ID_RE.fullmatch(evidence_id):
        raise ValueError("invalid evidence_id")
    conn = _connect(db_path)
    try:
        row = conn.execute("SELECT * FROM evidence WHERE evidence_id=?", (evidence_id,)).fetchone()
        if row is None:
            raise ValueError(f"evidence not found: {evidence_id}")
        return _row_to_dict(row)
    finally:
        conn.close()


def list_evidence(scan_id: str, host: str | None = None, db_path: Path = DEFAULT_DB) -> list[dict[str, Any]]:
    conn = _connect(db_path)
    try:
        if host:
            rows = conn.execute(
                "SELECT * FROM evidence WHERE scan_id=? AND host=? ORDER BY created_at, evidence_id",
                (scan_id, host),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM evidence WHERE scan_id=? ORDER BY created_at, evidence_id",
                (scan_id,),
            ).fetchall()
        return [_row_to_dict(row) for row in rows]
    finally:
        conn.close()
