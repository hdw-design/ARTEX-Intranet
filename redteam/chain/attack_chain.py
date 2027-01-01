#!/usr/bin/env python3
"""Deterministic capability ledger and attack-chain hints.

The Agent-facing path records only ``claimed`` capabilities with a structured,
bridge-verifiable evidence reference.  Promotion to ``verified`` is an
operator action (``confirm_capability.py``) and requires a matching evidence
record.  The planner function computes unlocked next steps only from
operator-verified capabilities and an operator-editable rule table.  It never
creates findings, evidence or scope.
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_DB = Path(__file__).resolve().parents[1] / "vulnkb" / "data" / "vulnkb.sqlite"
SCHEMA_PATH = Path(__file__).resolve().parents[1] / "vulnkb" / "schema.sql"
RULES_PATH = Path(__file__).resolve().parent / "attack_rules.json"
VERB_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")
CAPABILITY_STATUSES = {"verified", "claimed"}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
EVIDENCE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
NUCLEI_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
FINDING_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
CAPABILITY_COLUMNS = {
    "verified_by": "TEXT NOT NULL DEFAULT ''",
    "verified_at": "TEXT NOT NULL DEFAULT ''",
    "evidence_kind": "TEXT NOT NULL DEFAULT ''",
    "evidence_id": "TEXT NOT NULL DEFAULT ''",
    "evidence_sha256": "TEXT NOT NULL DEFAULT ''",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(Path(db_path).resolve()))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
    _migrate(conn)
    return conn


def _migrate(conn: sqlite3.Connection) -> None:
    """Idempotent P0-1 migration for capability provenance columns.

    Databases created before P0-1 may contain ``verified`` rows written by the
    old Agent-facing path.  They have no operator confirmation timestamp, so
    they are downgraded to ``claimed`` once and must be confirmed again with
    ``confirm_capability()`` (or ``confirm_capability.py``).
    """
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(host_capability)")}
    for name, ddl in CAPABILITY_COLUMNS.items():
        if name not in columns:
            conn.execute(f"ALTER TABLE host_capability ADD COLUMN {name} {ddl}")
    conn.execute(
        "UPDATE host_capability SET status='claimed' "
        "WHERE status='verified' AND COALESCE(verified_at, '')=''"
    )
    conn.commit()


def _is_verified(capability: dict[str, Any] | sqlite3.Row) -> bool:
    return (
        capability["status"] == "verified"
        and bool(str(capability["verified_at"] or "").strip())
        and bool(str(capability["evidence_sha256"] or "").strip())
    )


def _host_matches(host: str, evidence_host: str, matched_at: str) -> bool:
    if host == evidence_host:
        return True
    matched_at = str(matched_at or "").strip()
    if not matched_at:
        return False
    for prefix in ("http://", "https://"):
        if matched_at.lower().startswith(prefix):
            authority = matched_at[len(prefix):].split("/", 1)[0].split("@")[-1]
            if authority == host or authority.startswith(host + ":"):
                return True
            return False
    return (
        matched_at == host
        or matched_at.startswith(host + ":")
        or matched_at.startswith(host + "/")
    )


def _nuclei_evidence(
    conn: sqlite3.Connection, campaign_id: str, host: str, rest: str
) -> dict[str, str]:
    parts = rest.split(":")
    if len(parts) != 3:
        raise ValueError("nuclei evidence_ref must be nuclei:<run_id>:<batch_id>:<line_number>")
    run_id, batch_id, line_text = parts
    if not NUCLEI_ID_RE.fullmatch(run_id) or not NUCLEI_ID_RE.fullmatch(batch_id):
        raise ValueError("nuclei evidence_ref contains an invalid run_id or batch_id")
    try:
        line_number = int(line_text)
    except ValueError as exc:
        raise ValueError("nuclei evidence_ref line_number must be an integer") from exc
    if line_number < 1:
        raise ValueError("nuclei evidence_ref line_number must be positive")
    row = conn.execute(
        """SELECT e.run_id,e.batch_id,e.line_number,e.scan_id,e.host,e.matched_at,e.ip,
                  e.request_sha256,e.response_sha256,e.raw_line_sha256,e.status,
                  r.scan_id AS run_scan_id
           FROM nuclei_evidence e JOIN nuclei_run r ON r.run_id=e.run_id
           WHERE e.run_id=? AND e.batch_id=? AND e.line_number=?""",
        (run_id, batch_id, line_number),
    ).fetchone()
    if row is None:
        raise ValueError(f"nuclei evidence not found: nuclei:{rest}")
    scan_ids = {str(row["run_scan_id"] or ""), str(row["scan_id"] or "")} - {""}
    if not scan_ids or scan_ids != {campaign_id}:
        raise ValueError("nuclei evidence belongs to a different scan/campaign")
    evidence_host = str(row["ip"] or row["host"] or "").strip()
    if not _host_matches(host, evidence_host, str(row["matched_at"] or "")):
        raise ValueError("nuclei evidence host does not match the capability host")
    sha = str(
        row["raw_line_sha256"] or row["response_sha256"] or row["request_sha256"] or ""
    ).strip().lower()
    if not SHA256_RE.fullmatch(sha):
        raise ValueError("nuclei evidence has no valid sha256")
    return {
        "kind": "nuclei",
        "id": f"{run_id}:{batch_id}:{line_number}",
        "sha256": sha,
        "canonical_ref": f"nuclei:{run_id}:{batch_id}:{line_number}",
    }


def _evidence_row(
    conn: sqlite3.Connection, campaign_id: str, host: str, evidence_id: str
) -> dict[str, str]:
    if not EVIDENCE_ID_RE.fullmatch(evidence_id):
        raise ValueError("evidence:<evidence_id> contains an invalid evidence id")
    row = conn.execute(
        "SELECT evidence_id,scan_id,campaign_id,host,sha256 FROM evidence WHERE evidence_id=?",
        (evidence_id,),
    ).fetchone()
    if row is None:
        raise ValueError(f"evidence not found: evidence:{evidence_id}")
    belongs = (
        (row["scan_id"] is not None and row["scan_id"] == campaign_id)
        or (row["campaign_id"] is not None and row["campaign_id"] == campaign_id)
    )
    if not belongs:
        raise ValueError("evidence belongs to a different scan/campaign")
    if str(row["host"] or "").strip() != host:
        raise ValueError("evidence host does not match the capability host")
    sha = str(row["sha256"] or "").strip().lower()
    if not SHA256_RE.fullmatch(sha):
        raise ValueError("evidence has no valid sha256")
    return {
        "kind": "evidence",
        "id": evidence_id,
        "sha256": sha,
        "canonical_ref": f"evidence:{evidence_id}",
    }


def resolve_evidence(
    conn: sqlite3.Connection,
    campaign_id: str,
    host: str,
    evidence_ref: str,
    *,
    operator: bool = False,
    transcript_sha256: str = "",
) -> dict[str, str]:
    """Resolve a structured evidence reference against the local bridge DB.

    Agent callers may only cite rows the bridge can verify (``nuclei:`` or
    ``evidence:``).  An operator may additionally attest a platform finding
    reference (``finding:<id>`` plus a 64-hex transcript hash), because the
    bridge has no local findings database.  The caller still has to confirm
    explicitly before a capability is promoted.
    """
    evidence_ref = _clean_text(evidence_ref, "evidence_ref", 2, 300)
    prefix, sep, rest = evidence_ref.partition(":")
    if not sep or not rest:
        raise ValueError(
            "evidence_ref must be structured: nuclei:<run_id>:<batch_id>:<line_number>, "
            "evidence:<evidence_id>, or (operator only) finding:<finding_id>"
        )
    prefix = prefix.lower()
    if prefix == "nuclei":
        return _nuclei_evidence(conn, campaign_id, host, rest)
    if prefix == "evidence":
        return _evidence_row(conn, campaign_id, host, rest)
    if prefix == "finding":
        if not operator:
            raise ValueError(
                "finding:<id> evidence must be registered as evidence:<id> before an Agent may cite it; "
                "an operator may confirm a finding reference explicitly"
            )
        parts = rest.split(":")
        if len(parts) > 2:
            raise ValueError("finding evidence_ref must be finding:<finding_id>[:<sha256>]")
        finding_id = parts[0]
        embedded_sha = parts[1] if len(parts) == 2 else ""
        if not FINDING_ID_RE.fullmatch(finding_id):
            raise ValueError("finding evidence_ref contains an invalid finding id")
        supplied_sha = str(transcript_sha256 or "").strip().lower()
        if embedded_sha and supplied_sha and embedded_sha.lower() != supplied_sha:
            raise ValueError("transcript_sha256 conflicts with the finding evidence_ref")
        sha = (supplied_sha or embedded_sha.lower()).strip()
        if not SHA256_RE.fullmatch(sha):
            raise ValueError(
                "finding evidence requires a 64-character hex transcript_sha256 "
                "(--transcript-sha256 or finding:<id>:<sha256>)"
            )
        return {
            "kind": "finding",
            "id": finding_id,
            "sha256": sha,
            "canonical_ref": f"finding:{finding_id}:{sha}",
        }
    raise ValueError(
        "unsupported evidence_ref prefix; use nuclei:<run_id>:<batch_id>:<line_number> or evidence:<evidence_id>"
    )


def load_rules(path: Path = RULES_PATH) -> list[dict[str, Any]]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ValueError(f"attack rules not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid attack rules JSON: {exc}") from exc
    rules = data.get("rules") if isinstance(data, dict) else None
    if not isinstance(rules, list):
        raise ValueError("attack rules must contain rules list")
    seen: set[str] = set()
    for rule in rules:
        if not isinstance(rule, dict) or not rule.get("id"):
            raise ValueError("attack rule is missing id")
        if rule["id"] in seen:
            raise ValueError(f"duplicate attack rule id: {rule['id']}")
        seen.add(rule["id"])
        requires = rule.get("requires")
        if not isinstance(requires, list) or not requires:
            raise ValueError(f"attack rule {rule['id']} requires a non-empty requires list")
        for verb in requires:
            if not isinstance(verb, str) or not VERB_RE.fullmatch(verb):
                raise ValueError(f"attack rule {rule['id']} has invalid verb {verb!r}")
    return rules


def _clean_text(value: Any, what: str, minimum: int, maximum: int) -> str:
    text = str(value or "").strip()
    if not text or len(text) < minimum:
        raise ValueError(f"{what} is required and must be at least {minimum} characters")
    if len(text) > maximum:
        raise ValueError(f"{what} is too long (max {maximum} characters)")
    return text


def record_capability(
    campaign_id: str,
    host: str,
    verb: str,
    evidence_ref: str,
    db_path: Path = DEFAULT_DB,
    *,
    object: str = "",
    status: str = "claimed",
    note: str = "",
) -> dict[str, Any]:
    """Record an Agent-claimed capability.

    This is the non-operator path.  It intentionally refuses ``verified``;
    only ``confirm_capability()`` / ``confirm_capability.py`` may promote an
    entry after re-validating its structured evidence reference.
    """
    campaign_id = _clean_text(campaign_id, "campaign_id", 1, 120)
    host = _clean_text(host, "host", 2, 120)
    verb = str(verb or "").strip().lower()
    if not VERB_RE.fullmatch(verb):
        raise ValueError("verb must match [a-z][a-z0-9_.-]{1,63}")
    evidence_ref = _clean_text(evidence_ref, "evidence_ref", 2, 1000)
    object = str(object or "").strip()
    if len(object) > 500:
        raise ValueError("object is too long (max 500 characters)")
    note = str(note or "").strip()
    if len(note) > 2000:
        raise ValueError("note is too long (max 2000 characters)")
    status = str(status or "claimed").strip().lower()
    if status != "claimed":
        raise ValueError(
            "the Agent-facing record path can only write claimed capabilities; "
            "operator confirmation is required for verified"
        )
    conn = _connect(db_path)
    try:
        exists = conn.execute(
            "SELECT 1 FROM campaign_host WHERE campaign_id=? AND ip=? LIMIT 1", (campaign_id, host)
        ).fetchone()
        if exists is None:
            raise ValueError(f"host {host} is not part of campaign {campaign_id}; initialize/sync the campaign first")
        evidence = resolve_evidence(conn, campaign_id, host, evidence_ref)
        # A verified operator-confirmed row must not be downgraded by a later
        # Agent claim for the same (host, verb, object, evidence_ref) tuple.
        existing = conn.execute(
            """SELECT id,campaign_id,host,verb,object,evidence_ref,status,note,created_at,
                      verified_by,verified_at,evidence_kind,evidence_id,evidence_sha256
               FROM host_capability
               WHERE campaign_id=? AND host=? AND verb=? AND object=? AND evidence_ref=?""",
            (campaign_id, host, verb, object, evidence_ref),
        ).fetchone()
        if existing is not None and _is_verified(existing):
            return dict(existing)
        now = utc_now()
        with conn:
            conn.execute(
                """INSERT INTO host_capability(campaign_id,host,verb,object,evidence_ref,status,note,
                                               created_at,evidence_kind,evidence_id,evidence_sha256)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(campaign_id,host,verb,object,evidence_ref)
                   DO UPDATE SET status='claimed', note=excluded.note, created_at=excluded.created_at,
                                 evidence_kind=excluded.evidence_kind,
                                 evidence_id=excluded.evidence_id,
                                 evidence_sha256=excluded.evidence_sha256""",
                (
                    campaign_id, host, verb, object, evidence_ref, status, note, now,
                    evidence["kind"], evidence["id"], evidence["sha256"],
                ),
            )
        row = conn.execute(
            """SELECT id,campaign_id,host,verb,object,evidence_ref,status,note,created_at,
                      verified_by,verified_at,evidence_kind,evidence_id,evidence_sha256
               FROM host_capability WHERE campaign_id=? AND host=? AND verb=? AND object=? AND evidence_ref=?""",
            (campaign_id, host, verb, object, evidence_ref),
        ).fetchone()
    finally:
        conn.close()
    return dict(row)


def list_capabilities(campaign_id: str, db_path: Path = DEFAULT_DB, host: str | None = None) -> list[dict[str, Any]]:
    conn = _connect(db_path)
    try:
        if host:
            rows = conn.execute(
                """SELECT id,campaign_id,host,verb,object,evidence_ref,status,note,created_at,
                          verified_by,verified_at,evidence_kind,evidence_id,evidence_sha256
                   FROM host_capability WHERE campaign_id=? AND host=? ORDER BY id""",
                (campaign_id, host),
            ).fetchall()
        else:
            rows = conn.execute(
                """SELECT id,campaign_id,host,verb,object,evidence_ref,status,note,created_at,
                          verified_by,verified_at,evidence_kind,evidence_id,evidence_sha256
                   FROM host_capability WHERE campaign_id=? ORDER BY host,id""",
                (campaign_id,),
            ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def compute_chains(
    campaign_id: str,
    db_path: Path = DEFAULT_DB,
    rules_path: Path = RULES_PATH,
) -> dict[str, Any]:
    rules = load_rules(rules_path)
    conn = _connect(db_path)
    try:
        host_rows = conn.execute(
            """SELECT ip,hostname,status,open_ports,candidate_count,evidence_count,updated_at,data_json
               FROM campaign_host WHERE campaign_id=? ORDER BY ip""",
            (campaign_id,),
        ).fetchall()
        caps = conn.execute(
            """SELECT id,campaign_id,host,verb,object,evidence_ref,status,note,created_at,
                      verified_by,verified_at,evidence_kind,evidence_id,evidence_sha256
               FROM host_capability WHERE campaign_id=? ORDER BY host,id""",
            (campaign_id,),
        ).fetchall()
    finally:
        conn.close()
    by_host: dict[str, list[dict[str, Any]]] = {}
    for row in caps:
        by_host.setdefault(row["host"], []).append(
            {
                "verb": row["verb"],
                "object": row["object"],
                "evidence_ref": row["evidence_ref"],
                "status": row["status"],
                "note": row["note"],
                "created_at": row["created_at"],
                "verified_by": row["verified_by"],
                "verified_at": row["verified_at"],
                "evidence_kind": row["evidence_kind"],
                "evidence_id": row["evidence_id"],
                "evidence_sha256": row["evidence_sha256"],
            }
        )
    hosts: list[dict[str, Any]] = []
    unlocked_total = 0
    for host in host_rows:
        ip = host["ip"]
        host_caps = by_host.get(ip, [])
        verified = {c["verb"] for c in host_caps if _is_verified(c)}
        claimed = {c["verb"] for c in host_caps if c["status"] == "claimed"}
        unlocked: list[dict[str, Any]] = []
        for rule in rules:
            requires = list(rule["requires"])
            if all(verb in verified for verb in requires):
                next_cap = str(rule.get("next_capability") or "")
                if next_cap and next_cap in verified:
                    continue
                unlocked.append(
                    {
                        "rule_id": rule["id"],
                        "requires": requires,
                        "next_capability": next_cap,
                        "next_catalog_id": rule.get("next_catalog_id") or "",
                        "suggested_action": rule.get("suggested_action") or "",
                        "based_on": sorted(verified),
                    }
                )
        unlocked_total += len(unlocked)
        try:
            data = json.loads(host["data_json"] or "{}")
        except json.JSONDecodeError:
            data = {}
        hosts.append(
            {
                "ip": ip,
                "hostname": host["hostname"] or "",
                "status": host["status"],
                "open_ports": host["open_ports"],
                "candidate_count": host["candidate_count"],
                "evidence_count": host["evidence_count"],
                "services": data.get("services") or [],
                "held_capabilities": [c for c in host_caps if _is_verified(c)],
                "claimed_capabilities": [c for c in host_caps if c["status"] == "claimed"],
                "unlocked_chains": unlocked,
            }
        )
    return {
        "ok": True,
        "campaign_id": campaign_id,
        "generated_at": utc_now(),
        "summary": {
            "hosts": len(hosts),
            "verified_capabilities": sum(1 for c in caps if _is_verified(c)),
            "claimed_capabilities": sum(1 for c in caps if c["status"] == "claimed"),
            "unlocked_chains": unlocked_total,
        },
        "hosts": hosts,
        "rules_loaded": len(rules),
        "note": "Unlocked chains are deterministic hints from operator-verified capabilities; they are not findings and do not grant scope.",
    }


def confirm_capability(
    campaign_id: str,
    capability_id: int,
    db_path: Path = DEFAULT_DB,
    *,
    evidence_ref: str | None = None,
    transcript_sha256: str = "",
    verified_by: str = "",
    note: str = "",
    confirm: bool = False,
) -> dict[str, Any]:
    """Operator-only promotion of a claimed capability to verified.

    The evidence is resolved again at confirmation time.  A preview
    (``confirm=False``) performs all validation but never writes.  For a
    ``finding:`` reference the bridge has no local findings table, so the
    operator explicitly attests the finding id plus transcript hash; this is
    recorded with ``verified_by``/``verified_at`` for later review.
    """
    campaign_id = _clean_text(campaign_id, "campaign_id", 1, 120)
    try:
        capability_id = int(capability_id)
    except (TypeError, ValueError) as exc:
        raise ValueError("capability_id must be an integer") from exc
    if capability_id < 1:
        raise ValueError("capability_id must be positive")
    conn = _connect(db_path)
    try:
        row = conn.execute(
            """SELECT id,campaign_id,host,verb,object,evidence_ref,status,note,created_at,
                      verified_by,verified_at,evidence_kind,evidence_id,evidence_sha256
               FROM host_capability WHERE id=? AND campaign_id=?""",
            (capability_id, campaign_id),
        ).fetchone()
        if row is None:
            raise ValueError(f"capability {capability_id} not found in campaign {campaign_id}")
        ref = str(evidence_ref if evidence_ref is not None else row["evidence_ref"] or "").strip()
        if not ref:
            raise ValueError(
                "capability has no evidence_ref; pass --evidence-id with a structured evidence reference"
            )
        evidence = resolve_evidence(
            conn, campaign_id, row["host"], ref,
            operator=True, transcript_sha256=transcript_sha256,
        )
        operator = str(verified_by or "").strip()[:120] or "operator"
        addition = str(note or "").strip()[:2000]
        already_confirmed = (
            row["status"] == "verified"
            and bool(str(row["verified_at"] or "").strip())
            and row["evidence_ref"] == evidence["canonical_ref"]
            and row["evidence_sha256"] == evidence["sha256"]
        )
        result: dict[str, Any] = {
            "ok": True,
            "confirmed": False,
            "preview": not confirm,
            "campaign_id": campaign_id,
            "capability_id": capability_id,
            "host": row["host"],
            "verb": row["verb"],
            "evidence_ref": evidence["canonical_ref"],
            "evidence": evidence,
            "previous_status": row["status"],
        }
        if not confirm:
            result["capability"] = dict(row)
            result["next"] = "Review the evidence, then re-run with --confirm to promote this capability."
            return result
        if already_confirmed and not addition:
            result["confirmed"] = True
            result["idempotent"] = True
            result["capability"] = dict(row)
            return result
        now = utc_now()
        merged_note = str(row["note"] or "")
        if addition:
            merged_note = (merged_note + " | " if merged_note else "") + (
                f"operator[{operator}] {now}: {addition}"
            )
        try:
            with conn:
                conn.execute(
                    """UPDATE host_capability
                       SET status='verified', evidence_ref=?, verified_by=?, verified_at=?,
                           evidence_kind=?, evidence_id=?, evidence_sha256=?, note=?
                       WHERE id=? AND campaign_id=?""",
                    (
                        evidence["canonical_ref"], operator, now,
                        evidence["kind"], evidence["id"], evidence["sha256"],
                        merged_note, capability_id, campaign_id,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise ValueError(
                "cannot update evidence_ref: another capability row already uses this evidence reference"
            ) from exc
        updated = conn.execute(
            """SELECT id,campaign_id,host,verb,object,evidence_ref,status,note,created_at,
                      verified_by,verified_at,evidence_kind,evidence_id,evidence_sha256
               FROM host_capability WHERE id=? AND campaign_id=?""",
            (capability_id, campaign_id),
        ).fetchone()
        result["confirmed"] = True
        result["capability"] = dict(updated)
        result["next"] = "Call redteam_attack_state (or attack_chain.py state) to see the verified state and unlocked chains."
        return result
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ARTEX capability ledger / attack-chain hints")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    sub = parser.add_subparsers(dest="command", required=True)
    p_record = sub.add_parser("record")
    p_record.add_argument("--campaign-id", required=True)
    p_record.add_argument("--host", required=True)
    p_record.add_argument("--verb", required=True)
    p_record.add_argument("--object", default="")
    p_record.add_argument("--evidence-ref", required=True)
    p_record.add_argument("--status", choices=["claimed"], default="claimed")
    p_record.add_argument("--note", default="")
    p_state = sub.add_parser("state")
    p_state.add_argument("--campaign-id", required=True)
    sub.add_parser("rules-check")
    args = parser.parse_args(argv)
    try:
        if args.command == "record":
            result = record_capability(
                args.campaign_id, args.host, args.verb, args.evidence_ref, args.db,
                object=args.object, status=args.status, note=args.note,
            )
        elif args.command == "state":
            result = compute_chains(args.campaign_id, args.db)
        else:
            rules = load_rules()
            result = {"ok": True, "rules": len(rules), "ids": [r["id"] for r in rules]}
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
