#!/usr/bin/env python3
"""Deterministic red-team campaign state (separate from upstream exploration graph).

Only advances honest states from observed data:
discovered -> fingerprinted -> candidate_found -> nuclei_observed.
verified/exploited/controlled require a later human/evidence-backed stage and
are never inferred merely from a Nuclei hit.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_DB = Path(__file__).resolve().parents[1] / "vulnkb" / "data" / "vulnkb.sqlite"
SCHEMA_PATH = Path(__file__).resolve().parents[1] / "vulnkb" / "schema.sql"
STATUS_ORDER = ["unreachable", "discovered", "fingerprinted", "candidate_found", "nuclei_observed", "verified", "exploited", "controlled"]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path.resolve()))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
    return conn


def _add_step(conn: sqlite3.Connection, campaign_id: str, phase: str, action: str,
              subject: str = "", status: str = "", detail: dict[str, Any] | None = None) -> None:
    conn.execute(
        "INSERT INTO campaign_step(campaign_id,created_at,phase,action,subject,status,detail_json) VALUES (?,?,?,?,?,?,?)",
        (campaign_id, utc_now(), phase, action, subject, status, json.dumps(detail or {}, ensure_ascii=False)),
    )


def _record_coverage_gaps(
    conn: sqlite3.Connection, campaign_id: str, plan: dict[str, Any] | None
) -> None:
    """Record honest coverage gaps without duplicating an existing step."""
    if not isinstance(plan, dict):
        return
    gaps: list[tuple[str, dict[str, Any]]] = []
    batches = plan.get("batches") or []
    hosts = [
        r[0] for r in conn.execute(
            "SELECT ip FROM campaign_host WHERE campaign_id=? AND status!='unreachable' ORDER BY ip",
            (campaign_id,),
        ).fetchall()
    ]
    if not batches:
        gaps.append(
            (
                "no_eligible_templates",
                {
                    "reason": "no_eligible_templates",
                    "hosts": hosts,
                    "batches": 0,
                    "plan_summary": plan.get("summary") or {},
                },
            )
        )
    else:
        scans = [
            r[0] for r in conn.execute(
                "SELECT scan_id FROM campaign_scan WHERE campaign_id=?", (campaign_id,)
            ).fetchall()
        ]
        if scans:
            placeholders = ",".join("?" for _ in scans)
            run_rows = conn.execute(
                f"SELECT run_id FROM nuclei_run WHERE scan_id IN ({placeholders}) ORDER BY started_at",
                tuple(scans),
            ).fetchall()
            run_ids = [str(r[0]) for r in run_rows]
            if run_ids:
                run_ph = ",".join("?" for _ in run_ids)
                ev_count = conn.execute(
                    f"SELECT COUNT(*) FROM nuclei_evidence WHERE run_id IN ({run_ph})",
                    tuple(run_ids),
                ).fetchone()[0]
                if ev_count == 0:
                    gaps.append(
                        (
                            "no_nuclei_hits",
                            {
                                "reason": "no_nuclei_hits",
                                "hosts": hosts,
                                "run_ids": run_ids,
                                "batches": len(batches),
                            },
                        )
                    )
    existing: set[tuple[str, str]] = set()
    for row in conn.execute(
        "SELECT subject,detail_json FROM campaign_step WHERE campaign_id=? AND action='coverage_gap'",
        (campaign_id,),
    ).fetchall():
        try:
            detail = json.loads(row["detail_json"] or "{}")
        except json.JSONDecodeError:
            detail = {}
        existing.add((str(row["subject"] or ""), str(detail.get("reason") or "")))
    for reason, detail in gaps:
        if ("*", reason) in existing:
            continue
        _add_step(conn, campaign_id, "coverage", "coverage_gap", "*", "open", detail)


def init_campaign(campaign_id: str, assets: dict[str, Any], candidates: dict[str, Any] | None,
                  db_path: Path, *, plan: dict[str, Any] | None = None,
                  targets: list[str] | None = None) -> dict[str, Any]:
    now = utc_now()
    scan_id = str((candidates or {}).get("scan_id") or assets.get("scan_id") or "")
    if not scan_id:
        source = assets.get("source") if isinstance(assets.get("source"), dict) else {}
        scan_id = "scan-" + ((source.get("xml_sha256") or "")[:12] or "manual")
    conn = _connect(db_path)
    cves_by_ip: Counter[str] = Counter()
    for c in (candidates or {}).get("candidates", []) or []:
        ip = c.get("ip")
        if ip:
            cves_by_ip[str(ip)] += 1
    try:
        with conn:
            conn.execute("DELETE FROM campaign_host WHERE campaign_id=?", (campaign_id,))
            conn.execute("DELETE FROM campaign_step WHERE campaign_id=?", (campaign_id,))
            conn.execute("DELETE FROM campaign_scan WHERE campaign_id=?", (campaign_id,))
            conn.execute("INSERT OR IGNORE INTO campaign_scan(campaign_id,scan_id,created_at) VALUES (?,?,?)",
                         (campaign_id, scan_id, now))
            host_entries = assets.get("hosts", []) or []
            stats = assets.get("stats") if isinstance(assets.get("stats"), dict) else {}
            if "hosts_up" in stats:
                hosts_up = int(stats.get("hosts_up") or 0)
            else:
                hosts_up = len(host_entries)
            hosts_total = int(stats.get("hosts_total") or len(host_entries))
            unreachable_scan = hosts_total > 0 and hosts_up == 0
            seen_ips: set[str] = set()
            for host in host_entries:
                ip = host.get("ip")
                if not ip:
                    continue
                seen_ips.add(str(ip))
                services = [s for s in host.get("services", []) or [] if str(s.get("state", "open")).lower() == "open"]
                cand_n = cves_by_ip.get(str(ip), 0)
                if unreachable_scan or str(host.get("status", "")).lower() == "down":
                    status = "unreachable"
                else:
                    status = "candidate_found" if cand_n > 0 else ("fingerprinted" if services else "discovered")
                names = host.get("hostnames") if isinstance(host.get("hostnames"), list) else []
                conn.execute(
                    """INSERT OR REPLACE INTO campaign_host(campaign_id,ip,hostname,status,open_ports,candidate_count,evidence_count,updated_at,data_json)
                       VALUES (?,?,?,?,?,?,?,?,?)""",
                    (campaign_id, str(ip), str(names[0]) if names else "", status, len(services), cand_n, 0, now,
                     json.dumps({
                         "services": [{"port": s.get("port"), "service": s.get("service"), "product": s.get("product"), "version": s.get("version")} for s in services],
                         "reachable": status != "unreachable",
                         **({"reason": "hosts_up=0"} if status == "unreachable" else {}),
                     }, ensure_ascii=False)),
                )
            if unreachable_scan:
                for target in targets or []:
                    target = str(target).strip()
                    if not target or target in seen_ips:
                        continue
                    conn.execute(
                        """INSERT OR REPLACE INTO campaign_host(campaign_id,ip,hostname,status,open_ports,candidate_count,evidence_count,updated_at,data_json)
                           VALUES (?,?,?,?,?,?,?,?,?)""",
                        (campaign_id, target, "", "unreachable", 0, 0, 0, now,
                         json.dumps({"services": [], "reachable": False, "reason": "hosts_up=0"}, ensure_ascii=False)),
                    )
            _add_step(conn, campaign_id, "recon", "init_campaign", scan_id, "done",
                      {"hosts": len(assets.get("hosts", []) or []), "candidates": len((candidates or {}).get("candidates", []) or [])})
    finally:
        conn.close()
    return sync_campaign(campaign_id, db_path, plan=plan)


def sync_campaign(campaign_id: str, db_path: Path, plan: dict[str, Any] | None = None) -> dict[str, Any]:
    now = utc_now()
    conn = _connect(db_path)
    try:
        scans = [r[0] for r in conn.execute("SELECT scan_id FROM campaign_scan WHERE campaign_id=?", (campaign_id,)).fetchall()]
        if not scans:
            raise ValueError(f"campaign not initialized: {campaign_id}")
        placeholders = ",".join("?" for _ in scans)
        hosts = conn.execute("SELECT * FROM campaign_host WHERE campaign_id=?", (campaign_id,)).fetchall()
        with conn:
            for h in hosts:
                ip = h["ip"]
                cand_n = conn.execute(
                    f"SELECT COUNT(*) FROM asset_candidate WHERE scan_id IN ({placeholders}) AND ip=?", (*scans, ip)
                ).fetchone()[0]
                ev_n = conn.execute(
                    f"SELECT COUNT(*) FROM nuclei_evidence WHERE scan_id IN ({placeholders}) AND ip=?", (*scans, ip)
                ).fetchone()[0]
                old = h["status"]
                if old in {"unreachable", "verified", "exploited", "controlled"}:
                    status = old
                elif ev_n > 0:
                    status = "nuclei_observed"
                elif cand_n > 0:
                    status = "candidate_found"
                elif h["open_ports"] > 0:
                    status = "fingerprinted"
                else:
                    status = "discovered"
                conn.execute(
                    "UPDATE campaign_host SET status=?, candidate_count=?, evidence_count=?, updated_at=? WHERE campaign_id=? AND ip=?",
                    (status, cand_n, ev_n, now, campaign_id, ip),
                )
                if status != old:
                    _add_step(conn, campaign_id, "state", "status_changed", ip, f"{old}->{status}",
                              {"candidate_count": cand_n, "evidence_count": ev_n})
            _record_coverage_gaps(conn, campaign_id, plan)
        return show_campaign(campaign_id, db_path, conn=conn)
    finally:
        conn.close()


def show_campaign(campaign_id: str, db_path: Path, conn: sqlite3.Connection | None = None) -> dict[str, Any]:
    own = conn is None
    conn = conn or _connect(db_path)
    try:
        hosts = [dict(r) for r in conn.execute(
            "SELECT ip,hostname,status,open_ports,candidate_count,evidence_count,updated_at,data_json FROM campaign_host WHERE campaign_id=? ORDER BY ip",
            (campaign_id,)).fetchall()]
        for h in hosts:
            try:
                h["data"] = json.loads(h.pop("data_json"))
            except Exception:
                h["data"] = {}
        steps = [dict(r) for r in conn.execute(
            "SELECT id,created_at,phase,action,subject,status,detail_json FROM campaign_step WHERE campaign_id=? ORDER BY id",
            (campaign_id,)).fetchall()]
        for s in steps:
            try:
                s["detail"] = json.loads(s.pop("detail_json"))
            except Exception:
                s["detail"] = {}
        counts = Counter(h["status"] for h in hosts)
        scans = [r[0] for r in conn.execute("SELECT scan_id FROM campaign_scan WHERE campaign_id=? ORDER BY scan_id", (campaign_id,)).fetchall()]
        coverage_gaps = []
        for s in steps:
            if s.get("action") == "coverage_gap":
                detail = s.get("detail") if isinstance(s.get("detail"), dict) else {}
                coverage_gaps.append({
                    "host": s.get("subject") or "",
                    "reason": str(detail.get("reason") or ""),
                    "detail": detail,
                })
        return {
            "schema_version": 1, "campaign_id": campaign_id, "generated_at": utc_now(),
            "scans": scans,
            "summary": {
                "hosts": len(hosts),
                "by_status": dict(sorted(counts.items())),
                "coverage_gaps": len(coverage_gaps),
            },
            "hosts": hosts, "steps": steps, "coverage_gaps": coverage_gaps,
        }
    finally:
        if own:
            conn.close()


def record_step(campaign_id: str, phase: str, action: str, subject: str, status: str,
                detail: dict[str, Any] | None, db_path: Path) -> dict[str, Any]:
    conn = _connect(db_path)
    try:
        with conn:
            _add_step(conn, campaign_id, phase, action, subject, status, detail)
        return show_campaign(campaign_id, db_path, conn=conn)
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_init = sub.add_parser("init")
    p_init.add_argument("--campaign-id", required=True)
    p_init.add_argument("--assets", required=True, type=Path)
    p_init.add_argument("--candidates", type=Path, default=None)
    p_init.add_argument("--plan", type=Path, default=None)
    p_init.add_argument("--targets", default="", help="Comma-separated scan targets for unreachable host rows.")
    p_init.add_argument("--db", type=Path, default=DEFAULT_DB)
    p_sync = sub.add_parser("sync")
    p_sync.add_argument("--campaign-id", required=True)
    p_sync.add_argument("--plan", type=Path, default=None)
    p_sync.add_argument("--db", type=Path, default=DEFAULT_DB)
    p_show = sub.add_parser("show")
    p_show.add_argument("--campaign-id", required=True)
    p_show.add_argument("--db", type=Path, default=DEFAULT_DB)
    p_step = sub.add_parser("step")
    p_step.add_argument("--campaign-id", required=True)
    p_step.add_argument("--phase", required=True)
    p_step.add_argument("--action", required=True)
    p_step.add_argument("--subject", default="")
    p_step.add_argument("--status", default="")
    p_step.add_argument("--detail-json", default="{}")
    p_step.add_argument("--db", type=Path, default=DEFAULT_DB)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "init":
            assets = json.loads(args.assets.read_text(encoding="utf-8"))
            candidates = json.loads(args.candidates.read_text(encoding="utf-8")) if args.candidates else None
            plan = json.loads(args.plan.read_text(encoding="utf-8")) if args.plan else None
            targets = [item.strip() for item in args.targets.split(",") if item.strip()]
            result = init_campaign(args.campaign_id, assets, candidates, args.db, plan=plan, targets=targets)
        elif args.cmd == "sync":
            plan = json.loads(args.plan.read_text(encoding="utf-8")) if args.plan else None
            result = sync_campaign(args.campaign_id, args.db, plan=plan)
        elif args.cmd == "show":
            result = show_campaign(args.campaign_id, args.db)
        else:
            result = record_step(args.campaign_id, args.phase, args.action, args.subject, args.status,
                                 json.loads(args.detail_json), args.db)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
