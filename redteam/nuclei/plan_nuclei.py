#!/usr/bin/env python3
"""Select candidate-linked Nuclei templates and build minimal batch plans.

Only templates tied to M2 candidate CVEs are selected, never the whole 14k
library. 'forbidden-auto' templates are never planned. Safe-auto is selected
by default; needs-approval/exploit-approved require explicit CLI opt-in.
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
VALID_TIERS = {"safe-auto", "needs-approval", "exploit-approved"}
RISK_ORDER = {"safe-auto": 0, "exploit-approved": 1, "needs-approval": 2, "forbidden-auto": 99}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _template_meta(conn: sqlite3.Connection, template_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT template_id,name,severity,protocols_json,auto_tier,signed,execution_lane,risky_tags_json FROM template_entry WHERE template_id=?",
        (template_id,),
    ).fetchone()
    if not row:
        return None
    return {
        "template_id": row[0], "name": row[1], "severity": row[2],
        "protocols": json.loads(row[3]), "auto_tier": row[4], "signed": bool(row[5]),
        "execution_lane": row[6], "risky_tags": json.loads(row[7]),
    }


def _target_for(candidate: dict[str, Any], lane: str) -> str | None:
    ip = candidate.get("ip")
    if not ip:
        return None
    host = f"[{ip}]" if ":" in str(ip) and not str(ip).startswith("[") else str(ip)
    port = candidate.get("port")
    if lane == "worker-http-proxy":
        if candidate.get("url"):
            return str(candidate["url"])
        scheme = "http"
        svc = str(candidate.get("service") or "").lower()
        if svc in {"https", "ssl/http", "https-alt"} or port in {443, 8443, 9443}:
            scheme = "https"
        return f"{scheme}://{host}:{port}" if port is not None else f"{scheme}://{host}"
    # Direct node: network/protocol templates usually expect host:port or host.
    return f"{host}:{port}" if port is not None else host


def build_plan(candidates_doc: dict[str, Any], conn: sqlite3.Connection, allowed_tiers: set[str],
               max_templates_per_batch: int = 25, task_id: str = "") -> dict[str, Any]:
    if not allowed_tiers or not allowed_tiers <= VALID_TIERS:
        raise ValueError("allowed tiers must be a non-empty subset of safe-auto, needs-approval, exploit-approved")
    # target+lane -> template ids; candidate CVEs per target.
    buckets: dict[tuple[str, str], set[str]] = {}
    cves_for_bucket: dict[tuple[str, str], set[str]] = {}
    legacy_apps_for_bucket: dict[tuple[str, str], set[str]] = {}
    skipped_forbidden = 0
    skipped_tier = 0
    missing_templates = 0
    selected_templates: set[str] = set()
    selected_targets: set[str] = set()
    for cand in candidates_doc.get("candidates", []) or []:
        cve = cand.get("cve_id", "")
        for tmpl in cand.get("nuclei_templates", []) or []:
            tid = tmpl.get("template_id")
            if not tid:
                continue
            meta = _template_meta(conn, tid)
            if not meta:
                missing_templates += 1
                continue
            tier = meta["auto_tier"]
            if tier == "forbidden-auto":
                skipped_forbidden += 1
                continue
            if tier not in allowed_tiers:
                skipped_tier += 1
                continue
            protocols = meta["protocols"]
            lane = "worker-http-proxy" if protocols == ["http"] and meta["execution_lane"] == "worker-http-proxy" else "direct-node"
            target = _target_for(cand, lane)
            if not target:
                continue
            key = (lane, target)
            buckets.setdefault(key, set()).add(tid)
            cves_for_bucket.setdefault(key, set()).add(cve)
            selected_templates.add(tid)
            selected_targets.add(target)
    # Legacy/old-system fingerprints carry their own rule-linked detection or
    # exposure templates. They are planned through the same tier gate and lane
    # selection as CVE-linked candidates (no bypass, no broad scan).
    legacy_services_with_templates = 0
    for svc in candidates_doc.get("services", []) or []:
        app = str(svc.get("app_guess") or svc.get("app") or "")
        had_template = False
        for tmpl in svc.get("nuclei_templates", []) or []:
            tid = tmpl.get("template_id")
            if not tid:
                continue
            meta = _template_meta(conn, tid)
            if not meta:
                missing_templates += 1
                continue
            tier = meta["auto_tier"]
            if tier == "forbidden-auto":
                skipped_forbidden += 1
                continue
            if tier not in allowed_tiers:
                skipped_tier += 1
                continue
            protocols = meta["protocols"]
            lane = "worker-http-proxy" if protocols == ["http"] and meta["execution_lane"] == "worker-http-proxy" else "direct-node"
            target = _target_for(svc, lane)
            if not target:
                continue
            key = (lane, target)
            buckets.setdefault(key, set()).add(tid)
            legacy_apps_for_bucket.setdefault(key, set()).add(app)
            selected_templates.add(tid)
            selected_targets.add(target)
            had_template = True
        if had_template:
            legacy_services_with_templates += 1
    batches: list[dict[str, Any]] = []
    batch_no = 0
    for (lane, target), tids in sorted(buckets.items(), key=lambda kv: (kv[0][0], kv[0][1])):
        ordered = sorted(tids, key=lambda x: (-RISK_ORDER.get((_template_meta(conn, x) or {}).get("auto_tier", "safe-auto"), 0), x))
        for start in range(0, len(ordered), max_templates_per_batch):
            chunk = ordered[start:start + max_templates_per_batch]
            metas = [_template_meta(conn, x) for x in chunk]
            metas = [m for m in metas if m]
            batch_no += 1
            highest = max(metas, key=lambda m: RISK_ORDER.get(m["auto_tier"], 0))["auto_tier"]
            batches.append({
                "batch_id": f"b{batch_no:04d}", "lane": lane, "target": target,
                "candidate_cves": sorted(cves_for_bucket.get((lane, target), set())),
                "legacy_apps": sorted(legacy_apps_for_bucket.get((lane, target), set())),
                "template_ids": chunk,
                "templates": [{"template_id": m["template_id"], "name": m["name"], "severity": m["severity"],
                               "protocols": m["protocols"], "auto_tier": m["auto_tier"], "signed": m["signed"]}
                              for m in metas],
                "highest_risk_tier": highest,
            })
    by_lane = Counter(b["lane"] for b in batches)
    return {
        "schema_version": 1, "generated_at": utc_now(),
        "scan_id": candidates_doc.get("scan_id"), "task_id": task_id or candidates_doc.get("task_id", ""),
        "selection": {
            "allowed_tiers": sorted(allowed_tiers), "forbidden_auto_never_selected": True,
            "max_templates_per_batch": max_templates_per_batch,
            "skipped_forbidden_template_refs": skipped_forbidden,
            "skipped_tier_template_refs": skipped_tier, "missing_template_metadata_refs": missing_templates,
        },
        "summary": {
            "batches": len(batches), "selected_templates": len(selected_templates),
            "selected_targets": len(selected_targets), "by_lane": dict(sorted(by_lane.items())),
            "candidate_cves_in_candidates": len({c.get("cve_id") for c in candidates_doc.get("candidates", []) or []}),
            "legacy_services_in_candidates": len(candidates_doc.get("services", []) or []),
            "legacy_services_with_templates": legacy_services_with_templates,
        },
        "batches": batches,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--candidates-json", required=True, type=Path)
    ap.add_argument("--db", type=Path, default=DEFAULT_DB)
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--task-id", default="")
    ap.add_argument("--include-needs-approval", action="store_true", help="include needs-approval templates (lab use with explicit approval)")
    ap.add_argument("--include-exploit-approved", action="store_true", help="include manual exploit-approved templates")
    ap.add_argument("--max-templates-per-batch", type=int, default=25)
    args = ap.parse_args(argv)
    try:
        doc = json.loads(args.candidates_json.read_text(encoding="utf-8"))
        tiers = {"safe-auto"}
        if args.include_needs_approval:
            tiers.add("needs-approval")
        if args.include_exploit_approved:
            tiers.add("exploit-approved")
        conn = sqlite3.connect(str(args.db.resolve()))
        plan = build_plan(doc, conn, tiers, args.max_templates_per_batch, args.task_id)
        conn.close()
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    text = json.dumps(plan, ensure_ascii=False, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
        print(json.dumps(plan["summary"], ensure_ascii=False, indent=2))
        print(f"written: {args.out}")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
