#!/usr/bin/env python3
"""Build a deterministic engagement report from bridge data and optional findings.

All counts come from SQLite / scan artifacts.  The script never asks a model to
invent numbers and never writes credentials or bridge tokens into the report.
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REDTEAM_ROOT = Path(__file__).resolve().parents[1]
ROOT = REDTEAM_ROOT.parent
for _dir in ("chain", "evidence", "engagement"):
    _path = str(REDTEAM_ROOT / _dir)
    if _path not in sys.path:
        sys.path.insert(0, _path)
import attack_chain  # noqa: E402
import evidence_registry  # noqa: E402
import start_engagement  # noqa: E402

DEFAULT_DB = REDTEAM_ROOT / "vulnkb" / "data" / "vulnkb.sqlite"
MAX_TEXT = 600


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _load_json(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def _rel(project_root: Path, value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else project_root / path


def _nmap_status(stats: dict[str, Any]) -> str:
    if int(stats.get("hosts_up") or 0) == 0:
        return "host_unreachable"
    if int(stats.get("services_open") or 0) == 0:
        return "no_open_ports"
    return "services_found"


def _manifest(db_path: Path) -> dict[str, Any]:
    data = _load_json(db_path.parent / "manifest.json", {})
    if not isinstance(data, dict):
        return {"manifest_present": False}
    return {
        "manifest_present": True,
        "imported_at": data.get("imported_at") or "",
        "generated_at": data.get("generated_at") or "",
        "counts": data.get("counts") or {},
        "db_sha256": data.get("db_sha256") or "",
        "db_bytes": data.get("db_bytes"),
        "sources": data.get("sources") or [],
    }


def _git_commit(project_root: Path) -> str:
    try:
        cp = subprocess.run(
            ["git", "-c", "safe.directory=*", "-C", str(project_root), "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10,
        )
        if cp.returncode == 0 and cp.stdout.strip():
            return cp.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return "unknown"


def _bridge_health(engagement: dict[str, Any]) -> dict[str, Any] | None:
    token_path = REDTEAM_ROOT / "bridge" / "state" / "bridge-token.txt"
    if not token_path.is_file():
        return None
    token = token_path.read_text(encoding="utf-8", errors="replace").strip()
    if not token:
        return None
    url = f"http://127.0.0.1:{int(engagement.get('bridge_port') or 8791)}/health"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=4) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    return {
        "bridge_version": data.get("bridge_version"),
        "git_commit": data.get("git_commit"),
        "tools": data.get("tools"),
        "nuclei_image": data.get("nuclei_image"),
        "disruptive_enabled": data.get("disruptive_enabled"),
        "audit_ok": data.get("audit_ok"),
        "vulnkb": data.get("vulnkb") or {},
    }


def _api_findings(artex_url: str, task_ids: list[str]) -> tuple[list[dict[str, Any]], str]:
    if not task_ids:
        return [], "no task ids supplied"
    token = os.environ.get("ARTEX_API_TOKEN") or ""
    if not token:
        username = os.environ.get("ARTEX_USERNAME") or ""
        password = os.environ.get("ARTEX_PASSWORD") or ""
        if not username or not password:
            return [], "not queried (set ARTEX_API_TOKEN or ARTEX_USERNAME/ARTEX_PASSWORD, or pass --findings-json)"
        try:
            req = urllib.request.Request(
                artex_url.rstrip("/") + "/api/auth/login",
                data=json.dumps({"username": username, "password": password}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            token = str(body.get("token") or "")
        except Exception as exc:
            return [], f"login failed: {type(exc).__name__}"
        if not token:
            return [], "login returned no token"
    findings: list[dict[str, Any]] = []
    for task_id in task_ids:
        url = artex_url.rstrip("/") + "/api/exploration/findings?" + urllib.parse.urlencode({"task": task_id})
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return [], f"findings API HTTP {exc.code} for task {task_id}"
        except Exception as exc:
            return [], f"findings API failed: {type(exc).__name__}"
        items = body if isinstance(body, list) else (body.get("items") if isinstance(body, dict) else [])
        for item in items or []:
            if not isinstance(item, dict):
                continue
            summary = str(item.get("summary") or item.get("description") or "")
            if summary:
                summary = evidence_registry.redact_text(summary[:MAX_TEXT])[0]
            findings.append({
                "id": item.get("id"),
                "finding_id": item.get("finding_id"),
                "task_id": str(item.get("task_id") or task_id),
                "name": str(item.get("name") or item.get("title") or "")[:300],
                "severity": item.get("severity"),
                "status": item.get("status"),
                "verification_status": item.get("verification_status"),
                "summary": summary,
            })
    return findings, "api"


def _audit_summary(project_root: Path, scan_ids: list[str]) -> dict[str, Any]:
    path = REDTEAM_ROOT / "bridge" / "state" / "audit.jsonl"
    if not path.is_file():
        return {"entries": 0, "tools": {}, "errors": 0, "note": "audit.jsonl not found"}
    tools: dict[str, int] = {}
    entries = 0
    errors = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if entry.get("phase") in {"start", "begin"}:
            continue
        args = entry.get("args") if isinstance(entry.get("args"), dict) else {}
        if str(args.get("scan_id") or "") not in scan_ids:
            continue
        entries += 1
        tool = str(entry.get("tool") or "unknown")
        tools[tool] = tools.get(tool, 0) + 1
        if entry.get("ok") is False:
            errors += 1
    return {"entries": entries, "by_tool": dict(sorted(tools.items())), "errors": errors}


def _scan_report(project_root: Path, db_path: Path, scan_id: str, conn: sqlite3.Connection) -> dict[str, Any]:
    meta = _load_json(REDTEAM_ROOT / "bridge" / "state" / f"{scan_id}.json", {}) or {}
    normalized_path = _rel(project_root, str(meta.get("normalized_path") or "")) if meta.get("normalized_path") else None
    if not normalized_path or not normalized_path.is_file():
        normalized_path = project_root / "redteam" / "scans" / scan_id / f"{meta.get('profile') or 'service'}.normalized.json"
    normalized = _load_json(normalized_path, {}) or {}
    stats = normalized.get("stats") if isinstance(normalized.get("stats"), dict) else {}
    nmap_status = _nmap_status(stats)
    hosts_raw = normalized.get("hosts") if isinstance(normalized.get("hosts"), list) else []
    targets = meta.get("targets") if isinstance(meta.get("targets"), list) else []
    if not stats and not hosts_raw:
        normalized_present = False
    else:
        normalized_present = True

    candidates_path = _rel(project_root, str(meta.get("candidates_path") or "")) if meta.get("candidates_path") else None
    if not candidates_path or not candidates_path.is_file():
        candidates_path = project_root / "redteam" / "vulnkb" / "data" / f"{scan_id}-candidates.json"
    candidates_data = _load_json(candidates_path, {}) or {}
    cand_summary = candidates_data.get("summary") if isinstance(candidates_data.get("summary"), dict) else {}
    candidates = candidates_data.get("candidates") if isinstance(candidates_data.get("candidates"), list) else []
    cve_ids = {str(c.get("cve_id")) for c in candidates if isinstance(c, dict) and c.get("cve_id")}
    candidate_counts = {
        "total": int(cand_summary.get("candidates", len(candidates)) or 0),
        "unique_cves": int(cand_summary.get("unique_cves", len(cve_ids)) or 0),
        "with_nuclei_template": int(cand_summary.get("with_nuclei_template", 0) or 0),
        "with_exploitdb_ref": int(cand_summary.get("with_exploitdb_ref", 0) or 0),
        "by_confidence": cand_summary.get("by_confidence") if isinstance(cand_summary.get("by_confidence"), dict) else {},
        "by_stage": cand_summary.get("by_stage") if isinstance(cand_summary.get("by_stage"), dict) else {},
    }

    plan_path = _rel(project_root, str(meta.get("plan_path") or "")) if meta.get("plan_path") else None
    if not plan_path or not plan_path.is_file():
        plan_path = project_root / "redteam" / "nuclei" / "runs" / f"{scan_id}-plan.json"
    plan = _load_json(plan_path, {}) or {}
    batches = plan.get("batches") if isinstance(plan.get("batches"), list) else []
    template_ids: set[str] = set()
    tiers: set[str] = set()
    for batch in batches:
        if not isinstance(batch, dict):
            continue
        for tid in batch.get("template_ids") or []:
            template_ids.add(str(tid))
        for template in batch.get("templates") or []:
            if isinstance(template, dict):
                if template.get("template_id"):
                    template_ids.add(str(template["template_id"]))
                if template.get("auto_tier"):
                    tiers.add(str(template["auto_tier"]))
    plan_summary = {
        "present": plan_path.is_file(),
        "batches": len(batches),
        "templates": len(template_ids),
        "summary": plan.get("summary") if isinstance(plan.get("summary"), dict) else {},
        "tiers": sorted(tiers),
    }

    runs = []
    for row in conn.execute(
        """SELECT run_id,status,started_at,finished_at,summary_json,run_dir
           FROM nuclei_run WHERE scan_id=? ORDER BY started_at, run_id""",
        (scan_id,),
    ).fetchall():
        summary = {}
        try:
            summary = json.loads(row["summary_json"] or "{}")
        except json.JSONDecodeError:
            pass
        run_json_path = _rel(project_root, str(row["run_dir"] or "")) / "run.json" if row["run_dir"] else None
        if not run_json_path or not run_json_path.is_file():
            run_json_path = project_root / "redteam" / "nuclei" / "runs" / str(row["run_id"]) / "run.json"
        run_json = _load_json(run_json_path, {}) if run_json_path else {}
        if not isinstance(run_json, dict):
            run_json = {}
        ev_count = int(conn.execute(
            "SELECT COUNT(*) FROM nuclei_evidence WHERE run_id=?", (row["run_id"],)
        ).fetchone()[0])
        failed_batches = 0
        for batch in run_json.get("batches") or []:
            if isinstance(batch, dict) and batch.get("exit_code") not in (0, None):
                failed_batches += 1
        runs.append({
            "run_id": row["run_id"],
            "status": row["status"],
            "started_at": row["started_at"],
            "finished_at": row["finished_at"],
            "summary": summary,
            "run_json_found": bool(run_json),
            "total_batches": run_json.get("total_batches", summary.get("total_batches")),
            "total_results": run_json.get("total_results", summary.get("total_results")),
            "failed_batches": failed_batches,
            "evidence_count": ev_count,
            "latest": row["run_id"] == meta.get("last_run_id"),
        })

    nuclei_hits = []
    for row in conn.execute(
        """SELECT run_id,batch_id,line_number,template_id,severity,host,ip,port,matched_at,status,
                  raw_line_sha256,raw_jsonl_path
           FROM nuclei_evidence WHERE scan_id=? ORDER BY run_id,batch_id,line_number""",
        (scan_id,),
    ).fetchall():
        nuclei_hits.append({
            "evidence_id": f"{row['run_id']}:{row['batch_id']}:{row['line_number']}",
            "evidence_ref": f"nuclei:{row['run_id']}:{row['batch_id']}:{row['line_number']}",
            "template_id": row["template_id"],
            "severity": row["severity"],
            "host": row["ip"] or row["host"],
            "port": row["port"],
            "matched_at": row["matched_at"],
            "status": row["status"],
            "sha256": row["raw_line_sha256"],
            "raw_path": row["raw_jsonl_path"],
        })

    campaign_hosts = {
        row["ip"]: dict(row)
        for row in conn.execute(
            """SELECT ip,hostname,status,open_ports,candidate_count,evidence_count,updated_at,data_json
               FROM campaign_host WHERE campaign_id=? ORDER BY ip""",
            (scan_id,),
        ).fetchall()
    }
    coverage_gaps: list[dict[str, Any]] = []
    for row in conn.execute(
        """SELECT created_at,subject,status,detail_json FROM campaign_step
           WHERE campaign_id=? AND action='coverage_gap' ORDER BY id""",
        (scan_id,),
    ).fetchall():
        detail = {}
        try:
            detail = json.loads(row["detail_json"] or "{}")
        except json.JSONDecodeError:
            pass
        coverage_gaps.append({
            "created_at": row["created_at"],
            "host": row["subject"] or "",
            "status": row["status"] or "",
            "reason": detail.get("reason") if isinstance(detail, dict) else "",
            "detail": detail,
        })
    if plan_summary["present"] and plan_summary["batches"] == 0 and not any(
        g.get("reason") == "no_eligible_templates" for g in coverage_gaps
    ):
        coverage_gaps.append({
            "created_at": None,
            "host": "",
            "status": "inferred_from_plan",
            "reason": "no_eligible_templates",
            "detail": {"hosts": [h.get("ip") for h in hosts_raw if isinstance(h, dict)], "batches": 0},
        })

    generic_evidence = []
    for row in conn.execute(
        "SELECT * FROM evidence WHERE scan_id=? ORDER BY created_at,evidence_id", (scan_id,)
    ).fetchall():
        item = dict(row)
        item["redacted"] = bool(item.get("redacted"))
        item["evidence_ref"] = f"evidence:{item['evidence_id']}"
        generic_evidence.append(item)
    readonly_tools = {
        "redteam_ad_readonly",
        "redteam_smb_readonly",
        "redteam_smb_security",
        "redteam_windows_services",
    }
    readonly_evidence = [
        item for item in generic_evidence
        if str(item.get("tool") or "") in readonly_tools
    ]

    capability_state = None
    if campaign_hosts:
        try:
            capability_state = attack_chain.compute_chains(scan_id, db_path)
        except Exception as exc:
            capability_state = {"error": f"{type(exc).__name__}: {exc}"}

    hosts = []
    if hosts_raw:
        for host in hosts_raw:
            if not isinstance(host, dict):
                continue
            services = host.get("services") if isinstance(host.get("services"), list) else []
            ip = str(host.get("ip") or "")
            hosts.append({
                "ip": ip,
                "nmap_status": str(host.get("status") or "up"),
                "open_ports": sum(1 for s in services if str((s or {}).get("state", "open")).lower() == "open"),
                "services": [
                    {
                        "port": s.get("port"), "protocol": s.get("protocol"),
                        "service": s.get("service"), "product": s.get("product"), "version": s.get("version"),
                    }
                    for s in services if isinstance(s, dict) and str(s.get("state", "open")).lower() == "open"
                ],
                "campaign_status": (campaign_hosts.get(ip) or {}).get("status"),
            })
    elif targets:
        for target in targets:
            hosts.append({
                "ip": str(target),
                "nmap_status": "down" if nmap_status == "host_unreachable" else "up",
                "open_ports": 0,
                "services": [],
                "campaign_status": (campaign_hosts.get(str(target)) or {}).get("status"),
            })

    return {
        "scan_id": scan_id,
        "meta_present": bool(meta),
        "targets": targets,
        "normalized_present": normalized_present,
        "nmap_status": nmap_status,
        "stats": stats,
        "hosts": hosts,
        "candidates": candidate_counts,
        "plan": plan_summary,
        "runs": runs,
        "nuclei_hits": nuclei_hits,
        "coverage_gaps": coverage_gaps,
        "generic_evidence": generic_evidence,
        "readonly_evidence": readonly_evidence,
        "capability_state": capability_state,
    }


def build_report(
    engagement: dict[str, Any],
    *,
    project_root: Path = ROOT,
    db_path: Path = DEFAULT_DB,
    scan_ids: list[str] | None = None,
    findings: list[dict[str, Any]] | None = None,
    findings_status: str = "",
    output_dir: Path | None = None,
) -> dict[str, Any]:
    scan_ids = scan_ids or list(engagement.get("scan_ids") or [])
    if not scan_ids:
        raise ValueError("no scan_ids: add scan_ids to engagement.json or pass --scan-id")
    if not db_path.is_file():
        raise FileNotFoundError(f"bridge database not found: {db_path}")
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        scans = [_scan_report(project_root, db_path, scan_id, conn) for scan_id in scan_ids]
    finally:
        conn.close()
    evidence_index: dict[str, Any] = {}
    for scan in scans:
        for item in scan["nuclei_hits"]:
            evidence_index[item["evidence_ref"]] = {
                "evidence_id": item["evidence_id"],
                "host": item["host"],
                "sha256": item["sha256"],
                "kind": "nuclei",
                "raw_path": item["raw_path"],
                "scan_id": scan["scan_id"],
                "source": "nuclei",
            }
        for item in scan["generic_evidence"]:
            evidence_index[item["evidence_ref"]] = {
                "evidence_id": item["evidence_id"],
                "host": item["host"],
                "sha256": item["sha256"],
                "kind": item.get("kind"),
                "raw_path": item.get("raw_path") or "",
                "scan_id": scan["scan_id"],
                "source": item.get("source"),
                "redacted": item.get("redacted"),
            }
    audit = _audit_summary(project_root, scan_ids)
    report = {
        "schema_version": 1,
        "engagement": engagement,
        "generated_at": utc_now(),
        "scan_ids": scan_ids,
        "versions": {
            "git_commit": _git_commit(project_root),
            "vulnkb": _manifest(db_path),
            "bridge_health": _bridge_health(engagement),
        },
        "scans": scans,
        "findings": findings or [],
        "findings_status": findings_status,
        "audit": audit,
        "evidence_index_count": len(evidence_index),
        "limitations": [
            "Counts and hash references are computed from local bridge artifacts; no model-generated numbers are used.",
            "A Nuclei hit is observed_unverified until independently confirmed and reviewed.",
            "Unreachable hosts, no-template plans and missing evidence are coverage gaps, not evidence that a target is safe.",
        ],
    }
    out = Path(output_dir) if output_dir else REDTEAM_ROOT / "engagements" / engagement["engagement_id"] / "report"
    out.mkdir(parents=True, exist_ok=True)
    (out / "engagement-report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (out / "evidence-index.json").write_text(
        json.dumps(
            {"schema_version": 1, "engagement_id": engagement["engagement_id"],
             "generated_at": report["generated_at"], "evidence": evidence_index},
            ensure_ascii=False, indent=2,
        ) + "\n",
        encoding="utf-8",
    )
    (out / "engagement-report.md").write_text(render_markdown(report), encoding="utf-8")
    return {"ok": True, **report, "output_dir": str(out),
            "artifacts": {
                "json": str(out / "engagement-report.json"),
                "markdown": str(out / "engagement-report.md"),
                "evidence_index": str(out / "evidence-index.json"),
            }}


def _esc(value: Any) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")


def _table(headers: list[str], rows: list[list[Any]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(_esc(cell) for cell in row) + " |")
    return lines


def render_markdown(report: dict[str, Any]) -> str:
    eng = report["engagement"]
    versions = report["versions"]
    vulnkb = versions.get("vulnkb") or {}
    manifest_counts = vulnkb.get("counts") or {}
    bridge = versions.get("bridge_health") or {}
    lines: list[str] = [
        f"# ARTEX Engagement Report — {eng['engagement_id']}",
        "",
        f"- Generated: `{report['generated_at']}`",
        f"- Operator: `{eng.get('operator','')}`",
        f"- Scopes: `{', '.join(eng.get('scope_cidrs') or [])}`",
        f"- Allowed tiers: `{', '.join(eng.get('allowed_tiers') or [])}`",
        f"- Disruptive tools: `{bool(eng.get('allow_disruptive'))}`",
        f"- Targets: " + ", ".join(f"`{t.get('ip')}` ({t.get('role','')})" for t in eng.get("targets", [])),
        "",
        "## 1. 版本与数据快照",
        "",
        f"- Git commit: `{versions.get('git_commit')}`",
        f"- Bridge: `{bridge.get('bridge_version')}` (tools={bridge.get('tools')}, audit_ok={bridge.get('audit_ok')})",
        f"- Nuclei image: `{bridge.get('nuclei_image') or 'unknown'}`",
        f"- VulnKB manifest: present=`{bool(vulnkb.get('manifest_present'))}`, imported_at=`{vulnkb.get('imported_at','')}`, db_sha256=`{vulnkb.get('db_sha256','')}`",
        f"- VulnKB counts: `{json.dumps(manifest_counts, ensure_ascii=False)}`",
        "",
        "## 2. 资产与覆盖总览",
        "",
    ]
    rows = []
    for scan in report["scans"]:
        for host in scan["hosts"]:
            rows.append([
                scan["scan_id"], host["ip"], scan["nmap_status"], host["open_ports"],
                scan["candidates"]["total"], scan["candidates"]["unique_cves"],
                scan["candidates"]["with_nuclei_template"], scan["candidates"]["with_exploitdb_ref"],
                scan["plan"]["batches"], scan["plan"]["templates"], len(scan["nuclei_hits"]),
                "; ".join(f"{g.get('reason')}" for g in scan["coverage_gaps"]) or "-",
            ])
    if not rows:
        lines.append("No host observations were found in the selected scans.")
    else:
        lines.extend(_table(
            ["scan_id", "host", "Nmap status", "open ports", "candidates", "unique CVEs",
             "with template", "with EDB", "Nuclei batches", "templates", "hits", "coverage gaps"],
            rows,
        ))
    lines += ["", "## 3. VulnKB / Nuclei 明细", ""]
    for scan in report["scans"]:
        lines.append(f"### {scan['scan_id']}")
        lines.append("")
        lines.append(
            f"- Nmap status: `{scan['nmap_status']}`; stats=`{json.dumps(scan['stats'], ensure_ascii=False)}`"
        )
        lines.append(
            f"- Candidates: total={scan['candidates']['total']}, unique_cves={scan['candidates']['unique_cves']}, "
            f"with_template={scan['candidates']['with_nuclei_template']}, with_edb={scan['candidates']['with_exploitdb_ref']}, "
            f"by_confidence=`{json.dumps(scan['candidates']['by_confidence'], ensure_ascii=False)}`"
        )
        lines.append(
            f"- Plan: present={scan['plan']['present']}, batches={scan['plan']['batches']}, "
            f"templates={scan['plan']['templates']}, tiers=`{', '.join(scan['plan']['tiers']) or '-'}`"
        )
        if scan["runs"]:
            for run in scan["runs"]:
                lines.append(
                    f"  - run `{run['run_id']}`: status=`{run['status']}`, batches={run['total_batches']}, "
                    f"results={run['total_results']}, failed_batches={run['failed_batches']}, "
                    f"evidence={run['evidence_count']}, latest={run['latest']}"
                )
        else:
            lines.append("  - no Nuclei run recorded")
        if scan["coverage_gaps"]:
            for gap in scan["coverage_gaps"]:
                lines.append(f"  - coverage gap: `{gap['reason']}` ({gap.get('status','')})")
        lines.append("")
    lines += ["### Nuclei 命中（observed_unverified）", ""]
    hit_rows = []
    for scan in report["scans"]:
        for hit in scan["nuclei_hits"]:
            hit_rows.append([
                scan["scan_id"], hit["template_id"], hit["severity"], hit["host"], hit["port"],
                hit["status"], hit["evidence_ref"],
            ])
    if hit_rows:
        lines.extend(_table(["scan", "template", "severity", "host", "port", "status", "evidence_ref"], hit_rows))
    else:
        lines.append("No Nuclei evidence rows were recorded for the selected scans.")
    lines += ["", "### AD/SMB 只读覆盖", ""]
    readonly_rows = []
    for scan in report["scans"]:
        for item in scan.get("readonly_evidence") or []:
            readonly_rows.append([
                scan["scan_id"],
                item.get("host") or "-",
                item.get("tool") or "-",
                item.get("port") if item.get("port") is not None else "-",
                item.get("evidence_ref") or "-",
                item.get("command_summary") or "",
            ])
    if readonly_rows:
        lines.extend(_table(
            ["scan", "host", "tool", "port", "evidence_ref", "summary"],
            readonly_rows,
        ))
        lines.append("")
        lines.append("这些是只读采集/配置观察，不等同于 Finding 或操作者确认的 verified 能力。")
    else:
        lines.append("No AD/SMB read-only evidence rows were recorded for the selected scans.")
    lines += ["", "## 4. Bridge 兼容能力提示（host_capability）", ""]
    cap_rows = []
    for scan in report["scans"]:
        state = scan.get("capability_state")
        if not state or not isinstance(state, dict) or not state.get("hosts"):
            continue
        for host in state.get("hosts") or []:
            held = ", ".join(c.get("verb", "") for c in host.get("held_capabilities") or []) or "-"
            claimed = ", ".join(c.get("verb", "") for c in host.get("claimed_capabilities") or []) or "-"
            chains = ", ".join(c.get("rule_id", "") for c in host.get("unlocked_chains") or []) or "-"
            cap_rows.append([scan["scan_id"], host.get("ip"), held, claimed, chains])
    if cap_rows:
        lines.extend(_table(["scan", "host", "operator_confirmed", "claimed", "legacy_unlocked_chains"], cap_rows))
        lines.append("")
        lines.append(
            "以上来自 bridge 的 `host_capability` 兼容表：`operator_confirmed` 仅是 "
            "`confirm_capability.py` 的人工确认，不是上游能力账本/grant/proof/finding/scope；"
            "新建流程应以上游 `report_finding` / `record_fact` 的 `grants` 与服务端证明链为准。"
        )
    else:
        lines.append("No bridge compatibility capability state is available for the selected scans.")
    lines += ["", "## 5. 平台 Findings", ""]
    if report.get("findings_status") and report["findings"]:
        lines.append(f"Source: {report['findings_status']}")
    elif report.get("findings"):
        lines.append("Source: supplied findings JSON")
    else:
        lines.append(f"Findings not included: {report.get('findings_status') or 'not_queried'}")
    finding_rows = []
    for finding in report.get("findings") or []:
        finding_rows.append([
            finding.get("id"), finding.get("finding_id"), finding.get("task_id"), finding.get("name"),
            finding.get("severity"), finding.get("status"), finding.get("verification_status"),
        ])
    if finding_rows:
        lines.extend(_table(["id", "finding_id", "task", "name", "severity", "status", "verification"], finding_rows))
    lines += [
        "",
        "## 6. 证据索引与限制",
        "",
        f"- Evidence index entries: `{report.get('evidence_index_count')}` (full list in `evidence-index.json`).",
        f"- Audit (selected scans): entries={report['audit'].get('entries')}, errors={report['audit'].get('errors')}, by_tool=`{json.dumps(report['audit'].get('by_tool') or {}, ensure_ascii=False)}`",
        "",
        "限制：",
    ]
    for item in report.get("limitations") or []:
        lines.append(f"- {item}")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engagement-id", required=True)
    parser.add_argument("--scan-id", action="append", default=None, help="Override engagement scan_ids; may be repeated.")
    parser.add_argument("--task-id", action="append", default=None, help="ARTEX task id(s) for findings API; may be repeated.")
    parser.add_argument("--findings-json", type=Path, default=None)
    parser.add_argument("--no-api", action="store_true")
    parser.add_argument("--artex-url", default="")
    parser.add_argument("--output-dir", type=Path, default=None)
    parser.add_argument("--bridge-db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--project-root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    try:
        engagement = start_engagement.load_engagement(args.engagement_id)
        if args.artex_url:
            engagement["artex_url"] = args.artex_url.rstrip("/")
        findings: list[dict[str, Any]] = []
        findings_status = ""
        if args.findings_json:
            data = _load_json(args.findings_json, None)
            if isinstance(data, dict):
                data = data.get("findings") or data.get("items") or []
            if not isinstance(data, list):
                raise ValueError("--findings-json must contain a list or {findings:[...]}")
            findings = [f for f in data if isinstance(f, dict)]
            findings_status = f"file:{args.findings_json}"
        elif not args.no_api and args.task_id:
            findings, findings_status = _api_findings(engagement["artex_url"], args.task_id)
        elif args.no_api:
            findings_status = "not_queried (--no-api)"
        else:
            findings_status = "not_queried (no --task-id / --findings-json)"
        result = build_report(
            engagement,
            project_root=args.project_root,
            db_path=args.bridge_db,
            scan_ids=args.scan_id or None,
            findings=findings,
            findings_status=findings_status,
            output_dir=args.output_dir,
        )
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1
    print(json.dumps({
        "ok": True,
        "engagement_id": result["engagement"]["engagement_id"],
        "scan_ids": result["scan_ids"],
        "findings_status": result["findings_status"],
        "findings": len(result["findings"]),
        "evidence_index_count": result["evidence_index_count"],
        "artifacts": result["artifacts"],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
