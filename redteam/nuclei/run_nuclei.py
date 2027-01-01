#!/usr/bin/env python3
"""Execute a Nuclei batch plan, store raw output/evidence, and normalize hits.

Supports a native nuclei executable (Linux/Windows node) or the local
artex-worker-intranet Docker image as the bundled Nuclei v3.11.1 runtime.
This script never turns a Nuclei hit into a confirmed finding by itself:
results are stored as observed_unverified for the verification/reporting layer.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from parse_results import parse_jsonl, utc_now, write_nuclei_evidence  # noqa: E402

DEFAULT_DB = Path(__file__).resolve().parents[1] / "vulnkb" / "data" / "vulnkb.sqlite"
SCHEMA_PATH = Path(__file__).resolve().parents[1] / "vulnkb" / "schema.sql"
DEFAULT_DOCKER_IMAGE = "artex-worker-intranet:0.7.3"
LANES = {"worker-http-proxy", "direct-node"}


def _sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _redact_proxy(proxy: str | None) -> str | None:
    if not proxy:
        return None
    return re.sub(r"(://[^:/@]+:)[^@]+@", r"\1***@", proxy)


def build_nuclei_args(template_ids: list[str], input_file: str, output_file: str,
                      rate_limit: int, concurrency: int, bulk_size: int, timeout: int,
                      retries: int, proxy: str | None) -> list[str]:
    if not template_ids:
        raise ValueError("empty template_ids")
    for tid in template_ids:
        if not isinstance(tid, str) or not re.match(r"^[A-Za-z0-9_.:/-]+$", tid):
            raise ValueError(f"invalid template id: {tid!r}")
    args = [
        "-id", ",".join(template_ids), "-l", input_file,
        "-jsonl", "-o", output_file,
        "-duc", "-ni", "-nc", "-dut",
        "-rl", str(rate_limit), "-c", str(concurrency), "-bs", str(bulk_size),
        "-timeout", str(timeout), "-retries", str(retries),
    ]
    if proxy:
        args += ["-proxy", proxy]
    return args


def _docker_path(run_dir: Path, path: Path) -> str:
    return path.resolve().relative_to(run_dir.resolve()).as_posix()


def _read_log(path: Path) -> str:
    if not path.exists():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")[-4000:]


def _update_candidates_observed(conn: sqlite3.Connection, scan_id: str, records: list[dict[str, Any]]) -> int:
    """Mark M2 candidates that gained an observed Nuclei hit.

    Only advances 'candidate' -> 'nuclei_observed'; never marks verified.
    """
    changed = 0
    for rec in records:
        tid = rec.get("template_id")
        if not tid:
            continue
        cves = [r[0] for r in conn.execute("SELECT cve_id FROM template_cve WHERE template_id=?", (tid,)).fetchall()]
        ip = rec.get("ip") or ""
        port = rec.get("port")
        for cve in cves:
            if ip and port is not None:
                cur = conn.execute(
                    "UPDATE asset_candidate SET status='nuclei_observed' WHERE scan_id=? AND cve_id=? AND ip=? AND port=? AND status='candidate'",
                    (scan_id, cve, ip, port),
                )
            elif ip:
                cur = conn.execute(
                    "UPDATE asset_candidate SET status='nuclei_observed' WHERE scan_id=? AND cve_id=? AND ip=? AND status='candidate'",
                    (scan_id, cve, ip),
                )
            else:
                cur = conn.execute(
                    "UPDATE asset_candidate SET status='nuclei_observed' WHERE scan_id=? AND cve_id=? AND status='candidate'",
                    (scan_id, cve),
                )
            changed += cur.rowcount
    return changed


def _sync_bound_campaigns(conn: sqlite3.Connection, scan_id: str, db_path: Path) -> int:
    """If M2/M4 bound campaigns exist for this scan, refresh their deterministic state."""
    if not scan_id:
        return 0
    try:
        campaigns = [r[0] for r in conn.execute("SELECT campaign_id FROM campaign_scan WHERE scan_id=?", (scan_id,)).fetchall()]
    except sqlite3.Error:
        return 0
    if not campaigns:
        return 0
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "campaign"))
    import campaign as campaign_mod  # type: ignore
    for cid in campaigns:
        campaign_mod.sync_campaign(cid, db_path)
    return len(campaigns)


def run_plan(plan_path: Path, run_dir: Path, db_path: Path, *, native_nuclei: str | None = None,
             docker_image: str = DEFAULT_DOCKER_IMAGE, lane_filter: set[str] | None = None,
             proxy: str | None = None, rate_limit: int = 20, concurrency: int = 10, bulk_size: int = 5,
             template_timeout: int = 10, retries: int = 1, batch_timeout: int = 300,
             dry_run: bool = False, write_db: bool = True) -> dict[str, Any]:
    plan_path = plan_path.resolve()
    run_dir = run_dir.resolve()
    run_dir.mkdir(parents=True, exist_ok=True)
    plan_bytes = plan_path.read_bytes()
    plan = json.loads(plan_bytes.decode("utf-8"))
    plan_sha = hashlib.sha256(plan_bytes).hexdigest()
    run_id = json.loads(json.dumps(plan)).get("run_id") if isinstance(plan.get("run_id"), str) else None
    # The caller normally supplies a fresh directory. Derive a stable id from plan + start time.
    if not run_id:
        run_id = run_dir.name
    scan_id = str(plan.get("scan_id") or "")
    task_id = str(plan.get("task_id") or "")
    mode = "native" if native_nuclei else "docker-bundled-worker-intranet"
    started = utc_now()
    conn = None
    if write_db and not dry_run:
        conn = sqlite3.connect(str(db_path.resolve()))
        conn.execute("PRAGMA foreign_keys = ON")
        conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
        conn.execute(
            "INSERT OR REPLACE INTO nuclei_run(run_id,scan_id,task_id,plan_sha256,mode,status,started_at,finished_at,summary_json,run_dir) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (run_id, scan_id, task_id, plan_sha, mode, "running", started, None, "{}", str(run_dir)),
        )
        conn.commit()
    batches_out: list[dict[str, Any]] = []
    total_results = 0
    any_failure = False
    try:
        for batch in plan.get("batches", []) or []:
            lane = str(batch.get("lane"))
            if lane not in LANES:
                raise ValueError(f"unsupported lane in plan: {lane!r}")
            if lane_filter and lane not in lane_filter:
                continue
            batch_id = str(batch.get("batch_id") or "")
            if not re.match(r"^[A-Za-z0-9_.-]+$", batch_id):
                raise ValueError(f"invalid batch_id: {batch_id!r}")
            template_ids = [str(x) for x in batch.get("template_ids", []) or []]
            target = str(batch.get("target") or "").strip()
            if not target or "\n" in target or "\r" in target:
                raise ValueError(f"invalid target in batch {batch_id}")
            bdir = run_dir / batch_id
            bdir.mkdir(parents=True, exist_ok=True)
            targets_file = bdir / "targets.txt"
            targets_file.write_text(target + "\n", encoding="utf-8")
            out_jsonl = bdir / "nuclei.jsonl"
            stdout_log = bdir / "stdout.log"
            stderr_log = bdir / "stderr.log"
            command_meta = bdir / "command.json"
            if native_nuclei:
                args = build_nuclei_args(template_ids, str(targets_file), str(out_jsonl), rate_limit,
                                         concurrency, bulk_size, template_timeout, retries, proxy)
                argv = [native_nuclei] + args
            else:
                args = build_nuclei_args(template_ids, "targets.txt", "nuclei.jsonl", rate_limit,
                                         concurrency, bulk_size, template_timeout, retries, proxy)
                argv = [
                    "docker", "run", "--rm",
                    "-v", f"{run_dir}:/work", "-w", f"/work/{batch_id}",
                    "--entrypoint", "/usr/local/bin/nuclei",
                    docker_image,
                ] + args
            meta = {
                "run_id": run_id, "batch_id": batch_id, "lane": lane, "target": target,
                "template_ids": template_ids, "argv": argv, "dry_run": dry_run,
                "proxy": _redact_proxy(proxy),
                "rate_limit": rate_limit, "concurrency": concurrency, "bulk_size": bulk_size,
                "template_timeout": template_timeout, "retries": retries,
                "started_at": utc_now(),
            }
            if dry_run:
                command_meta.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                batches_out.append({"batch_id": batch_id, "lane": lane, "target": target, "dry_run": True})
                continue
            t0 = time.monotonic()
            timed_out = False
            try:
                proc = subprocess.run(argv, capture_output=True, timeout=batch_timeout, check=False)
                rc = proc.returncode
                stdout_b, stderr_b = proc.stdout, proc.stderr
            except subprocess.TimeoutExpired as exc:
                timed_out = True
                rc = 124
                stdout_b = exc.stdout or b""
                stderr_b = (exc.stderr or b"") + f"\n[runner] timeout after {batch_timeout}s\n".encode()
            elapsed = round(time.monotonic() - t0, 3)
            stdout_log.write_bytes(stdout_b)
            stderr_log.write_bytes(stderr_b)
            parsed = parse_jsonl(out_jsonl)
            # Attach context for evidence rows and update M2 candidate status.
            for r in parsed["results"]:
                r["batch_id"] = batch_id
            if parsed["results"]:
                # Stable per-run evidence path in DB is absolute to raw JSONL.
                pass
            result_norm_path = bdir / "results.normalized.json"
            result_norm_path.write_text(json.dumps({
                "run_id": run_id, "batch_id": batch_id, "lane": lane, "target": target,
                "template_ids": template_ids, **parsed,
            }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            meta.update({
                "exit_code": rc, "timed_out": timed_out, "elapsed_seconds": elapsed,
                "finished_at": utc_now(), "raw_jsonl": str(out_jsonl), "raw_jsonl_sha256": parsed["raw_sha256"],
                "results_normalized": str(result_norm_path), "result_count": len(parsed["results"]),
                "parse_errors": parsed["parse_errors"],
                "stdout_sha256": hashlib.sha256(stdout_b).hexdigest(),
                "stderr_sha256": hashlib.sha256(stderr_b).hexdigest(),
            })
            command_meta.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            evidence_written = 0
            if conn is not None:
                evidence_written = write_nuclei_evidence(conn, run_id, batch_id, scan_id, task_id, parsed["results"])
                _update_candidates_observed(conn, scan_id, parsed["results"])
                conn.commit()
                if parsed["results"]:
                    _sync_bound_campaigns(conn, scan_id, db_path)
            total_results += len(parsed["results"])
            if rc != 0 or timed_out or parsed["parse_errors"]:
                any_failure = True
            batches_out.append({
                "batch_id": batch_id, "lane": lane, "target": target, "exit_code": rc,
                "timed_out": timed_out, "elapsed_seconds": elapsed,
                "result_count": len(parsed["results"]), "parse_errors": len(parsed["parse_errors"]),
                "evidence_rows_written": evidence_written,
                "raw_jsonl": str(out_jsonl), "raw_jsonl_sha256": parsed["raw_sha256"],
                "stderr_tail": _read_log(stderr_log),
            })
        summary = {
            "schema_version": 1, "run_id": run_id, "scan_id": scan_id, "task_id": task_id,
            "mode": mode, "docker_image": None if native_nuclei else docker_image,
            "dry_run": dry_run, "started_at": started, "finished_at": utc_now(),
            "plan_path": str(plan_path), "plan_sha256": plan_sha, "run_dir": str(run_dir),
            "total_batches": len(batches_out), "total_results": total_results,
            "batches": batches_out,
        }
        (run_dir / "run.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        if conn is not None:
            status = "dry-run" if dry_run else ("completed_with_errors" if any_failure else "completed")
            conn.execute("UPDATE nuclei_run SET status=?, finished_at=?, summary_json=? WHERE run_id=?",
                         (status, utc_now(), json.dumps({"total_batches": len(batches_out), "total_results": total_results}), run_id))
            conn.commit()
        return summary
    except Exception:
        if conn is not None:
            conn.execute("UPDATE nuclei_run SET status='failed', finished_at=?, summary_json=? WHERE run_id=?",
                         (utc_now(), json.dumps({"error": "runner exception"}), run_id))
            conn.commit()
        raise
    finally:
        if conn is not None:
            conn.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--plan", required=True, type=Path)
    ap.add_argument("--run-dir", type=Path, default=None)
    ap.add_argument("--db", type=Path, default=DEFAULT_DB)
    ap.add_argument("--nuclei", default=None, help="native nuclei executable path; omit to use bundled Docker image")
    ap.add_argument("--docker-image", default=DEFAULT_DOCKER_IMAGE)
    ap.add_argument("--lane", action="append", choices=sorted(LANES), default=None, help="restrict to lane (repeatable)")
    ap.add_argument("--proxy", default=None)
    ap.add_argument("--rate-limit", type=int, default=20)
    ap.add_argument("--concurrency", type=int, default=10)
    ap.add_argument("--bulk-size", type=int, default=5)
    ap.add_argument("--template-timeout", type=int, default=10)
    ap.add_argument("--retries", type=int, default=1)
    ap.add_argument("--batch-timeout", type=int, default=300)
    ap.add_argument("--no-db", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--max-batches", type=int, default=0, help="for testing: limit number of selected batches")
    args = ap.parse_args(argv)
    run_dir = args.run_dir
    if run_dir is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        run_dir = Path(__file__).resolve().parent / "runs" / f"run-{stamp}"
    run_dir = run_dir.resolve()
    try:
        plan = json.loads(args.plan.read_text(encoding="utf-8"))
        if args.max_batches and len(plan.get("batches", [])) > args.max_batches:
            plan["batches"] = plan.get("batches", [])[:args.max_batches]
            tmp_plan = run_dir / "plan.selected.json"
            run_dir.mkdir(parents=True, exist_ok=True)
            tmp_plan.write_text(json.dumps(plan, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            plan_path = tmp_plan
        else:
            plan_path = args.plan
        result = run_plan(
            plan_path, run_dir, args.db,
            native_nuclei=args.nuclei, docker_image=args.docker_image,
            lane_filter=set(args.lane) if args.lane else None, proxy=args.proxy,
            rate_limit=args.rate_limit, concurrency=args.concurrency, bulk_size=args.bulk_size,
            template_timeout=args.template_timeout, retries=args.retries, batch_timeout=args.batch_timeout,
            dry_run=args.dry_run, write_db=not args.no_db,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({k: result[k] for k in ("run_id", "mode", "dry_run", "total_batches", "total_results", "run_dir")},
                     ensure_ascii=False, indent=2))
    for b in result["batches"]:
        print(f"  {b['batch_id']} {b['lane']} {b['target']} exit={b.get('exit_code')} results={b.get('result_count', 0)}")
    if any(b.get("exit_code") not in (None, 0) for b in result["batches"]):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
