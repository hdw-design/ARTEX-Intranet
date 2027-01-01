#!/usr/bin/env python3
"""P1-4 acceptance: component tests plus data-driven R01-R03/R05/R09 checks.

Real-target cases that need a fresh live run (R08/R10) are reported as pending
unless their JSON is supplied (run_r08_live.py / live_two_rounds.py). Results
are written under redteam/engagements/<engagement_id>/acceptance/.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REDTEAM_ROOT = Path(__file__).resolve().parents[1]
ROOT = REDTEAM_ROOT.parent
for _dir in ("report", "engagement"):
    _path = str(REDTEAM_ROOT / _dir)
    if _path not in sys.path:
        sys.path.insert(0, _path)
import build_engagement_report as report_builder  # noqa: E402
import start_engagement  # noqa: E402


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _tail(text: str, limit: int = 300) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else "..." + text[-limit:]


def run_component_tests(root: Path = REDTEAM_ROOT) -> dict[str, Any]:
    results = []
    for directory in sorted(root.iterdir()):
        if not directory.is_dir() or not (directory / "tests").is_dir():
            continue
        try:
            cp = subprocess.run(
                [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"],
                cwd=str(directory), capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=180,
            )
            output = (cp.stdout or "") + "\n" + (cp.stderr or "")
            results.append({
                "suite": directory.name,
                "exit_code": cp.returncode,
                "passed": cp.returncode == 0,
                "summary": _tail("\n".join(
                    line for line in output.splitlines() if line.strip().startswith(("Ran ", "OK", "FAILED", "ERROR"))
                ) or output),
            })
        except subprocess.TimeoutExpired:
            results.append({"suite": directory.name, "exit_code": 124, "passed": False, "summary": "timeout"})
    return {
        "ran": True,
        "suites": results,
        "passed": sum(1 for item in results if item["passed"]),
        "failed": sum(1 for item in results if not item["passed"]),
    }


def _find_scan(report: dict[str, Any], host: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    for scan in reversed(report.get("scans") or []):
        for host_row in scan.get("hosts") or []:
            if str(host_row.get("ip")) == host:
                return scan, host_row
    return None, None


def _case(case_id: str, status: str, detail: str, manual: str = "") -> dict[str, Any]:
    result = {"id": case_id, "status": status, "detail": detail}
    if manual:
        result["manual"] = manual
    return result


def evaluate_cases(
    report: dict[str, Any],
    expectations: dict[str, Any],
    component: dict[str, Any] | None,
    db_path: Path,
    scan_ids: list[str],
    live_rounds: dict[str, Any] | None = None,
    r08: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    components_ok = bool(component and component.get("ran") and component.get("failed") == 0)

    # R01
    exp = expectations.get("R01") or {}
    scan, host = _find_scan(report, exp.get("host", ""))
    if not scan or not host:
        cases.append(_case("R01", "pending", f"host {exp.get('host')} not present in report"))
    else:
        actual = {
            "open_ports": host.get("open_ports"),
            "candidates": scan["candidates"]["total"],
            "unique_cves": scan["candidates"]["unique_cves"],
            "plan_batches": scan["plan"]["batches"],
            "plan_templates": scan["plan"]["templates"],
            "hits": len(scan["nuclei_hits"]),
        }
        wanted = {key: exp[key] for key in actual if key in exp}
        cases.append(_case(
            "R01", "pass" if all(actual[k] == v for k, v in wanted.items()) else "fail",
            f"actual={actual} expected={wanted}",
        ))

    # R02
    exp = expectations.get("R02") or {}
    scan, host = _find_scan(report, exp.get("host", ""))
    if not scan or not host:
        cases.append(_case("R02", "pending", f"host {exp.get('host')} not present in report"))
    else:
        actual = {
            "open_ports": host.get("open_ports"),
            "candidates": scan["candidates"]["total"],
            "unique_cves": scan["candidates"]["unique_cves"],
            "plan_batches": scan["plan"]["batches"],
            "plan_templates": scan["plan"]["templates"],
            "hits": len(scan["nuclei_hits"]),
        }
        wanted = {key: exp[key] for key in actual if key in exp}
        gaps = [g.get("reason") for g in scan.get("coverage_gaps") or []]
        ok = all(actual[k] == v for k, v in wanted.items()) and exp.get("coverage_gap", "") in gaps
        cases.append(_case("R02", "pass" if ok else "fail", f"actual={actual} gaps={gaps}"))

    # R03
    exp = expectations.get("R03") or {}
    scan, host = _find_scan(report, exp.get("host", ""))
    if not scan or not host:
        cases.append(_case("R03", "pending", f"host {exp.get('host')} not present in report"))
    else:
        actual = {
            "nmap_status": scan.get("nmap_status"),
            "open_ports": host.get("open_ports"),
            "candidates": scan["candidates"]["total"],
        }
        wanted = {key: exp[key] for key in actual if key in exp}
        cases.append(_case(
            "R03", "pass" if all(actual[k] == v for k, v in wanted.items()) else "fail",
            f"actual={actual} expected={wanted}",
        ))

    # R04 / R06 / R07 are covered by component tests (scope denial, evidence
    # hash/redaction/host checks, audit-write failure tests).
    for case_id, detail in (
        ("R04", "out-of-scope target denial is covered by bridge scope tests"),
        ("R06", "evidence hash/redaction/host/size checks are covered by evidence+bridge tests"),
        ("R07", "audit write failure visibility is covered by bridge audit tests"),
    ):
        if component is None:
            cases.append(_case(case_id, "pending", "component tests not run"))
        else:
            cases.append(_case(case_id, "pass" if components_ok else "fail", detail))

    # R05 capability verification provenance from the bridge DB.
    try:
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        placeholders = ",".join("?" for _ in scan_ids)
        rows = conn.execute(
            f"SELECT id,status,evidence_sha256,verified_at,verified_by FROM host_capability WHERE campaign_id IN ({placeholders})",
            tuple(scan_ids),
        ).fetchall()
        conn.close()
        bad = [r["id"] for r in rows if r["status"] == "verified" and not (r["evidence_sha256"] and r["verified_at"] and r["verified_by"])]
        verified = sum(1 for r in rows if r["status"] == "verified")
        claimed = sum(1 for r in rows if r["status"] == "claimed")
        cases.append(_case(
            "R05", "pass" if not bad else "fail",
            f"verified={verified}, claimed={claimed}, verified_without_provenance={bad}",
        ))
    except Exception as exc:
        cases.append(_case("R05", "fail", f"database check failed: {type(exc).__name__}: {exc}"))

    # R08: use the fresh live failure/retry + concurrency JSON when supplied.
    if r08 is None:
        cases.append(_case(
            "R08", "pending",
            "needs a fresh live failure/retry and two-scan concurrency run (Nuclei missing image/timeout, then retry)",
            "Run run_r08_live.py against the bridge and pass its JSON with --r08-json.",
        ))
    else:
        failure_retry = r08.get("failure_retry") or {}
        concurrency = r08.get("concurrency") or {}
        concurrent_ids = concurrency.get("scan_ids") or []
        failure = failure_retry.get("failure") or {}
        recovery = failure_retry.get("recovery") or {}
        failure_observed = (
            bool(failure.get("is_error")) or bool(failure.get("batch_failures"))
        )
        recovered = (
            not bool(recovery.get("is_error"))
            and bool(recovery.get("run_id"))
            and not bool(recovery.get("batch_failures"))
        )
        failed_then_ok = (
            bool(failure_retry.get("ok"))
            and failure_observed
            and recovered
        )
        distinct_concurrent = (
            bool(concurrency.get("ok"))
            and isinstance(concurrent_ids, list)
            and len(concurrent_ids) >= 2
            and len(set(concurrent_ids)) == len(concurrent_ids)
            and all(isinstance(item, str) and item for item in concurrent_ids)
        )
        ok = bool(r08.get("ok")) and failed_then_ok and distinct_concurrent
        cases.append(_case(
            "R08", "pass" if ok else "fail",
            f"live failure/retry ok={failed_then_ok}; concurrent scans={len(concurrent_ids)} distinct={distinct_concurrent}",
        ))

    # R09 report language/negative results.
    try:
        md = report_builder.render_markdown(report)
        checks = {
            "no_templates": "no_eligible_templates" in md,
            "observed_unverified": "observed_unverified" in md,
            "not_safe": "not evidence that a target is safe" in md,
        }
        if any(s.get("nmap_status") == "host_unreachable" for s in report.get("scans") or []):
            checks["unreachable"] = "host_unreachable" in md
        cases.append(_case(
            "R09", "pass" if all(checks.values()) else "fail", json.dumps(checks, ensure_ascii=False)
        ))
    except Exception as exc:
        cases.append(_case("R09", "fail", f"report rendering failed: {exc}"))

    # R10: use the live two-round comparison when supplied.
    if live_rounds is None:
        cases.append(_case(
            "R10", "pending",
            "needs two independent live rounds of R01-R03; compare status/counts/hashes (timestamps may differ)",
            "Run live_two_rounds.py and pass its JSON with --live-rounds-json.",
        ))
    else:
        comparison = live_rounds.get("comparison") or {}
        consistent = bool(comparison.get("consistent"))
        cases.append(_case(
            "R10", "pass" if consistent else "fail",
            f"live two-round comparison consistent={consistent}; checks="
            + json.dumps([
                {"case": c.get("case"), "consistent": c.get("consistent")}
                for c in comparison.get("checks") or []
            ], ensure_ascii=False),
        ))
    return cases


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engagement-id", required=True)
    parser.add_argument("--report-json", type=Path, default=None)
    parser.add_argument("--expectations", type=Path, default=REDTEAM_ROOT / "acceptance" / "lab-expectations.json")
    parser.add_argument("--run-component", action="store_true")
    parser.add_argument("--live-rounds-json", type=Path, default=None,
                        help="Output JSON from live_two_rounds.py for automatic R10 evaluation.")
    parser.add_argument("--r08-json", type=Path, default=None,
                        help="Output JSON from run_r08_live.py for automatic R08 evaluation.")
    parser.add_argument("--output-dir", type=Path, default=None)
    parser.add_argument("--bridge-db", type=Path, default=REDTEAM_ROOT / "vulnkb" / "data" / "vulnkb.sqlite")
    args = parser.parse_args(argv)
    try:
        engagement = start_engagement.load_engagement(args.engagement_id)
        report_path = args.report_json or (
            REDTEAM_ROOT / "engagements" / args.engagement_id / "report" / "engagement-report.json"
        )
        report = json.loads(report_path.read_text(encoding="utf-8"))
        expectations = json.loads(args.expectations.read_text(encoding="utf-8"))
        component = run_component_tests() if args.run_component else None
        live_rounds = (
            json.loads(args.live_rounds_json.read_text(encoding="utf-8"))
            if args.live_rounds_json else None
        )
        r08 = (
            json.loads(args.r08_json.read_text(encoding="utf-8"))
            if args.r08_json else None
        )
        cases = evaluate_cases(
            report, expectations, component, args.bridge_db,
            list(engagement.get("scan_ids") or []), live_rounds=live_rounds, r08=r08,
        )
        summary = {
            "pass": sum(1 for c in cases if c["status"] == "pass"),
            "fail": sum(1 for c in cases if c["status"] == "fail"),
            "pending": sum(1 for c in cases if c["status"] == "pending"),
        }
        generated_at = utc_now()
        result = {
            "schema_version": 1,
            "engagement_id": args.engagement_id,
            "generated_at": generated_at,
            "report_json": str(report_path),
            "component_tests": component or {"ran": False},
            "cases": cases,
            "summary": summary,
        }
        out = args.output_dir or (REDTEAM_ROOT / "engagements" / args.engagement_id / "acceptance")
        out.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        json_path = out / f"acceptance-{stamp}.json"
        md_path = out / f"acceptance-{stamp}.md"
        json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        lines = [
            f"# Acceptance — {args.engagement_id}",
            "",
            f"- Generated: `{generated_at}`",
            f"- Component tests: `{json.dumps(component or {'ran': False}, ensure_ascii=False)}`",
            f"- Summary: pass={summary['pass']} fail={summary['fail']} pending={summary['pending']}",
            "",
            "| Case | Status | Detail |",
            "| --- | --- | --- |",
        ]
        for case in cases:
            detail = str(case["detail"]).replace("|", "\\|")
            lines.append(f"| {case['id']} | {case['status']} | {detail} |")
            if case.get("manual"):
                lines.append(f"|  |  | Manual: {str(case['manual']).replace('|', '\\|')} |")
        md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1
    print(json.dumps({
        "ok": True,
        "engagement_id": args.engagement_id,
        "summary": summary,
        "component_tests": component or {"ran": False},
        "artifacts": {"json": str(json_path), "markdown": str(md_path)},
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
