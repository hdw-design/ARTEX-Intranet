#!/usr/bin/env python3
"""Live R08 acceptance helper: failure/retry plus concurrent scans.

Usage is operator-driven because the failure phase needs a temporarily
misconfigured bridge (for example REDTEAM_NUCLEI_IMAGE=missing-nuclei-image:0)
and the recovery phase needs the normal image restored:

  run_r08_live.py --phase failure --scan-id SCAN_WITH_PLAN --out failure.json
  run_r08_live.py --phase recovery --scan-id SCAN_WITH_PLAN --out recovery.json
  run_r08_live.py --phase concurrency --hosts HOST_A HOST_B \
      --run-scan-ids SCAN_A SCAN_B --out concurrency.json
  run_r08_live.py --phase combine --failure-json failure.json \
      --recovery-json recovery.json --concurrency-json concurrency.json \
      --out r08-live.json

Then pass r08-live.json to run_acceptance.py with --r08-json.
"""
from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from run_p2_readonly import DEFAULT_TOKEN_FILE, BridgeClient


def _client(args: argparse.Namespace) -> BridgeClient:
    token = args.token_file.read_text(encoding="utf-8").strip()
    if not token:
        raise ValueError("bridge token file is empty")
    return BridgeClient(args.bridge_url, token, timeout=args.timeout)


def _write(path: Path | None, data: dict[str, Any]) -> None:
    if path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(data, ensure_ascii=False, indent=2))


def _nuclei_record(scan_id: str, is_error: bool, data: dict[str, Any]) -> dict[str, Any]:
    failures = data.get("batch_failures") if isinstance(data, dict) else None
    record: dict[str, Any] = {
        "scan_id": scan_id,
        "is_error": bool(is_error),
        "run_id": data.get("run_id") if isinstance(data, dict) else None,
        "total_results": data.get("total_results") if isinstance(data, dict) else None,
        "total_batches": data.get("total_batches") if isinstance(data, dict) else None,
        "batch_failures": len(failures) if isinstance(failures, list) else 0,
    }
    if is_error:
        record["error"] = str((data.get("error") if isinstance(data, dict) else data))[:400]
    return record


def _run_failure_or_recovery(args: argparse.Namespace) -> dict[str, Any]:
    if not args.scan_id:
        raise ValueError("--scan-id is required for failure/recovery")
    client = _client(args)
    is_error, data = client.call("redteam_run_nuclei", {"scan_id": args.scan_id})
    return _nuclei_record(args.scan_id, is_error, data)


def _run_concurrency(args: argparse.Namespace) -> dict[str, Any]:
    if len(args.hosts) < 2:
        raise ValueError("concurrency needs at least two --hosts")
    client = _client(args)

    def scan_one(host: str) -> dict[str, Any]:
        is_error, data = client.call(
            "redteam_nmap_scan",
            {"targets": [host], "profile": "service", "ports": args.ports},
        )
        return {
            "host": host,
            "is_error": bool(is_error),
            "scan_id": data.get("scan_id") if isinstance(data, dict) else None,
            "status": data.get("status") if isinstance(data, dict) else None,
            "error": str(data.get("error"))[:200] if is_error and isinstance(data, dict) else None,
        }

    with ThreadPoolExecutor(max_workers=len(args.hosts)) as pool:
        scans = list(pool.map(scan_one, args.hosts))
    scan_ids = [item["scan_id"] for item in scans if item.get("scan_id")]
    scans_ok = not any(item["is_error"] for item in scans)
    result: dict[str, Any] = {
        "ok": scans_ok and len(scan_ids) == len(args.hosts) and len(set(scan_ids)) == len(scan_ids),
        "scan_ids": scan_ids,
        "scans": scans,
    }
    if args.run_scan_ids:
        if len(args.run_scan_ids) < 2:
            raise ValueError("--run-scan-ids needs at least two scan ids")

        def run_one(scan_id: str) -> dict[str, Any]:
            is_error, data = client.call("redteam_run_nuclei", {"scan_id": scan_id})
            return _nuclei_record(scan_id, is_error, data)

        with ThreadPoolExecutor(max_workers=len(args.run_scan_ids)) as pool:
            runs = list(pool.map(run_one, args.run_scan_ids))
        run_ids = [item["run_id"] for item in runs if item.get("run_id")]
        run_ok = not any(item["is_error"] for item in runs) and len(set(run_ids)) == len(run_ids)
        result["run_ids"] = run_ids
        result["runs"] = runs
        result["ok"] = bool(result["ok"] and run_ok)
    return result


def _combine(args: argparse.Namespace) -> dict[str, Any]:
    failure = json.loads(args.failure_json.read_text(encoding="utf-8"))
    recovery = json.loads(args.recovery_json.read_text(encoding="utf-8"))
    concurrency = json.loads(args.concurrency_json.read_text(encoding="utf-8"))
    failure_observed = bool(failure.get("is_error")) or bool(failure.get("batch_failures"))
    recovered = (
        not bool(recovery.get("is_error"))
        and bool(recovery.get("run_id"))
        and not bool(recovery.get("batch_failures"))
    )
    scan_ids = concurrency.get("scan_ids") or []
    concurrent_ok = (
        bool(concurrency.get("ok"))
        and isinstance(scan_ids, list)
        and len(scan_ids) >= 2
        and len(set(scan_ids)) == len(scan_ids)
    )
    return {
        "schema_version": 1,
        "ok": bool(failure_observed and recovered and concurrent_ok),
        "failure_retry": {
            "ok": bool(failure_observed and recovered),
            "failure": failure,
            "recovery": recovery,
        },
        "concurrency": concurrency,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bridge-url", default="http://127.0.0.1:8791/mcp")
    parser.add_argument("--token-file", type=Path, default=DEFAULT_TOKEN_FILE)
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--phase", required=True, choices=["failure", "recovery", "concurrency", "combine"])
    parser.add_argument("--scan-id", default="")
    parser.add_argument("--hosts", nargs="*", default=[])
    parser.add_argument("--ports", default="21,22,80,139,445")
    parser.add_argument("--run-scan-ids", nargs="*", default=[])
    parser.add_argument("--failure-json", type=Path)
    parser.add_argument("--recovery-json", type=Path)
    parser.add_argument("--concurrency-json", type=Path)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        if args.phase in {"failure", "recovery"}:
            result = _run_failure_or_recovery(args)
        elif args.phase == "concurrency":
            result = _run_concurrency(args)
        else:
            if not (args.failure_json and args.recovery_json and args.concurrency_json):
                raise ValueError("combine needs --failure-json --recovery-json --concurrency-json")
            result = _combine(args)
        _write(args.out, result)
        return 0 if args.phase != "combine" or result.get("ok") else 1
    except (OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
