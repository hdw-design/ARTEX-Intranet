#!/usr/bin/env python3
"""Run two independent R01-R03 rounds through the live MCP bridge.

This is the real-target companion to run_acceptance.py.  It only calls the
bridge tools already in scope; it prints no bridge token and stores no raw
transcript.  The output is used for R10 consistency comparison.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REDTEAM_ROOT = Path(__file__).resolve().parents[1]
ROOT = REDTEAM_ROOT.parent


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class McpClient:
    def __init__(self, url: str, token: str) -> None:
        self.url = url
        self.token = token
        self._id = 0

    def _rpc(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._id += 1
        payload = {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or {}}
        req = urllib.request.Request(
            self.url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + self.token,
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=120) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        response = self._rpc("tools/call", {"name": name, "arguments": arguments})
        result = response.get("result") or {}
        text = ((result.get("content") or [{}])[0]).get("text") or "{}"
        data = json.loads(text)
        if result.get("isError"):
            raise RuntimeError(f"{name}: {data}")
        return data


def one_scan(client: McpClient, host: str) -> dict[str, Any]:
    nmap = client.call("redteam_nmap_scan", {"targets": [host], "profile": "service"})
    scan_id = nmap["scan_id"]
    matched = client.call("redteam_match_assets", {"scan_id": scan_id})
    planned = client.call("redteam_plan_nuclei", {"scan_id": scan_id})
    run_id = None
    run_summary: dict[str, Any] = {}
    hits: list[dict[str, Any]] = []
    evidence = []
    if planned.get("batch_count", 0) > 0:
        run_summary = client.call("redteam_run_nuclei", {"scan_id": scan_id})
        run_id = run_summary.get("run_id")
        if run_summary.get("status") == "skipped_no_templates":
            run_id = None
        if run_id:
            ev = client.call("redteam_get_evidence", {"scan_id": scan_id})
            evidence = ev.get("evidence") or []
            for item in evidence:
                hits.append({
                    "template_id": item.get("template_id"),
                    "severity": item.get("severity"),
                    "status": item.get("status"),
                    "request_sha256": item.get("request_sha256"),
                    "response_sha256": item.get("response_sha256"),
                    "evidence_ref": item.get("evidence_ref"),
                })
    synced = client.call("redteam_campaign_sync", {"scan_id": scan_id})
    status = client.call("redteam_campaign_status", {"scan_id": scan_id})
    return {
        "host": host,
        "scan_id": scan_id,
        "nmap": {
            "status": nmap.get("status"),
            "summary": nmap.get("summary") or {},
            "open_ports": nmap.get("services_open"),
        },
        "match": matched.get("summary") or {},
        "plan": {
            "batches": planned.get("batch_count"),
            "summary": planned.get("summary") or {},
        },
        "run": {
            "run_id": run_id,
            "status": run_summary.get("status") or ("skipped_no_templates" if not run_summary else None),
            "total_results": run_summary.get("total_results"),
            "hits": hits,
        },
        "campaign": {
            "action": synced.get("action"),
            "summary": synced.get("summary") or {},
            "coverage_gaps": synced.get("coverage_gaps") or [],
            "host_statuses": {h.get("ip"): h.get("status") for h in synced.get("hosts") or []},
        },
        "evidence_hashes": [
            {
                "evidence_ref": item.get("evidence_ref"),
                "request_sha256": item.get("request_sha256"),
                "response_sha256": item.get("response_sha256"),
            }
            for item in evidence
        ],
    }


def compare_rounds(rounds: list[dict[str, Any]], expectations: dict[str, Any]) -> dict[str, Any]:
    if len(rounds) < 2:
        return {"consistent": False, "reason": "fewer than two rounds"}
    by_round: list[dict[str, dict[str, Any]]] = []
    for round_data in rounds:
        by_round.append({str(scan.get("host")): scan for scan in round_data.get("scans") or []})
    checks = []
    for case_id in ("R01", "R02", "R03"):
        host = str((expectations.get(case_id) or {}).get("host") or "")
        exp = expectations.get(case_id) or {}
        if not host or host not in by_round[0] or host not in by_round[1]:
            checks.append({"case": case_id, "host": host, "consistent": False, "reason": "host missing"})
            continue
        a, b = by_round[0][host], by_round[1][host]
        fields = {
            "nmap_status": [a["nmap"].get("status"), b["nmap"].get("status")],
            "open_ports": [a["nmap"].get("open_ports"), b["nmap"].get("open_ports")],
            "candidates": [a["match"].get("candidates"), b["match"].get("candidates")],
            "unique_cves": [a["match"].get("unique_cves"), b["match"].get("unique_cves")],
            "plan_batches": [a["plan"].get("batches"), b["plan"].get("batches")],
            "plan_templates": [
                (a["plan"].get("summary") or {}).get("selected_templates"),
                (b["plan"].get("summary") or {}).get("selected_templates"),
            ],
            "hits": [len(a["run"].get("hits") or []), len(b["run"].get("hits") or [])],
            "hit_hashes": [
                sorted((h.get("request_sha256"), h.get("response_sha256")) for h in (a["run"].get("hits") or [])),
                sorted((h.get("request_sha256"), h.get("response_sha256")) for h in (b["run"].get("hits") or [])),
            ],
            "coverage_gaps": [
                sorted(g.get("reason") for g in (a["campaign"].get("coverage_gaps") or [])),
                sorted(g.get("reason") for g in (b["campaign"].get("coverage_gaps") or [])),
            ],
        }
        def _actual(scan: dict[str, Any]) -> dict[str, Any]:
            reasons = sorted(str(g.get("reason")) for g in (scan["campaign"].get("coverage_gaps") or []))
            actual = {
                "open_ports": scan["nmap"].get("open_ports"),
                "candidates": scan["match"].get("candidates"),
                "unique_cves": scan["match"].get("unique_cves"),
                "nmap_status": scan["nmap"].get("status"),
                "plan_batches": scan["plan"].get("batches"),
                "plan_templates": (scan["plan"].get("summary") or {}).get("selected_templates"),
                "hits": len(scan["run"].get("hits") or []),
                "coverage_gap": reasons[0] if reasons else "",
            }
            return actual

        actual_a = _actual(a)
        actual_b = _actual(b)
        wanted = {key: value for key, value in exp.items() if key != "host"}
        expected_ok_a = all(actual_a.get(key) == value for key, value in wanted.items())
        expected_ok_b = all(actual_b.get(key) == value for key, value in wanted.items())
        mismatch = {key: values for key, values in fields.items() if values[0] != values[1]}
        checks.append({
            "case": case_id, "host": host,
            "consistent": not mismatch and expected_ok_a and expected_ok_b,
            "values": fields,
            "mismatch": mismatch,
            "expected": wanted,
            "actual": {"round1": actual_a, "round2": actual_b},
            "expected_ok": {"round1": expected_ok_a, "round2": expected_ok_b},
        })
    return {"consistent": all(c["consistent"] for c in checks), "checks": checks}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engagement-id", default="eng-lab-20261231")
    parser.add_argument("--bridge-url", default="http://127.0.0.1:8791/mcp")
    parser.add_argument("--token-file", type=Path, default=REDTEAM_ROOT / "bridge" / "state" / "bridge-token.txt")
    parser.add_argument("--expectations", type=Path, default=REDTEAM_ROOT / "acceptance" / "lab-expectations.json")
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        token = args.token_file.read_text(encoding="utf-8").strip()
        if not token:
            raise ValueError("bridge token file is empty")
        expectations = json.loads(args.expectations.read_text(encoding="utf-8"))
        hosts = [str((expectations.get(cid) or {}).get("host") or "") for cid in ("R01", "R02", "R03")]
        client = McpClient(args.bridge_url, token)
        rounds: list[dict[str, Any]] = []
        for number in range(1, args.rounds + 1):
            round_scans = []
            for host in hosts:
                if host:
                    round_scans.append(one_scan(client, host))
            rounds.append({"round": number, "scans": round_scans})
            print(f"round {number} done: " + ", ".join(
                f"{s['host']} status={s['nmap'].get('status')} hits={len(s['run'].get('hits') or [])}"
                for s in round_scans
            ), flush=True)
        comparison = compare_rounds(rounds, expectations)
        output = args.output or (
            REDTEAM_ROOT / "engagements" / args.engagement_id / "acceptance" /
            f"live-two-rounds-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}.json"
        )
        output.parent.mkdir(parents=True, exist_ok=True)
        result = {
            "schema_version": 1,
            "engagement_id": args.engagement_id,
            "generated_at": utc_now(),
            "rounds": rounds,
            "comparison": comparison,
        }
        output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({
            "ok": True,
            "rounds": len(rounds),
            "consistent": comparison.get("consistent"),
            "checks": [
                {"case": c["case"], "consistent": c["consistent"], "mismatch": c.get("mismatch")}
                for c in comparison.get("checks") or []
            ],
            "output": str(output),
        }, ensure_ascii=False, indent=2))
        return 0 if comparison.get("consistent") else 1
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
