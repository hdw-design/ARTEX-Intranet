#!/usr/bin/env python3
"""Create and start an operator engagement for the red-team bridge.

Commands:
    start_engagement.py init  --engagement-id ... --scope ... [--target ip=role ...]
    start_engagement.py start --engagement-id ...
    start_engagement.py status --engagement-id ...

The engagement file never contains passwords or bridge tokens.  `start`
runs the preflight, starts the bridge with the engagement's scope/tiers if it
is not already running, and refuses to reuse a bridge whose policy differs.
"""
from __future__ import annotations

import argparse
import getpass
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REDTEAM_ROOT = Path(__file__).resolve().parents[1]
ROOT = REDTEAM_ROOT.parent
ENGAGEMENTS = REDTEAM_ROOT / "engagements"
TOKEN_PATH = REDTEAM_ROOT / "bridge" / "state" / "bridge-token.txt"
ENGAGEMENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,79}$")
SCAN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")
KNOWN_TIERS = {"safe-auto", "needs-approval", "exploit-approved"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _split_values(values: list[str] | None) -> list[str]:
    items: list[str] = []
    for value in values or []:
        for part in re.split(r"[,\s]+", str(value).strip()):
            if part and part not in items:
                items.append(part)
    return items


def _parse_tiers(values: list[str] | None) -> list[str]:
    tiers = _split_values(values) or ["safe-auto"]
    unknown = set(tiers) - KNOWN_TIERS
    if unknown:
        raise ValueError(f"unknown allowed tiers: {sorted(unknown)}")
    if "safe-auto" not in tiers:
        raise ValueError("allowed_tiers must include safe-auto")
    return sorted(tiers)


def _parse_scopes(values: list[str] | None) -> list[str]:
    scopes: list[str] = []
    for raw in _split_values(values):
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            raise ValueError(f"invalid scope {raw!r}: {exc}") from exc
        text = str(net)
        if text not in scopes:
            scopes.append(text)
    if not scopes:
        raise ValueError("at least one --scope is required")
    return scopes


def _parse_targets(values: list[str] | None, scopes: list[str]) -> list[dict[str, str]]:
    networks = [ipaddress.ip_network(scope, strict=False) for scope in scopes]
    targets: list[dict[str, str]] = []
    for raw in values or []:
        text = str(raw).strip()
        if not text:
            continue
        if "=" in text:
            ip_text, role = text.split("=", 1)
        elif ":" in text:
            ip_text, role = text.split(":", 1)
        else:
            ip_text, role = text, ""
        try:
            ip = ipaddress.ip_address(ip_text.strip())
        except ValueError as exc:
            raise ValueError(f"invalid target {ip_text!r}: {exc}") from exc
        if not any(ip.version == net.version and ip in net for net in networks):
            raise ValueError(f"target {ip} is outside the engagement scope")
        targets.append({"ip": str(ip), "role": role.strip()[:120]})
    if not targets:
        for scope in networks:
            if scope.prefixlen == scope.max_prefixlen:
                targets.append({"ip": str(scope.network_address), "role": ""})
    # De-duplicate while preserving order.
    unique: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in targets:
        if item["ip"] in seen:
            continue
        seen.add(item["ip"])
        unique.append(item)
    return unique


def validate_engagement(data: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ValueError("engagement must be a JSON object")
    engagement_id = str(data.get("engagement_id") or "").strip()
    if not ENGAGEMENT_ID_RE.fullmatch(engagement_id):
        raise ValueError("invalid engagement_id")
    scopes = _parse_scopes(data.get("scope_cidrs"))
    tiers = _parse_tiers(data.get("allowed_tiers"))
    targets = _parse_targets(
        [f"{t.get('ip')}={t.get('role','')}" if isinstance(t, dict) else str(t) for t in (data.get("targets") or [])],
        scopes,
    )
    bridge_port = int(data.get("bridge_port") or 8791)
    if not 1 <= bridge_port <= 65535:
        raise ValueError("bridge_port must be between 1 and 65535")
    allow_disruptive = bool(data.get("allow_disruptive"))
    expose_to_docker = bool(data.get("expose_to_docker"))
    if allow_disruptive and not isinstance(data.get("allow_disruptive"), bool):
        raise ValueError("allow_disruptive must be a JSON boolean")
    if expose_to_docker and not isinstance(data.get("expose_to_docker"), bool):
        raise ValueError("expose_to_docker must be a JSON boolean")
    scan_ids = [str(item).strip() for item in (data.get("scan_ids") or []) if str(item).strip()]
    for scan_id in scan_ids:
        if not SCAN_ID_RE.fullmatch(scan_id):
            raise ValueError(f"invalid scan_id in engagement: {scan_id!r}")
    return {
        "schema_version": 1,
        "engagement_id": engagement_id,
        "operator": str(data.get("operator") or "operator")[:120],
        "created_at": str(data.get("created_at") or utc_now()),
        "scope_cidrs": scopes,
        "allowed_tiers": tiers,
        "allow_disruptive": allow_disruptive,
        "expose_to_docker": expose_to_docker,
        "targets": targets,
        "llm_profile_id": data.get("llm_profile_id"),
        "task_timeout_seconds": data.get("task_timeout_seconds", 1800),
        "artex_url": str(data.get("artex_url") or "http://127.0.0.1:18787").rstrip("/"),
        "bridge_host": str(data.get("bridge_host") or "127.0.0.1"),
        "bridge_port": bridge_port,
        "scan_ids": scan_ids,
        "notes": str(data.get("notes") or "")[:2000],
    }


def engagement_dir(engagement_id: str) -> Path:
    if not ENGAGEMENT_ID_RE.fullmatch(engagement_id):
        raise ValueError("invalid engagement_id")
    return ENGAGEMENTS / engagement_id


def engagement_path(engagement_id: str) -> Path:
    return engagement_dir(engagement_id) / "engagement.json"


def load_engagement(engagement_id: str) -> dict[str, Any]:
    path = engagement_path(engagement_id)
    if not path.is_file():
        raise FileNotFoundError(f"engagement not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    return validate_engagement(data)


def create_engagement(args: argparse.Namespace) -> dict[str, Any]:
    engagement_id = str(args.engagement_id).strip()
    scopes = _parse_scopes(args.scope)
    tiers = _parse_tiers(args.tiers)
    targets = _parse_targets(args.target, scopes)
    data = validate_engagement(
        {
            "engagement_id": engagement_id,
            "operator": args.operator or getpass.getuser(),
            "scope_cidrs": scopes,
            "allowed_tiers": tiers,
            "allow_disruptive": bool(args.allow_disruptive),
            "expose_to_docker": bool(args.expose_to_docker),
            "targets": targets,
            "llm_profile_id": args.llm_profile_id,
            "task_timeout_seconds": args.task_timeout_seconds,
            "artex_url": args.artex_url,
            "bridge_port": args.bridge_port,
            "notes": args.notes,
        }
    )
    directory = engagement_dir(engagement_id)
    path = directory / "engagement.json"
    if path.exists() and not args.force:
        raise FileExistsError(f"engagement already exists: {path} (use --force to overwrite)")
    directory.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"ok": True, "engagement": data, "engagement_file": str(path), "engagements_dir": str(directory)}


def _read_token() -> str:
    if not TOKEN_PATH.is_file():
        return ""
    return TOKEN_PATH.read_text(encoding="utf-8", errors="replace").strip()


def _health(port: int, host: str = "127.0.0.1", token: str = "") -> tuple[int, dict[str, Any] | None, str]:
    req = urllib.request.Request(
        f"http://{host}:{port}/health",
        headers={"Authorization": f"Bearer {token}"} if token else {},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=4) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return resp.status, data if isinstance(data, dict) else None, ""
    except urllib.error.HTTPError as exc:
        return exc.code, None, f"HTTP {exc.code}"
    except Exception as exc:
        return 0, None, f"{type(exc).__name__}: {exc}"


def _port_open(port: int, host: str = "127.0.0.1") -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.8)
    try:
        return sock.connect_ex((host, port)) == 0
    finally:
        sock.close()


def _scope_key(values: list[str]) -> set[str]:
    return {str(ipaddress.ip_network(value, strict=False)) for value in values}


def bridge_policy_matches(health: dict[str, Any], engagement: dict[str, Any]) -> tuple[bool, str]:
    """Compare running bridge policy with the engagement policy."""
    try:
        running_scopes = _scope_key(list(health.get("allowed_scopes") or []))
        wanted_scopes = _scope_key(engagement["scope_cidrs"])
        if running_scopes != wanted_scopes:
            return False, f"scopes differ: bridge={sorted(running_scopes)} engagement={sorted(wanted_scopes)}"
        if sorted(health.get("allowed_tiers") or []) != sorted(engagement["allowed_tiers"]):
            return False, (
                f"tiers differ: bridge={sorted(health.get('allowed_tiers') or [])} "
                f"engagement={sorted(engagement['allowed_tiers'])}"
            )
        if bool(health.get("disruptive_enabled")) != bool(engagement["allow_disruptive"]):
            return False, (
                f"disruptive policy differs: bridge={health.get('disruptive_enabled')} "
                f"engagement={engagement['allow_disruptive']}"
            )
    except Exception as exc:
        return False, f"cannot compare bridge policy: {exc}"
    return True, "bridge policy matches"


def _run_preflight(engagement: dict[str, Any]) -> None:
    cmd = [
        sys.executable,
        str(REDTEAM_ROOT / "preflight.py"),
        "--panel-url", engagement["artex_url"],
        "--bridge-port", str(engagement["bridge_port"]),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
    if proc.stdout:
        print(proc.stdout.rstrip())
    if proc.stderr:
        print(proc.stderr.rstrip(), file=sys.stderr)
    if proc.returncode != 0:
        raise RuntimeError("preflight failed; fix the reported checks before starting the engagement")


def _tail(path: Path, limit: int = 2000) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    text = text.strip()
    return text if len(text) <= limit else "..." + text[-limit:]


def start_engagement(engagement: dict[str, Any], *, skip_preflight: bool = False, dry_run: bool = False) -> dict[str, Any]:
    directory = engagement_dir(engagement["engagement_id"])
    directory.mkdir(parents=True, exist_ok=True)
    port = int(engagement["bridge_port"])
    if not skip_preflight and not dry_run:
        _run_preflight(engagement)

    token = _read_token()
    health: dict[str, Any] | None = None
    if _port_open(port):
        status, health, err = _health(port, "127.0.0.1", token)
        if status != 200 or not health:
            raise RuntimeError(
                f"port {port} is already in use and did not answer /health with the bridge token ({err}); "
                "stop the other process first"
            )
        ok, why = bridge_policy_matches(health, engagement)
        if not ok:
            raise RuntimeError(
                f"a bridge is already running on port {port} with a different policy: {why}. "
                "Stop it first, then re-run start-engagement."
            )
        action = "reuse"
    else:
        ps = shutil.which("powershell.exe") or shutil.which("pwsh") or "powershell.exe"
        cmd = [
            ps, "-NoProfile", "-ExecutionPolicy", "Bypass",
            "-File", str(REDTEAM_ROOT / "bridge" / "start-bridge.ps1"),
            "-Scopes", ",".join(engagement["scope_cidrs"]),
            "-AllowedTiers", ",".join(engagement["allowed_tiers"]),
            "-Port", str(port),
        ]
        if engagement.get("expose_to_docker"):
            cmd.append("-ExposeToDocker")
        if engagement.get("allow_disruptive"):
            cmd.append("-AllowDisruptive")
        if dry_run:
            return {"ok": True, "dry_run": True, "command": cmd, "engagement_id": engagement["engagement_id"]}
        log_path = directory / "bridge.log"
        with log_path.open("ab") as log:
            kwargs: dict[str, Any] = {
                "cwd": str(ROOT),
                "stdout": log,
                "stderr": subprocess.STDOUT,
                "stdin": subprocess.DEVNULL,
            }
            if os.name == "nt":
                # DETACHED_PROCESS makes powershell.exe exit immediately in this
                # environment (no console/stdio); a new process group is enough
                # and keeps the bridge alive after this launcher exits.
                kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
            subprocess.Popen(cmd, **kwargs)
        deadline = time.time() + 25
        status = 0
        while time.time() < deadline:
            time.sleep(0.5)
            token = _read_token()
            if not token:
                continue
            status, health, _ = _health(port, "127.0.0.1", token)
            if status == 200 and health:
                break
        if not health or status != 200:
            raise RuntimeError(
                "bridge did not become healthy within 25s; see " + str(log_path) + "\n" + _tail(log_path)
            )
        ok, why = bridge_policy_matches(health, engagement)
        if not ok:
            raise RuntimeError(f"new bridge policy does not match engagement: {why}")
        action = "started"
    task_url = f"{engagement['artex_url']}/function/tasks/"
    return {
        "ok": True,
        "engagement_id": engagement["engagement_id"],
        "action": action,
        "bridge_health": {
            "version": health.get("bridge_version"),
            "git_commit": health.get("git_commit"),
            "tools": health.get("tools"),
            "disruptive_enabled": health.get("disruptive_enabled"),
        },
        "task_url": task_url,
        "report_command": (
            f"& '{REDTEAM_ROOT.parent / 'redteam' / '.venv' / 'Scripts' / 'python.exe'}' "
            f"redteam\\report\\build_engagement_report.py --engagement-id {engagement['engagement_id']}"
        ),
        "notes": "No token or password is printed. Create the ARTEX task from the panel; keep its scope equal to engagement scope_cidrs.",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init")
    p_init.add_argument("--engagement-id", required=True)
    p_init.add_argument("--scope", action="append", required=True, help="CIDR/address; may be repeated or comma-separated.")
    p_init.add_argument("--tiers", action="append", default=None, help="Allowed tiers (default safe-auto).")
    p_init.add_argument("--target", action="append", default=None, help="IP=role; may be repeated.")
    p_init.add_argument("--operator", default="")
    p_init.add_argument("--llm-profile-id", type=int, default=None)
    p_init.add_argument("--task-timeout-seconds", type=int, default=1800)
    p_init.add_argument("--artex-url", default="http://127.0.0.1:18787")
    p_init.add_argument("--bridge-port", type=int, default=8791)
    p_init.add_argument("--notes", default="")
    p_init.add_argument("--allow-disruptive", action="store_true")
    p_init.add_argument("--expose-to-docker", action="store_true")
    p_init.add_argument("--force", action="store_true")

    p_start = sub.add_parser("start")
    p_start.add_argument("--engagement-id", required=True)
    p_start.add_argument("--skip-preflight", action="store_true")
    p_start.add_argument("--dry-run", action="store_true")

    p_status = sub.add_parser("status")
    p_status.add_argument("--engagement-id", required=True)

    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            result = create_engagement(args)
        elif args.command == "start":
            engagement = load_engagement(args.engagement_id)
            result = start_engagement(engagement, skip_preflight=args.skip_preflight, dry_run=args.dry_run)
        else:
            engagement = load_engagement(args.engagement_id)
            port = int(engagement["bridge_port"])
            token = _read_token()
            running = _port_open(port)
            health = None
            match = False
            why = "bridge not listening"
            if running:
                status, health, err = _health(port, "127.0.0.1", token)
                if status == 200 and health:
                    match, why = bridge_policy_matches(health, engagement)
                else:
                    why = f"health failed: {err}"
            result = {
                "engagement": engagement,
                "bridge_running": running,
                "bridge_health": health,
                "policy_match": match,
                "policy_note": why,
                "engagement_file": str(engagement_path(args.engagement_id)),
            }
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
