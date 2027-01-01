#!/usr/bin/env python3
"""Operator preflight for the red-team bridge and local test stack.

Run with the project's venv Python:
    redteam\\.venv\\Scripts\\python.exe redteam\\preflight.py

Every failed check prints the command/reason and a concrete fix.  The script
never prints the bridge token or ARTEX passwords.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def add(checks: list[dict[str, Any]], name: str, status: str, detail: str, fix: str = "") -> None:
    checks.append({"name": name, "status": status, "detail": detail, "fix": fix})


def run_cmd(args: list[str], timeout: int = 20) -> tuple[int, str, str]:
    try:
        cp = subprocess.run(
            args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
        )
        return cp.returncode, (cp.stdout or "").strip(), (cp.stderr or "").strip()
    except FileNotFoundError as exc:
        return 127, "", str(exc)
    except subprocess.TimeoutExpired as exc:
        return 124, "", f"timed out after {timeout}s: {exc}"
    except OSError as exc:
        return 126, "", f"{type(exc).__name__}: {exc}"


def _tail(text: str, limit: int = 260) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else "..." + text[-limit:]


def find_executable(explicit: str, candidates: list[str]) -> str:
    values = [explicit] if explicit else []
    values.extend(candidates)
    for value in values:
        if not value:
            continue
        p = Path(value)
        if p.is_file():
            return str(p)
        found = shutil.which(value)
        if found:
            return found
    return ""


def http_json(url: str, token: str = "", timeout: int = 5) -> tuple[int, Any, str]:
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw), ""
            except json.JSONDecodeError:
                return resp.status, None, "response is not JSON"
    except urllib.error.HTTPError as exc:
        return exc.code, None, f"HTTP {exc.code}"
    except Exception as exc:
        return 0, None, f"{type(exc).__name__}: {exc}"


def _venv_python(root: Path) -> Path:
    win = root / "redteam" / ".venv" / "Scripts" / "python.exe"
    if win.exists():
        return win
    return root / "redteam" / ".venv" / "bin" / "python"


def preflight(args: argparse.Namespace) -> list[dict[str, Any]]:
    root = Path(args.project_root).resolve()
    checks: list[dict[str, Any]] = []
    redteam = root / "redteam"

    # 1. Python/venv
    expected_python = _venv_python(root)
    if expected_python.exists():
        try:
            same = Path(sys.executable).resolve() == expected_python.resolve()
        except OSError:
            same = False
        if same:
            add(checks, "venv", "pass", f"running from {expected_python}")
        else:
            add(
                checks, "venv", "fail", f"interpreter is {sys.executable}, expected {expected_python}",
                f"run: & '{expected_python}' redteam\\preflight.py",
            )
    else:
        add(checks, "venv", "fail", f"venv Python not found: {expected_python}",
            "create/recreate redteam\\.venv and install redteam/vulnkb/requirements.txt + PyYAML")
    yaml_spec = importlib.util.find_spec("yaml")
    if yaml_spec:
        try:
            import yaml  # type: ignore
            add(checks, "pyyaml", "pass", f"PyYAML {getattr(yaml, '__version__', 'unknown')}")
        except Exception as exc:
            add(checks, "pyyaml", "fail", f"PyYAML import failed: {exc}", "pip install PyYAML==6.0.5")
    else:
        add(checks, "pyyaml", "fail", "PyYAML is not installed", "pip install PyYAML==6.0.5")

    # 2. Docker + worker image
    local_app = os.environ.get("LOCALAPPDATA") or ""
    docker = find_executable("", [
        shutil.which("docker") or "",
        os.path.join(local_app, "Programs", "DockerDesktop", "resources", "bin", "docker.exe") if local_app else "",
        r"C:\Program Files\Docker\Docker\resources\bin\docker.exe",
        "/usr/bin/docker",
    ])
    if not docker:
        add(checks, "docker", "fail", "docker CLI not found",
            "start Docker Desktop and add its resources\\bin to PATH")
    else:
        rc, out, err = run_cmd([docker, "version", "--format", "{{.Server.Version}}"], timeout=20)
        if rc == 0 and out:
            add(checks, "docker", "pass", f"server {out.splitlines()[0].strip()}")
        else:
            fix = "start Docker Desktop; if npipe permission denied, run as admin: icacls redteam\\.venv /setintegritylevel Medium /T /C"
            add(checks, "docker", "fail", _tail(err or out or f"exit {rc}"), fix)
        rc, out, err = run_cmd(
            [docker, "image", "inspect", args.image, "--format", "{{.Id}}"], timeout=20
        )
        if rc == 0 and out:
            add(checks, "worker_image", "pass", f"{args.image} {out.splitlines()[0].strip()[:19]}")
        else:
            add(checks, "worker_image", "fail", _tail(err or out or f"exit {rc}"),
        f"docker load -i <artex-worker-intranet-0.7.3.tar> or build {args.image}")

    # 3. Nmap
    nmap = find_executable(args.nmap_exe, [
        shutil.which("nmap") or "",
        r"C:\Program Files (x86)\Nmap\nmap.exe",
        r"C:\Program Files\Nmap\nmap.exe",
        "/usr/bin/nmap",
    ])
    if not nmap:
        add(checks, "nmap", "fail", "nmap executable not found", "install Nmap or pass --nmap-exe <path>")
    else:
        rc, out, err = run_cmd([nmap, "--version"], timeout=15)
        if rc == 0:
            add(checks, "nmap", "pass", f"{nmap} | {out.splitlines()[0] if out else ''}")
        else:
            add(checks, "nmap", "fail", _tail(err or out or f"exit {rc}"), "verify Nmap installation")

    # 4. VulnKB + manifest
    db = redteam / "vulnkb" / "data" / "vulnkb.sqlite"
    manifest_path = db.parent / "manifest.json"
    if not db.is_file():
        add(checks, "vulnkb_db", "fail", f"missing {db}",
            "import NVD/ExploitDB/Nuclei templates with the redteam/vulnkb scripts")
    else:
        add(checks, "vulnkb_db", "pass", f"{db.stat().st_size / (1024**3):.2f} GiB")
        if not manifest_path.is_file():
            add(checks, "vulnkb_manifest", "fail", f"missing {manifest_path}",
                "& 'redteam\\.venv\\Scripts\\python.exe' redteam\\vulnkb\\build_manifest.py")
        else:
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                counts = manifest.get("counts") or {}
                size_ok = manifest.get("db_bytes") in (None, db.stat().st_size)
                hash_ok = True
                if args.verify_hash and manifest.get("db_sha256"):
                    from hashlib import sha256
                    digest = sha256()
                    with db.open("rb") as fh:
                        while True:
                            chunk = fh.read(1024 * 1024)
                            if not chunk:
                                break
                            digest.update(chunk)
                    hash_ok = digest.hexdigest() == manifest.get("db_sha256")
                if not size_ok or not hash_ok:
                    add(checks, "vulnkb_manifest", "fail",
                        f"manifest/db mismatch (size_ok={size_ok}, hash_ok={hash_ok})",
                        "& 'redteam\\.venv\\Scripts\\python.exe' redteam\\vulnkb\\build_manifest.py")
                else:
                    add(checks, "vulnkb_manifest", "pass",
                        f"imported_at={manifest.get('imported_at','')} counts={counts} sha256={str(manifest.get('db_sha256',''))[:12]}...")
            except Exception as exc:
                add(checks, "vulnkb_manifest", "fail", f"cannot read manifest: {exc}",
                    "& 'redteam\\.venv\\Scripts\\python.exe' redteam\\vulnkb\\build_manifest.py")

    # 5. Token and bridge
    token_path = redteam / "bridge" / "state" / "bridge-token.txt"
    token = ""
    if not token_path.is_file():
        add(checks, "bridge_token", "fail", f"missing {token_path}",
            "start bridge once; it creates the token file (do not paste the token into prompts)")
    else:
        token = token_path.read_text(encoding="utf-8", errors="replace").strip()
        if len(token) < 24:
            add(checks, "bridge_token", "fail", f"token is only {len(token)} chars", "regenerate a 32-byte random token")
        else:
            add(checks, "bridge_token", "pass", f"present ({len(token)} chars; value not printed)")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1.0)
    try:
        listening = sock.connect_ex((args.bridge_host, args.bridge_port)) == 0
    finally:
        sock.close()
    if not listening:
        add(checks, "bridge", "warn", f"not listening on {args.bridge_host}:{args.bridge_port}",
            "start redteam\\bridge\\start-bridge.ps1; for a Docker panel use -ExposeToDocker explicitly")
    elif not token:
        add(checks, "bridge", "fail", "port is listening but no token file is available", "check bridge token file")
    else:
        status, data, err = http_json(
            f"http://{args.bridge_host}:{args.bridge_port}/health", token=token, timeout=5
        )
        if status == 200 and isinstance(data, dict):
            if data.get("audit_ok") is False:
                add(checks, "bridge", "fail", f"audit not writable: {data.get('last_audit_error','')}",
                    "fix redteam/bridge/state/audit.jsonl permissions")
            else:
                vk = data.get("vulnkb") or {}
                detail = (
                    f"version={data.get('bridge_version')} git={data.get('git_commit')} "
                    f"tools={data.get('tools')} disruptive={data.get('disruptive_enabled')} "
                    f"manifest={vk.get('manifest_present')}"
                )
                add(checks, "bridge", "pass", detail)
            if not (data.get("vulnkb") or {}).get("manifest_present"):
                add(checks, "bridge_manifest", "warn", "bridge health reports no VulnKB manifest",
                    "run redteam\\vulnkb\\build_manifest.py")
        elif status == 401:
            add(checks, "bridge", "fail", "health returned HTTP 401", "bridge token file does not match the running bridge")
        else:
            add(checks, "bridge", "fail", f"health check failed: {err}", "check bridge log and /health")

    # 6. Optional panel
    if args.skip_panel:
        add(checks, "panel", "pass", "skipped (--skip-panel)")
    else:
        panel_health_url = args.panel_url.rstrip("/") + "/api/health"
        status, data, err = http_json(panel_health_url, timeout=5)
        if status == 200 and isinstance(data, dict):
            add(checks, "panel", "pass", f"{panel_health_url} reachable (ok={data.get('ok')})")
        else:
            add(checks, "panel", "warn", f"{args.panel_url} not reachable: {err}",
                "start the test panel or pass --skip-panel if this host has no panel")

    return checks


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, default=ROOT)
    parser.add_argument("--bridge-host", default="127.0.0.1")
    parser.add_argument("--bridge-port", type=int, default=8791)
    parser.add_argument("--panel-url", default="http://127.0.0.1:18787")
    parser.add_argument("--image", default="artex-worker-intranet:0.7.3")
    parser.add_argument("--nmap-exe", default="")
    parser.add_argument("--skip-panel", action="store_true")
    parser.add_argument("--verify-hash", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    checks = preflight(args)
    fails = [c for c in checks if c["status"] == "fail"]
    warns = [c for c in checks if c["status"] == "warn"]
    if args.json:
        print(json.dumps({"checks": checks, "fails": len(fails), "warnings": len(warns)}, ensure_ascii=False, indent=2))
    else:
        for c in checks:
            print(f"[{c['status'].upper():4}] {c['name']}: {c['detail']}")
            if c["status"] in {"fail", "warn"} and c["fix"]:
                print(f"       fix: {c['fix']}")
        print(f"\nsummary: {len(checks) - len(fails) - len(warns)} passed, {len(warns)} warnings, {len(fails)} failed")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
