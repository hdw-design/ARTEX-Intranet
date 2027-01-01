#!/usr/bin/env python3
"""Host-side runner for the read-only AD worker.

Credentials come only from REDTEAM_AD_USERNAME / REDTEAM_AD_PASSWORD (or a
getpass prompt); the request goes to the container over stdin and is never
written into the workspace or printed.  The execution backend is the ARTEX
panel container because the host venv does not ship ldap3/impacket.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

REDTEAM_ROOT = Path(__file__).resolve().parents[1]
ROOT = REDTEAM_ROOT.parent
DEFAULT_CONTAINER = "artex-intranet-offense-test-artex-1"
IMAGE_REF_RE = re.compile(r"^[A-Za-z0-9_./:@-]+$")


def _docker() -> str:
    local_app = os.environ.get("LOCALAPPDATA") or ""
    candidates = [
        shutil.which("docker") or "",
        os.path.join(local_app, "Programs", "DockerDesktop", "resources", "bin", "docker.exe") if local_app else "",
        r"C:\Program Files\Docker\Docker\resources\bin\docker.exe",
        "/usr/bin/docker",
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return candidate
    raise FileNotFoundError("docker CLI not found; start Docker Desktop or set PATH")


def build_request(args: argparse.Namespace) -> dict[str, Any]:
    username = args.username or os.environ.get("REDTEAM_AD_USERNAME", "")
    password = os.environ.get("REDTEAM_AD_PASSWORD", "")
    if not username:
        raise ValueError("AD username is required: pass --username or set REDTEAM_AD_USERNAME")
    if not password:
        if sys.stdin.isatty():
            password = getpass.getpass("AD test account password (not echoed, not saved): ")
        else:
            raise ValueError("set REDTEAM_AD_PASSWORD (never put passwords on the command line)")
    domain = args.domain
    base_dn = args.base_dn or ",".join("DC=" + part for part in domain.split(".") if part)
    dc_ip = args.dc_ip or os.environ.get("REDTEAM_AD_DC_IP", "")
    return {
        "mode": args.mode,
        "domain": domain,
        "dc_ip": dc_ip,
        "base_dn": base_dn,
        "username": username,
        "password": password,
        "smb_target": args.smb_target or dc_ip,
        "share": args.share,
        "limit": args.limit,
    }


def _parse_worker_output(cp: subprocess.CompletedProcess[str], backend: str, target: str) -> dict[str, Any]:
    if not cp.stdout.strip():
        return {"ok": False, "error": f"{backend} worker produced no output: {(cp.stderr or '').strip()[:500]}"}
    try:
        result = json.loads(cp.stdout)
    except json.JSONDecodeError:
        return {
            "ok": False,
            "error": f"{backend} worker output was not JSON",
            "stderr": (cp.stderr or "")[:500],
        }
    if isinstance(result, dict):
        result.setdefault("worker_backend", backend)
        result.setdefault("worker_target", target)
    return result


def _run_image_request(request: dict[str, Any], image: str, timeout: int) -> dict[str, Any]:
    """Run the baked-in worker once in an unprivileged, read-only container."""
    if not IMAGE_REF_RE.fullmatch(image):
        return {"ok": False, "error": "invalid AD worker image reference"}
    docker = _docker()
    cp = subprocess.run(
        [
            docker, "run", "--rm", "-i",
            "--read-only",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
            "--env", "PYTHONDONTWRITEBYTECODE=1",
            "--env", "PYTHONUNBUFFERED=1",
            image,
        ],
        input=json.dumps(request, ensure_ascii=False),
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
    )
    return _parse_worker_output(cp, "image", image)


def run_request(
    request: dict[str, Any], *, container: str = "", timeout: int = 90, image: str = ""
) -> dict[str, Any]:
    """Run one already-validated AD worker request.

    A dedicated baked-in worker image takes precedence over the legacy
    test-panel container path (which still docker-cp's the script to /tmp).
    """
    image = (image or "").strip()
    if image:
        return _run_image_request(request, image, timeout)
    docker = _docker()
    worker = REDTEAM_ROOT / "ad" / "ad_readonly.py"
    container = container or os.environ.get("REDTEAM_AD_CONTAINER", DEFAULT_CONTAINER)
    remote = "/tmp/artex_ad_readonly.py"
    copy = subprocess.run(
        [docker, "cp", str(worker), f"{container}:{remote}"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
    )
    if copy.returncode != 0:
        return {"ok": False, "error": f"docker cp failed: {(copy.stderr or copy.stdout).strip()[:300]}"}
    try:
        cp = subprocess.run(
            [docker, "exec", "-i", container, "/usr/bin/python3", remote],
            input=json.dumps(request, ensure_ascii=False),
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
        )
    finally:
        subprocess.run(
            [docker, "exec", container, "rm", "-f", remote],
            capture_output=True, text=True, timeout=15,
        )
    return _parse_worker_output(cp, "container", container)


def run(args: argparse.Namespace) -> dict[str, Any]:
    request = build_request(args)
    image = args.worker_image or os.environ.get("REDTEAM_AD_WORKER_IMAGE", "")
    container = args.container or os.environ.get("REDTEAM_AD_CONTAINER", DEFAULT_CONTAINER)
    return run_request(request, container=container, image=image, timeout=args.timeout)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mode",
        choices=[
            "overview", "users", "groups", "kerberos-clues",
            "ldapdomaindump", "smb-shares", "smb-acl", "samr-enum", "all",
        ],
        default="overview",
    )
    parser.add_argument(
        "--dc-ip", default="",
        help="Target DC IP for LDAP modes; defaults to REDTEAM_AD_DC_IP when set.",
    )
    parser.add_argument("--domain", default=os.environ.get("REDTEAM_AD_DOMAIN", ""))
    parser.add_argument("--base-dn", default="")
    parser.add_argument("--username", default="")
    parser.add_argument("--smb-target", default="")
    parser.add_argument("--share", default="", help="Optional SMB share for read-only directory listing or ACL read.")
    parser.add_argument("--limit", type=int, default=200)
    parser.add_argument("--container", default="")
    parser.add_argument(
        "--worker-image", default="",
        help="Dedicated baked-in AD worker image; takes precedence over --container.",
    )
    parser.add_argument("--timeout", type=int, default=90)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        result = run(args)
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result.get("ok") else 1
    except Exception as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
