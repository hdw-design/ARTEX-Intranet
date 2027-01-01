#!/usr/bin/env python3
"""Operator-run, allowlist-based capability artifact sync.

The Agent only requests capabilities. This tool is the deterministic supply
chain: it reads an operator-owned artifact manifest, downloads/copies only
manifest entries, verifies SHA-256, extracts safely into a versioned staging
directory, records provenance, and supports rollback.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

WORKSPACE = Path(__file__).resolve().parents[2]
CATALOG_DEFAULT = WORKSPACE / "redteam" / "capabilities" / "catalog.json"
MANIFEST_DEFAULT = WORKSPACE / "redteam" / "capabilities" / "artifacts.json"
STATE_DIR_DEFAULT = WORKSPACE / "redteam" / "capabilities" / "state"
INSTALLED_ROOT_DEFAULT = WORKSPACE / "redteam" / "capabilities" / "installed"
REQUESTS_DEFAULT = STATE_DIR_DEFAULT / "requests.jsonl"
STATE_FILE_DEFAULT = STATE_DIR_DEFAULT / "installed.json"
ALLOWED_FORMATS = {"zip", "tar.gz", "file"}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
MAX_ARTIFACT_BYTES = 2 * 1024 * 1024 * 1024


class SyncError(RuntimeError):
    pass


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _check_id(value: Any, what: str, pattern: re.Pattern[str] = ID_RE) -> str:
    text = str(value or "").strip()
    if not pattern.fullmatch(text):
        raise SyncError(f"invalid {what}: {value!r}")
    return text


def _load_json(path: Path, what: str) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise SyncError(f"{what} not found: {path}") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise SyncError(f"cannot parse {what}: {exc}") from exc
    if not isinstance(data, dict):
        raise SyncError(f"{what} must be a JSON object")
    return data


def load_catalog(path: Path) -> dict[str, dict[str, Any]]:
    data = _load_json(path, "capability catalog")
    items = data.get("capabilities")
    if not isinstance(items, list):
        raise SyncError("capability catalog must contain a capabilities list")
    return {str(item["id"]): item for item in items if isinstance(item, dict) and item.get("id")}


def load_manifest(path: Path) -> dict[str, dict[str, Any]]:
    data = _load_json(path, "artifact manifest")
    items = data.get("artifacts")
    if not isinstance(items, list):
        raise SyncError("artifact manifest must contain an artifacts list")
    out: dict[str, dict[str, Any]] = {}
    for entry in items:
        if not isinstance(entry, dict):
            raise SyncError("artifact manifest entry must be an object")
        artifact_id = _check_id(entry.get("id"), "artifact id")
        if artifact_id in out:
            raise SyncError(f"duplicate artifact id: {artifact_id}")
        version = _check_id(entry.get("version"), "artifact version", VERSION_RE)
        sha = str(entry.get("sha256") or "").strip().lower()
        if not SHA256_RE.fullmatch(sha):
            raise SyncError(f"artifact {artifact_id} must have a 64-hex sha256")
        fmt = str(entry.get("format") or "").strip().lower()
        if fmt not in ALLOWED_FORMATS:
            raise SyncError(f"artifact {artifact_id} has unsupported format {fmt!r}")
        source = entry.get("source")
        if not isinstance(source, dict):
            raise SyncError(f"artifact {artifact_id} is missing source")
        source_type = str(source.get("type") or "").strip().lower()
        if source_type == "url":
            url = str(source.get("url") or "").strip()
            if not url.startswith("https://"):
                raise SyncError(f"artifact {artifact_id} URL must be https://")
        elif source_type == "file":
            if not str(source.get("path") or "").strip():
                raise SyncError(f"artifact {artifact_id} file source is missing path")
        else:
            raise SyncError(f"artifact {artifact_id} source.type must be url or file")
        normalized = dict(entry)
        normalized.update({"id": artifact_id, "version": version, "sha256": sha, "format": fmt})
        out[artifact_id] = normalized
    return out


def load_state(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"schema_version": 1, "artifacts": {}}
    data = _load_json(path, "installed state")
    data.setdefault("schema_version", 1)
    data.setdefault("artifacts", {})
    if not isinstance(data["artifacts"], dict):
        raise SyncError("installed state artifacts must be an object")
    return data


def save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)


def _resolve_file_source(source: dict[str, Any], manifest_path: Path) -> Path:
    p = Path(str(source["path"]))
    if not p.is_absolute():
        p = manifest_path.parent / p
    p = p.resolve()
    if not p.is_file():
        raise SyncError(f"artifact source file not found: {p}")
    return p


def _download_url(url: str, dest: Path, timeout: int = 60) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "artex-capability-sync/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            length = resp.headers.get("Content-Length")
            if length and int(length) > MAX_ARTIFACT_BYTES:
                raise SyncError(f"artifact is too large: {length} bytes")
            total = 0
            with dest.open("wb") as out:
                while True:
                    chunk = resp.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_ARTIFACT_BYTES:
                        raise SyncError("artifact exceeds size limit")
                    out.write(chunk)
    except SyncError:
        raise
    except Exception as exc:
        raise SyncError(f"download failed: {exc}") from exc


def _safe_member_path(root: Path, name: str) -> Path:
    cleaned = name.replace("\\", "/")
    pure = Path(cleaned)
    if pure.is_absolute() or ".." in pure.parts or not cleaned:
        raise SyncError(f"unsafe archive path: {name!r}")
    dest = (root / pure).resolve()
    try:
        dest.relative_to(root.resolve())
    except ValueError as exc:
        raise SyncError(f"archive path escapes install root: {name!r}") from exc
    return dest


def _extract_zip(payload: Path, dest: Path) -> None:
    with zipfile.ZipFile(payload) as archive:
        infos = archive.infolist()
        for info in infos:
            target = _safe_member_path(dest, info.filename)
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                raise SyncError(f"symlink not allowed in archive: {info.filename!r}")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(info) as src, target.open("wb") as out:
                    shutil.copyfileobj(src, out)


def _extract_tar(payload: Path, dest: Path) -> None:
    with tarfile.open(payload, "r:gz") as archive:
        for member in archive.getmembers():
            target = _safe_member_path(dest, member.name)
            if member.issym() or member.islnk() or member.isdev():
                raise SyncError(f"special file not allowed in archive: {member.name!r}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                src = archive.extractfile(member)
                if src is None:
                    raise SyncError(f"cannot read archive member: {member.name!r}")
                with src, target.open("wb") as out:
                    shutil.copyfileobj(src, out)


def _fetch_payload(entry: dict[str, Any], manifest_path: Path, work_dir: Path) -> Path:
    source = entry["source"]
    fmt = entry["format"]
    if source["type"] == "file":
        src_path = _resolve_file_source(source, manifest_path)
        payload = work_dir / "payload"
        shutil.copy2(src_path, payload)
    else:
        payload = work_dir / "payload"
        _download_url(str(source["url"]), payload)
    actual = sha256_file(payload)
    if actual != entry["sha256"]:
        raise SyncError(f"sha256 mismatch for {entry['id']}: got {actual}, expected {entry['sha256']}")
    content = work_dir / "content"
    content.mkdir(parents=True, exist_ok=True)
    if fmt == "zip":
        _extract_zip(payload, content)
    elif fmt == "tar.gz":
        _extract_tar(payload, content)
    else:
        filename = str(entry.get("filename") or "payload.bin")
        target = _safe_member_path(content, filename)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(payload, target)
    return content


def fetch_artifact(
    artifact_id: str,
    manifest_path: Path = MANIFEST_DEFAULT,
    state_path: Path = STATE_FILE_DEFAULT,
    installed_root: Path = INSTALLED_ROOT_DEFAULT,
    force: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    manifest = load_manifest(manifest_path)
    artifact_id = _check_id(artifact_id, "artifact id")
    if artifact_id not in manifest:
        raise SyncError(f"artifact {artifact_id!r} is not in the operator allowlist manifest")
    entry = manifest[artifact_id]
    final_dir = (installed_root / artifact_id / entry["version"]).resolve()
    if final_dir.exists() and not force and not dry_run:
        raise SyncError(f"artifact {artifact_id} version {entry['version']} is already installed; use --force to replace")
    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "artifact_id": artifact_id,
            "version": entry["version"],
            "format": entry["format"],
            "sha256": entry["sha256"],
            "target": str(final_dir),
            "source_type": entry["source"]["type"],
        }
    installed_root.mkdir(parents=True, exist_ok=True)
    parent = final_dir.parent
    parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".staging-{artifact_id}-", dir=str(parent)))
    try:
        content = _fetch_payload(entry, manifest_path, staging)
        if final_dir.exists():
            shutil.rmtree(final_dir)
        content.rename(final_dir)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    state = load_state(state_path)
    artifacts = state["artifacts"]
    record = artifacts.get(artifact_id, {})
    history = list(record.get("history") or [])
    old_active = record.get("active")
    if old_active and old_active != entry["version"]:
        if not any(isinstance(item, dict) and item.get("version") == old_active for item in history) and old_active not in history:
            history.append(
                {
                    "version": old_active,
                    "path": record.get("path"),
                    "sha256": record.get("sha256"),
                }
            )
    state["artifacts"][artifact_id] = {
        "active": entry["version"],
        "path": str(final_dir),
        "sha256": entry["sha256"],
        "format": entry["format"],
        "source": entry["source"],
        "installed_at": utc_now(),
        "history": history,
    }
    save_state(state_path, state)
    return {
        "ok": True,
        "artifact_id": artifact_id,
        "version": entry["version"],
        "path": str(final_dir),
        "sha256": entry["sha256"],
        "active": entry["version"],
        "history": history,
    }


def rollback_artifact(
    artifact_id: str,
    state_path: Path = STATE_FILE_DEFAULT,
) -> dict[str, Any]:
    artifact_id = _check_id(artifact_id, "artifact id")
    state = load_state(state_path)
    record = state["artifacts"].get(artifact_id)
    if not record:
        raise SyncError(f"artifact {artifact_id!r} is not installed")
    history = list(record.get("history") or [])
    if not history:
        raise SyncError(f"artifact {artifact_id!r} has no previous version to roll back to")
    previous = history.pop()
    if isinstance(previous, dict):
        previous_version = previous.get("version")
        previous_path = previous.get("path") or record.get("path")
        previous_sha = previous.get("sha256") or record.get("sha256")
    else:
        previous_version, previous_path, previous_sha = previous, record.get("path"), record.get("sha256")
    state["artifacts"][artifact_id] = {
        **record,
        "active": previous_version,
        "path": previous_path,
        "sha256": previous_sha,
        "rolled_back_at": utc_now(),
        "history": history,
    }
    save_state(state_path, state)
    return {
        "ok": True,
        "artifact_id": artifact_id,
        "active": previous_version,
        "history": history,
    }


def read_requests(path: Path = REQUESTS_DEFAULT) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            out.append(item)
    return out


def plan_provisioning(
    catalog_path: Path = CATALOG_DEFAULT,
    manifest_path: Path = MANIFEST_DEFAULT,
    requests_path: Path = REQUESTS_DEFAULT,
    state_path: Path = STATE_FILE_DEFAULT,
) -> dict[str, Any]:
    catalog = load_catalog(catalog_path)
    manifest = load_manifest(manifest_path) if manifest_path.is_file() else {}
    state = load_state(state_path)
    latest: dict[str, dict[str, Any]] = {}
    for request in read_requests(requests_path):
        cid = request.get("capability_id")
        if isinstance(cid, str):
            latest[cid] = request
    plans: list[dict[str, Any]] = []
    for cid, request in latest.items():
        entry = catalog.get(cid, {})
        artifact_ids = list(entry.get("provision_artifacts") or [])
        artifacts = []
        ready = True
        for aid in artifact_ids:
            art = manifest.get(aid)
            installed = (state.get("artifacts") or {}).get(aid, {}).get("active")
            if not art:
                ready = False
            artifacts.append(
                {
                    "id": aid,
                    "in_manifest": bool(art),
                    "version": art.get("version") if art else None,
                    "installed_version": installed,
                    "sha256": art.get("sha256") if art else None,
                }
            )
        plans.append(
            {
                "capability_id": cid,
                "capability_status": entry.get("status", "unknown"),
                "request_id": request.get("request_id"),
                "target": request.get("target"),
                "reason": request.get("reason"),
                "artifacts": artifacts,
                "artifacts_ready": ready and bool(artifact_ids),
                "note": "Artifacts must be installed and a capability adapter registered before the Agent can use it.",
            }
        )
    return {"ok": True, "requests": plans, "count": len(plans)}


def status(manifest_path: Path = MANIFEST_DEFAULT, state_path: Path = STATE_FILE_DEFAULT) -> dict[str, Any]:
    state = load_state(state_path)
    manifest = load_manifest(manifest_path) if manifest_path.is_file() else {}
    artifacts = []
    for aid in sorted(set(manifest) | set((state.get("artifacts") or {}).keys())):
        installed = (state.get("artifacts") or {}).get(aid, {})
        art = manifest.get(aid, {})
        artifacts.append(
            {
                "id": aid,
                "manifest_version": art.get("version"),
                "installed_version": installed.get("active"),
                "path": installed.get("path"),
                "history": installed.get("history") or [],
            }
        )
    return {"ok": True, "artifacts": artifacts, "manifest_path": str(manifest_path), "state_path": str(state_path)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Operator-controlled ARTEX capability artifact sync")
    parser.add_argument("--manifest", type=Path, default=MANIFEST_DEFAULT)
    parser.add_argument("--state", type=Path, default=STATE_FILE_DEFAULT)
    parser.add_argument("--installed-root", type=Path, default=INSTALLED_ROOT_DEFAULT)
    parser.add_argument("--requests", type=Path, default=REQUESTS_DEFAULT)
    parser.add_argument("--catalog", type=Path, default=CATALOG_DEFAULT)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status")
    sub.add_parser("list")
    sub.add_parser("plan")
    p_fetch = sub.add_parser("fetch")
    p_fetch.add_argument("artifact_id")
    p_fetch.add_argument("--force", action="store_true")
    p_fetch.add_argument("--dry-run", action="store_true")
    p_rollback = sub.add_parser("rollback")
    p_rollback.add_argument("artifact_id")
    args = parser.parse_args(argv)
    try:
        if args.command == "status":
            result = status(args.manifest, args.state)
        elif args.command == "list":
            result = {"ok": True, "artifacts": [{"id": k, **{x: v.get(x) for x in ("version", "format", "sha256", "source")}} for k, v in load_manifest(args.manifest).items()]}
        elif args.command == "plan":
            result = plan_provisioning(args.catalog, args.manifest, args.requests, args.state)
        elif args.command == "fetch":
            result = fetch_artifact(args.artifact_id, args.manifest, args.state, args.installed_root, args.force, args.dry_run)
        elif args.command == "rollback":
            result = rollback_artifact(args.artifact_id, args.state)
        else:
            raise SyncError(f"unknown command: {args.command}")
    except SyncError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
