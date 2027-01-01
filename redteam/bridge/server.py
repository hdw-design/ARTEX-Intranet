#!/usr/bin/env python3
"""ARTEX red-team MCP bridge.

Exposes the M1-M4 red-team pipeline as narrowly scoped MCP tools so ARTEX's
own Planner/Worker can call them autonomously. This process is an operator-run
sidecar: it holds the token, enforces the operator's scope/risk policy, and
runs only the fixed wrappers in this repository. It does not accept arbitrary
commands, paths, executables, Docker images or Nmap/Nuclei arguments from the
model.

Application-level auth: ``Authorization: Bearer <REDTEAM_BRIDGE_TOKEN>`` on
every request. Transport: MCP Streamable HTTP (JSON response; stateless).
"""
from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Iterable

_CHAIN_DIR = Path(__file__).resolve().parent.parent / "chain"
if str(_CHAIN_DIR) not in sys.path:
    sys.path.insert(0, str(_CHAIN_DIR))
import attack_chain  # noqa: E402
_EVIDENCE_DIR = Path(__file__).resolve().parent.parent / "evidence"
if str(_EVIDENCE_DIR) not in sys.path:
    sys.path.insert(0, str(_EVIDENCE_DIR))
import evidence_registry  # noqa: E402
_AD_DIR = Path(__file__).resolve().parent.parent / "ad"
if str(_AD_DIR) not in sys.path:
    sys.path.insert(0, str(_AD_DIR))
import run_ad_readonly  # noqa: E402
_SCAN_NODE_DIR = Path(__file__).resolve().parent.parent / "scan-node"
if str(_SCAN_NODE_DIR) not in sys.path:
    sys.path.insert(0, str(_SCAN_NODE_DIR))
import windows_services  # noqa: E402

MAX_BODY_BYTES = 1_048_576
MAX_STDERR_CHARS = 1200
BRIDGE_VERSION = "1.0.0"
SCAN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")
PORT_SPEC_RE = re.compile(r"^[0-9,\-]+$")
KNOWN_TIERS = ("safe-auto", "needs-approval", "exploit-approved")
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CONFIDENCE_ORDER = {"high": 0, "medium": 1, "low": 2}
WRITE_TOOLS = frozenset({
    "redteam_nmap_scan",
    "redteam_match_assets",
    "redteam_plan_nuclei",
    "redteam_run_nuclei",
    "redteam_campaign_sync",
    "redteam_l2_isolate",
    "redteam_l2_restore",
    "redteam_request_capability",
    "redteam_record_capability",
    "redteam_register_evidence",
    "redteam_ad_readonly",
    "redteam_smb_readonly",
    "redteam_smb_security",
})
AUDIT_SECRET_KEY_PARTS = (
    "authorization", "cookie", "password", "passwd", "token", "secret", "api_key",
    "apikey", "credential", "transcript", "summary", "evidence_text",
)
DISRUPTIVE_TOOLS = frozenset({"redteam_l2_isolate", "redteam_l2_restore"})


class BridgeConfigError(RuntimeError):
    """Invalid operator configuration (fail closed at startup)."""


class BridgeError(RuntimeError):
    """A tool call could not be completed safely or successfully."""

    def __init__(self, message: str, code: str = "bridge_error") -> None:
        super().__init__(message)
        self.code = code


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _compact_ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")


def _tail(value: str | None, limit: int = MAX_STDERR_CHARS) -> str:
    if not value:
        return ""
    s = str(value).strip()
    return s if len(s) <= limit else "..." + s[-limit:]


def _redact_audit_value(value: Any) -> Any:
    """Mask values whose key names look like credentials; never log raw secrets."""
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            lowered = key_text.lower()
            if any(part in lowered for part in AUDIT_SECRET_KEY_PARTS):
                redacted[key_text] = "[REDACTED]"
            else:
                redacted[key_text] = _redact_audit_value(item)
        return redacted
    if isinstance(value, list):
        return [_redact_audit_value(item) for item in value]
    if isinstance(value, tuple):
        return [_redact_audit_value(item) for item in value]
    return value


def _scan_status(stats: dict[str, Any]) -> str:
    if int(stats.get("hosts_up") or 0) == 0:
        return "host_unreachable"
    if int(stats.get("services_open") or 0) == 0:
        return "no_open_ports"
    return "services_found"


def _git_commit(workspace: Path) -> str:
    override = (os.environ.get("REDTEAM_GIT_COMMIT") or "").strip()
    if override:
        return override
    try:
        cp = subprocess.run(
            ["git", "-c", "safe.directory=*", "-C", str(workspace), "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10,
        )
        if cp.returncode == 0 and cp.stdout.strip():
            return cp.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return "unknown"


def _docker_image_id(image: str) -> str:
    """Return the local image ID for provenance; empty when unavailable."""
    image = (image or "").strip()
    if not image:
        return ""
    docker = shutil.which("docker")
    if not docker:
        local_app = os.environ.get("LOCALAPPDATA") or ""
        for candidate in (
            os.path.join(local_app, "Programs", "DockerDesktop", "resources", "bin", "docker.exe") if local_app else "",
            r"C:\Program Files\Docker\Docker\resources\bin\docker.exe",
            "/usr/bin/docker",
        ):
            if Path(candidate).is_file():
                docker = candidate
                break
    if not docker:
        return ""
    try:
        cp = subprocess.run(
            [docker, "image", "inspect", image, "--format", "{{.Id}}"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=8,
        )
        if cp.returncode == 0:
            return cp.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return ""


def _split_values(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items = re.split(r"[,\s]+", value.strip()) if value.strip() else []
    elif isinstance(value, (list, tuple, set)):
        items = []
        for entry in value:
            if entry is None:
                continue
            items.extend(re.split(r"[,\s]+", str(entry).strip()))
    else:
        raise BridgeError("expected a string or list of strings", "invalid_argument")
    return [item for item in items if item]


def parse_allowed_scopes(value: Any) -> tuple[Any, ...]:
    raw_values = _split_values(value)
    if not raw_values:
        raise BridgeConfigError("REDTEAM_ALLOWED_SCOPES must list at least one IP/CIDR")
    scopes: list[Any] = []
    for raw in raw_values:
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            raise BridgeConfigError(f"invalid scope {raw!r}: {exc}") from exc
        if net not in scopes:
            scopes.append(net)
    return tuple(scopes)


def _expand_port_spec(text: str) -> set[int]:
    out: set[int] = set()
    for part in str(text).split(","):
        part = part.strip()
        if not part:
            raise ValueError("empty port entry")
        if "-" in part:
            pieces = part.split("-")
            if len(pieces) != 2 or not pieces[0].isdigit() or not pieces[1].isdigit():
                raise ValueError(f"invalid port range {part!r}")
            lo, hi = int(pieces[0]), int(pieces[1])
            if lo < 1 or hi > 65535 or lo > hi:
                raise ValueError(f"invalid port range {part!r}")
            out.update(range(lo, hi + 1))
        else:
            if not part.isdigit() or not 1 <= int(part) <= 65535:
                raise ValueError(f"invalid port {part!r}")
            out.add(int(part))
    return out


def parse_scope_ports(
    value: Any, allowed_scopes: tuple[Any, ...]
) -> tuple[tuple[Any, frozenset[int] | None], ...]:
    """Parse optional operator per-target port restrictions.

    REDTEAM_SCOPE_PORTS is a JSON object keyed by an IP/CIDR inside
    REDTEAM_ALLOWED_SCOPES. Each value is a numeric port spec ("53,88,389-445")
    or a list of port numbers; "all"/"*" means no restriction for that entry.
    Overlapping entries are additive (any matching entry allows a port); a host
    with no matching entry keeps the existing unrestricted behavior.
    """
    if value is None:
        return ()
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return ()
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise BridgeConfigError(f"REDTEAM_SCOPE_PORTS must be valid JSON: {exc}") from exc
    else:
        data = value
    if data is None:
        return ()
    if not isinstance(data, dict):
        raise BridgeConfigError("REDTEAM_SCOPE_PORTS must be a JSON object keyed by IP/CIDR")
    if not data:
        return ()
    entries: dict[str, tuple[Any, frozenset[int] | None]] = {}
    for raw_key, raw_ports in data.items():
        try:
            net = ipaddress.ip_network(str(raw_key).strip(), strict=False)
        except ValueError as exc:
            raise BridgeConfigError(f"invalid REDTEAM_SCOPE_PORTS scope {raw_key!r}: {exc}") from exc
        if not any(net.version == scope.version and net.subnet_of(scope) for scope in allowed_scopes):
            raise BridgeConfigError(
                f"REDTEAM_SCOPE_PORTS target {raw_key!r} is outside REDTEAM_ALLOWED_SCOPES"
            )
        if raw_ports is None or (
            isinstance(raw_ports, str) and raw_ports.strip().lower() in {"all", "*"}
        ):
            ports: frozenset[int] | None = None
        else:
            if isinstance(raw_ports, list):
                if not raw_ports or not all(
                    isinstance(item, int) and not isinstance(item, bool) for item in raw_ports
                ):
                    raise BridgeConfigError(
                        f"REDTEAM_SCOPE_PORTS value for {raw_key!r} must be a port spec string or a list of integers"
                    )
                spec = ",".join(str(item) for item in raw_ports)
            elif isinstance(raw_ports, str):
                spec = raw_ports.strip()
            else:
                raise BridgeConfigError(
                    f"REDTEAM_SCOPE_PORTS value for {raw_key!r} must be a port spec string or a list of integers"
                )
            try:
                port_set = _expand_port_spec(spec)
            except ValueError as exc:
                raise BridgeConfigError(
                    f"invalid ports for REDTEAM_SCOPE_PORTS {raw_key!r}: {exc}"
                ) from exc
            if not port_set:
                raise BridgeConfigError(f"empty port set for REDTEAM_SCOPE_PORTS {raw_key!r}")
            ports = frozenset(port_set)
        entries[str(net)] = (net, ports)
    return tuple(entries.values())


def allowed_ports_for_host(
    scope_ports: tuple[tuple[Any, frozenset[int] | None], ...], host: str
) -> frozenset[int] | None:
    """Return allowed ports for one host; None means no operator port restriction."""
    try:
        ip = ipaddress.ip_address(str(host).strip())
    except ValueError:
        return None
    matched = [ports for net, ports in scope_ports if ip.version == net.version and ip in net]
    if not matched or any(ports is None for ports in matched):
        return None
    union: set[int] = set()
    for ports in matched:
        if ports is not None:
            union.update(ports)
    return frozenset(union)


def expand_target_addresses(targets: list[str]) -> list[str]:
    """Expand already-validated IP/CIDR targets into individual address strings."""
    out: list[str] = []
    for raw in targets:
        net = ipaddress.ip_network(raw, strict=False)
        if net.prefixlen == net.max_prefixlen:
            out.append(str(net.network_address))
        else:
            out.extend(str(ip) for ip in net)
    return out


def parse_allowed_tiers(value: Any) -> frozenset[str]:
    raw_values = _split_values(value)
    if not raw_values:
        return frozenset({"safe-auto"})
    tiers = {item.lower() for item in raw_values}
    unknown = tiers - set(KNOWN_TIERS)
    if unknown:
        raise BridgeConfigError(f"unknown REDTEAM_ALLOWED_TIERS entries: {sorted(unknown)}")
    if "safe-auto" not in tiers:
        raise BridgeConfigError("REDTEAM_ALLOWED_TIERS must include safe-auto")
    return frozenset(tiers)


def normalize_mac(value: Any) -> str:
    text = str(value or "").strip().replace("-", ":").lower()
    if not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", text):
        raise BridgeConfigError(f"invalid MAC address: {value!r}")
    return text


def parse_l2_isolations(value: Any, allowed_scopes: tuple[Any, ...]) -> dict[str, dict[str, str]]:
    """Parse operator-owned target->gateway/interface mappings for bounded L2 isolation.

    The model never supplies gateway/interface/MAC. Only targets explicitly mapped
    here (and inside REDTEAM_ALLOWED_SCOPES) can be temporarily ARP-isolated.
    """
    raw = str(value or "").strip()
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise BridgeConfigError(f"REDTEAM_L2_ISOLATIONS must be valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise BridgeConfigError("REDTEAM_L2_ISOLATIONS must be a JSON object keyed by target IP")
    out: dict[str, dict[str, str]] = {}
    for raw_target, item in data.items():
        if not isinstance(item, dict):
            raise BridgeConfigError(f"L2 mapping for {raw_target!r} must be an object")
        try:
            ip = ipaddress.ip_address(str(raw_target).strip())
            gateway = ipaddress.ip_address(str(item.get("gateway", "")).strip())
        except ValueError as exc:
            raise BridgeConfigError(f"invalid L2 target/gateway: {exc}") from exc
        if gateway.version != ip.version:
            raise BridgeConfigError("L2 target and gateway must use the same IP version")
        if not any(ip.version == scope.version and ip in scope for scope in allowed_scopes):
            raise BridgeConfigError(f"L2 target {ip} is outside REDTEAM_ALLOWED_SCOPES")
        interface = str(item.get("interface", "")).strip()
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", interface):
            raise BridgeConfigError(f"invalid L2 interface for {ip}")
        host_mac = normalize_mac(item.get("host_mac"))
        parsed = {"gateway": str(gateway), "interface": interface, "host_mac": host_mac}
        if item.get("gateway_mac"):
            parsed["gateway_mac"] = normalize_mac(item.get("gateway_mac"))
        out[str(ip)] = parsed
    return out


def _env_int(env: dict[str, str], name: str, default: int, minimum: int, maximum: int) -> int:
    raw = env.get(name)
    if raw is None or raw == "":
        return default
    try:
        val = int(raw)
    except ValueError as exc:
        raise BridgeConfigError(f"{name} must be an integer") from exc
    if val < minimum or val > maximum:
        raise BridgeConfigError(f"{name} must be in [{minimum}, {maximum}]")
    return val


def _env_bool(env: dict[str, str], name: str, default: bool = False) -> bool:
    raw = env.get(name)
    if raw is None or raw == "":
        return default
    value = raw.strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    raise BridgeConfigError(f"{name} must be one of 0/1/true/false/yes/no/on/off")


def _load_smb_credentials(env: dict[str, str]) -> dict[str, dict[str, str]]:
    """Load an operator-only host -> local account map from a JSON file.

    The file is outside the model prompt and is never returned by a tool.  Only
    the host, username and password fields are accepted here.
    """
    raw_path = (env.get("REDTEAM_SMB_CREDENTIALS_FILE") or "").strip()
    if not raw_path:
        return {}
    path = Path(raw_path).expanduser()
    if not path.is_file():
        raise BridgeConfigError(f"REDTEAM_SMB_CREDENTIALS_FILE not found: {path}")
    try:
        # PowerShell's UTF-8 output commonly includes a BOM; accept it without
        # weakening JSON validation.
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BridgeConfigError(f"cannot read REDTEAM_SMB_CREDENTIALS_FILE: {exc}") from exc
    if not isinstance(data, dict):
        raise BridgeConfigError("REDTEAM_SMB_CREDENTIALS_FILE must contain a JSON object keyed by host")
    out: dict[str, dict[str, str]] = {}
    for raw_host, item in data.items():
        host = str(raw_host).strip()
        if not host or not isinstance(item, dict):
            raise BridgeConfigError(f"invalid SMB credential entry for host {raw_host!r}")
        username = str(item.get("username") or "").strip()
        password = item.get("password")
        if not username or not isinstance(password, str) or not password:
            raise BridgeConfigError(
                f"SMB credential entry for {host} needs non-empty username and password"
            )
        out[host] = {"username": username, "password": password}
    return out


@dataclass
class BridgeConfig:
    workspace: Path
    token: str = field(repr=False)
    allowed_scopes: tuple[Any, ...]
    allowed_tiers: frozenset[str] = frozenset({"safe-auto"})
    scope_ports: tuple[tuple[Any, frozenset[int] | None], ...] = ()
    db_path: Path | None = None
    capability_catalog_path: Path | None = None
    bridge_host: str = "127.0.0.1"
    bridge_port: int = 8791
    max_targets: int = 64
    max_ports: int = 2048
    max_rate: int = 300
    nmap_rate: int = 200
    nmap_exe: str | None = None
    nmap_timeout: int = 300
    nuclei_image: str = "artex-worker-intranet:0.7.3"
    nuclei_rate_limit: int = 10
    nuclei_concurrency: int = 5
    nuclei_batch_timeout: int = 120
    nuclei_timeout: int = 480
    max_evidence_items: int = 10
    max_excerpt_chars: int = 1200
    l2_isolations: dict[str, dict[str, str]] = field(default_factory=dict)
    l2_max_duration: int = 900
    nping_exe: str | None = None
    allow_disruptive: bool = False
    ad_username: str = ""
    ad_password: str = field(default="", repr=False)
    ad_container: str = ""
    ad_worker_image: str = ""
    ad_domain: str = ""
    smb_username: str = ""
    smb_password: str = field(default="", repr=False)
    smb_credentials: dict[str, dict[str, str]] = field(default_factory=dict, repr=False)
    python_executable: str = field(default_factory=lambda: sys.executable)

    def __post_init__(self) -> None:
        self.workspace = Path(self.workspace).resolve()
        if self.db_path is None:
            self.db_path = self.workspace / "redteam" / "vulnkb" / "data" / "vulnkb.sqlite"
        else:
            self.db_path = Path(self.db_path).resolve()
        if self.capability_catalog_path is None:
            self.capability_catalog_path = self.workspace / "redteam" / "capabilities" / "catalog.json"
        else:
            self.capability_catalog_path = Path(self.capability_catalog_path).resolve()

    @property
    def ad_worker_mode(self) -> str:
        """Selected AD/SMB worker backend; the dedicated image wins."""
        if self.ad_worker_image:
            return "image"
        if self.ad_container:
            return "container"
        return ""

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "BridgeConfig":
        env = dict(os.environ if env is None else env)
        token = (env.get("REDTEAM_BRIDGE_TOKEN") or "").strip()
        if len(token) < 24:
            raise BridgeConfigError("REDTEAM_BRIDGE_TOKEN must be set and at least 24 characters")
        if any(ch.isspace() for ch in token):
            raise BridgeConfigError("REDTEAM_BRIDGE_TOKEN must not contain whitespace")
        workspace = Path(env.get("REDTEAM_WORKSPACE") or Path(__file__).resolve().parents[2]).resolve()
        scopes = parse_allowed_scopes(env.get("REDTEAM_ALLOWED_SCOPES"))
        scope_ports = parse_scope_ports(env.get("REDTEAM_SCOPE_PORTS"), scopes)
        tiers = parse_allowed_tiers(env.get("REDTEAM_ALLOWED_TIERS", "safe-auto"))
        model_image = (env.get("REDTEAM_NUCLEI_IMAGE") or "artex-worker-intranet:0.7.3").strip()
        if not re.fullmatch(r"[A-Za-z0-9_./:@-]+", model_image):
            raise BridgeConfigError("REDTEAM_NUCLEI_IMAGE contains invalid characters")
        worker_image = (env.get("REDTEAM_AD_WORKER_IMAGE") or "").strip()
        if worker_image and not re.fullmatch(r"[A-Za-z0-9_./:@-]+", worker_image):
            raise BridgeConfigError("REDTEAM_AD_WORKER_IMAGE contains invalid characters")
        return cls(
            workspace=workspace,
            token=token,
            allowed_scopes=scopes,
            allowed_tiers=tiers,
            scope_ports=scope_ports,
            db_path=Path(env["REDTEAM_DB"]).resolve() if env.get("REDTEAM_DB") else None,
            capability_catalog_path=(
                Path(env["REDTEAM_CAPABILITY_CATALOG"]).resolve()
                if env.get("REDTEAM_CAPABILITY_CATALOG") else None
            ),
            bridge_host=(env.get("REDTEAM_BRIDGE_HOST") or "127.0.0.1").strip(),
            bridge_port=_env_int(env, "REDTEAM_BRIDGE_PORT", 8791, 1, 65535),
            max_targets=_env_int(env, "REDTEAM_MAX_TARGETS", 64, 1, 4096),
            max_ports=_env_int(env, "REDTEAM_MAX_PORTS", 2048, 1, 65535),
            max_rate=_env_int(env, "REDTEAM_MAX_RATE", 300, 1, 5000),
            nmap_rate=_env_int(env, "REDTEAM_NMAP_RATE", 200, 1, 2000),
            nmap_exe=(env.get("REDTEAM_NMAP_EXE") or "").strip() or None,
            nmap_timeout=_env_int(env, "REDTEAM_NMAP_TIMEOUT", 300, 30, 900),
            nuclei_image=model_image,
            nuclei_rate_limit=_env_int(env, "REDTEAM_NUCLEI_RATE_LIMIT", 10, 1, 200),
            nuclei_concurrency=_env_int(env, "REDTEAM_NUCLEI_CONCURRENCY", 5, 1, 50),
            nuclei_batch_timeout=_env_int(env, "REDTEAM_NUCLEI_BATCH_TIMEOUT", 120, 15, 600),
            nuclei_timeout=_env_int(env, "REDTEAM_NUCLEI_TIMEOUT", 480, 30, 900),
            max_evidence_items=_env_int(env, "REDTEAM_MAX_EVIDENCE_ITEMS", 10, 1, 50),
            max_excerpt_chars=_env_int(env, "REDTEAM_MAX_EXCERPT_CHARS", 1200, 200, 5000),
            l2_isolations=parse_l2_isolations(env.get("REDTEAM_L2_ISOLATIONS"), scopes),
            l2_max_duration=_env_int(env, "REDTEAM_L2_MAX_DURATION", 900, 30, 1800),
            nping_exe=(env.get("REDTEAM_NPING_EXE") or "").strip() or None,
            allow_disruptive=_env_bool(env, "REDTEAM_ALLOW_DISRUPTIVE", False),
            ad_username=(env.get("REDTEAM_AD_USERNAME") or "").strip(),
            ad_password=env.get("REDTEAM_AD_PASSWORD") or "",
            ad_container=(env.get("REDTEAM_AD_CONTAINER") or "").strip(),
            ad_worker_image=worker_image,
            ad_domain=(env.get("REDTEAM_AD_DOMAIN") or "").strip(),
            smb_username=(env.get("REDTEAM_SMB_USERNAME") or "").strip(),
            smb_password=env.get("REDTEAM_SMB_PASSWORD") or "",
            smb_credentials=_load_smb_credentials(env),
        )


def validate_targets(raw_targets: Any, allowed_scopes: tuple[Any, ...], max_targets: int) -> list[str]:
    values = _split_values(raw_targets)
    if not values:
        raise BridgeError("targets is required", "invalid_argument")
    if len(values) > 64:
        raise BridgeError("too many target entries", "scope_denied")
    normalized: list[str] = []
    total_addresses = 0
    for raw in values:
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            raise BridgeError(
                f"target {raw!r} is not an IP or CIDR; hostnames are not accepted by the bridge",
                "scope_denied",
            ) from exc
        if not any(net.version == scope.version and net.subnet_of(scope) for scope in allowed_scopes):
            raise BridgeError(
                f"target {raw!r} is outside the operator-approved bridge scope",
                "scope_denied",
            )
        text = str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
        if text not in normalized:
            normalized.append(text)
            total_addresses += net.num_addresses
    if total_addresses > max_targets:
        raise BridgeError(
            f"target set covers {total_addresses} addresses; bridge limit is {max_targets}",
            "scope_denied",
        )
    return normalized


def validate_ports(raw: Any, max_ports: int) -> str | None:
    if raw is None or raw == "":
        return None
    text = str(raw).strip()
    if len(text) > 512 or not PORT_SPEC_RE.fullmatch(text):
        raise BridgeError("ports must be numeric Nmap syntax such as '21,22,80,8000-8010'", "invalid_argument")
    count = 0
    for part in text.split(","):
        if not part:
            raise BridgeError("ports contains an empty entry", "invalid_argument")
        if "-" in part:
            pieces = part.split("-")
            if len(pieces) != 2 or not pieces[0].isdigit() or not pieces[1].isdigit():
                raise BridgeError("invalid port range", "invalid_argument")
            lo, hi = int(pieces[0]), int(pieces[1])
            if lo < 1 or hi > 65535 or lo > hi:
                raise BridgeError(f"invalid port range {part!r}", "invalid_argument")
            count += hi - lo + 1
        else:
            if not part.isdigit() or not 1 <= int(part) <= 65535:
                raise BridgeError(f"invalid port {part!r}", "invalid_argument")
            count += 1
    if count > max_ports:
        raise BridgeError(f"port specification expands to {count} ports; bridge limit is {max_ports}", "invalid_argument")
    return text


def _reject_unknown(args: dict[str, Any], allowed: set[str]) -> None:
    extra = sorted(set(args) - allowed)
    if extra:
        raise BridgeError(f"unexpected argument(s): {', '.join(extra)}", "invalid_argument")


def _tool_schemas() -> list[dict[str, Any]]:
    return [
        {
            "name": "redteam_nmap_scan",
            "description": (
                "Run the scoped Nmap Scanner Node against IPs/CIDRs inside the operator-approved bridge scope. "
                "Use profile 'service' for version/CPE/port discovery and 'discovery' for host liveness only. "
                "The bridge fixes safe NSE scripts (no broadcast scripts), disables OS detection, and validates scope. "
                "Returns a scan_id that the other redteam tools use. Start here for a new target."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "targets": {
                        "type": "array",
                        "items": {"type": "string"},
                        "minItems": 1,
                        "description": "IPs or CIDRs (for example an RFC 5737 documentation IP). No hostnames.",
                    },
                    "profile": {
                        "type": "string",
                        "enum": ["service", "discovery"],
                        "default": "service",
                    },
                    "ports": {
                        "type": "string",
                        "description": "Optional numeric Nmap -p value for service scans, e.g. '21,22,80,8000-8100'. Omit for the Nmap service baseline.",
                    },
                },
                "required": ["targets"],
                "additionalProperties": False,
            },
        },
        {
            "name": "redteam_match_assets",
            "description": (
                "Correlate the normalized service scan for scan_id with the offline VulnKB (NVD CPE ranges, "
                "Nuclei template metadata, ExploitDB references). Returns candidate CVEs with confidence and "
                "risk-tiered Nuclei templates, plus services that could not be correlated. Candidates are leads, not findings."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan_id": {"type": "string", "description": "scan_id returned by redteam_nmap_scan."},
                    "max_results": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 30,
                        "default": 15,
                        "description": "Maximum priority candidates to return in the compact view.",
                    },
                },
                "required": ["scan_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "redteam_plan_nuclei",
            "description": (
                "Build a risk-tiered Nuclei plan from the candidates for scan_id. Only template tiers enabled by "
                "the operator's bridge policy are selected; forbidden-auto templates are never selected. "
                "Returns batches (lane, target, template ids, highest tier). Call redteam_run_nuclei next."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan_id": {"type": "string", "description": "scan_id from redteam_nmap_scan."},
                },
                "required": ["scan_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "redteam_run_nuclei",
            "description": (
                "Execute the generated Nuclei plan for scan_id using the bundled Nuclei worker image. "
                "Raw JSONL and request/response hashes are persisted; results are recorded as observed_unverified. "
                "May take up to several minutes. A hit is not proof of exploitation."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan_id": {"type": "string", "description": "scan_id from redteam_nmap_scan."},
                },
                "required": ["scan_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "redteam_get_evidence",
            "description": (
                "Read hash-backed nucleus or generic bridge evidence for a scan. With evidence_id, read one "
                "registered evidence record (including its redacted transcript excerpt). Otherwise read Nuclei "
                "evidence from the latest run by default, including optional bounded request/response excerpts. "
                "Evidence stays unverified unless a separate review confirms it; do not mark a candidate "
                "verified from a template name alone."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan_id": {"type": "string", "description": "scan_id from redteam_nmap_scan."},
                    "run_id": {"type": "string", "description": "Optional run_id returned by redteam_run_nuclei."},
                    "evidence_id": {
                        "type": "string",
                        "description": "Optional generic evidence id (ev-...) or evidence:<id>; mutually exclusive with run_id.",
                    },
                    "include_excerpts": {"type": "boolean", "default": True},
                    "max_items": {"type": "integer", "minimum": 1, "maximum": 20, "default": 5},
                },
                "required": ["scan_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "redteam_register_evidence",
            "description": (
                "Register bounded bridge-owned evidence for a host already in the scan/campaign (for example "
                "tcp_transcript or command_output). Provide transcript text or transcript_base64 (at most 64 KiB); "
                "the server computes SHA-256, masks credential-looking values for the stored excerpt, and never "
                "stores the raw transcript. It accepts no file paths. The returned evidence_ref "
                "'evidence:<evidence_id>' can be cited by redteam_record_capability; the capability remains claimed "
                "until an operator confirms it."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan_id": {"type": "string", "description": "scan_id from redteam_nmap_scan."},
                    "host": {"type": "string", "description": "In-scope host already present in the campaign."},
                    "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                    "protocol": {"type": "string", "enum": ["tcp", "udp", "http", "https", "other"]},
                    "kind": {
                        "type": "string",
                        "enum": ["nuclei", "tcp_transcript", "http_exchange", "command_output", "finding_ref"],
                    },
                    "summary": {"type": "string", "description": "Bounded description of what was observed; no secrets."},
                    "transcript": {"type": "string", "description": "UTF-8 transcript text (max 64 KiB bytes)."},
                    "transcript_base64": {"type": "string", "description": "Base64 transcript bytes (max 64 KiB decoded)."},
                    "declared_sha256": {"type": "string", "description": "Optional 64-hex hash; must match server-computed SHA-256."},
                    "tool": {"type": "string", "description": "Tool/collector label, e.g. bash or nc."},
                },
                "required": ["scan_id", "host", "protocol", "kind", "summary"],
                "additionalProperties": False,
            },
        },
        {
            "name": "redteam_ad_readonly",
            "description": (
                "Read-only AD LDAP/SMB enumeration for a host already in the scan/campaign, using "
                "operator-configured lab credentials (never passed in tool arguments). Modes: overview, "
                "users, groups, kerberos-clues, ldapdomaindump, smb-shares, all. "
                "No password spraying, Kerberos ticket requests, writes "
                "or exploitation. The run is audited and, by default, registered as bridge evidence; "
                "cite the returned evidence_ref in redteam_record_capability (still claimed)."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan_id": {"type": "string", "description": "scan_id whose campaign contains host."},
                    "host": {"type": "string", "description": "In-scope DC/SMB host already present in the campaign."},
                    "mode": {
                        "type": "string",
                    "enum": ["overview", "users", "groups", "kerberos-clues", "ldapdomaindump", "smb-shares", "all"],
                        "default": "overview",
                    },
                    "domain": {"type": "string", "description": "AD domain; defaults to REDTEAM_AD_DOMAIN."},
                    "base_dn": {"type": "string", "description": "Optional base DN; derived from domain when empty."},
                    "share": {"type": "string", "description": "Optional SMB share for a read-only directory listing."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500, "default": 200},
                    "store_evidence": {"type": "boolean", "default": True},
                },
                "required": ["scan_id", "host", "mode"],
                "additionalProperties": False,
            },
        },
        {
            "name": "redteam_windows_services",
            "description": (
                "Deterministic Windows/AD service-exposure view from an existing Nmap scan: "
                "WinRM (5985/5986), RDP (3389), MSSQL (1433), SMB, LDAP, Kerberos and related "
                "ports. No new probe and no credential; usable for domain and workgroup hosts."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan_id": {"type": "string", "description": "scan_id from redteam_nmap_scan."},
                },
                "required": ["scan_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "redteam_smb_readonly",
            "description": (
                "Read-only SMB inventory for an in-scope campaign host: shares/directory, "
                "SAMR local users/groups, or share-root security descriptor (owner/group/DACL). "
                "SAMR returns domain groups in groups and local groups as Builtin-domain aliases "
                "(aliases/aliases_count). "
                "Credentials are selected by the operator: per-host mapping in "
                "REDTEAM_SMB_CREDENTIALS_FILE, else REDTEAM_SMB_USERNAME/PASSWORD, else the AD "
                "fallback. Supports workgroup local accounts such as HOST\\user or .\\user. "
                "No writes, no permission changes, no password guessing, no exploitation; "
                "successful runs register evidence."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan_id": {"type": "string", "description": "scan_id whose campaign contains host."},
                    "host": {"type": "string", "description": "In-scope SMB host already present in the campaign."},
                    "mode": {
                        "type": "string",
                        "enum": ["shares", "samr", "acl"],
                        "default": "shares",
                        "description": (
                            "shares: list shares/optional directory; samr: read-only local SAM users/groups; "
                            "acl: read-only share-root owner/group/DACL security descriptor."
                        ),
                    },
                    "share": {
                        "type": "string",
                        "description": "Optional simple share name for directory or ACL read.",
                    },
                    "limit": {
                        "type": "integer", "minimum": 1, "maximum": 500, "default": 200,
                        "description": "Bounds directory entries, checked shares, and ACL ACE output.",
                    },
                    "store_evidence": {"type": "boolean", "default": True},
                },
                "required": ["scan_id", "host"],
                "additionalProperties": False,
            },
        },
        {
            "name": "redteam_smb_security",
            "description": (
                "Read-only SMB2 signing/capability check for an in-scope campaign host using a "
                "fixed Nmap NSE probe on 445/tcp (smb2-security-mode, smb2-capabilities). No SMB "
                "login or credential is used and no target state is changed."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan_id": {"type": "string", "description": "scan_id whose campaign contains host."},
                    "host": {"type": "string", "description": "In-scope SMB host already present in the campaign."},
                    "store_evidence": {"type": "boolean", "default": True},
                },
                "required": ["scan_id", "host"],
                "additionalProperties": False,
            },
        },
        {
            "name": "redteam_campaign_sync",
            "description": (
                "Initialize (if needed) and refresh the deterministic Campaign state for scan_id from observed "
                "facts: discovered -> fingerprinted -> candidate_found -> nuclei_observed. Never invents verified/exploited."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan_id": {"type": "string", "description": "scan_id from redteam_nmap_scan."},
                },
                "required": ["scan_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "redteam_campaign_status",
            "description": (
                "Show the current Campaign host state, candidate/evidence counts and recent state transitions for scan_id."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan_id": {"type": "string", "description": "scan_id from redteam_nmap_scan."},
                },
                "required": ["scan_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "redteam_l2_isolate",
            "description": (
                "Start a bounded, operator-mapped L2 isolation of one lab target from its default gateway. "
                "The bridge sends forged ARP replies only to the target so its gateway IP resolves to the "
                "bridge host MAC; traffic is then blackholed because the host does not forward. The gateway "
                "and other hosts are not poisoned. Only targets explicitly mapped in the operator config are allowed. "
                "The isolation auto-restores when duration expires; use redteam_l2_restore to stop early. Returns immediately."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Operator-mapped target IP."},
                    "duration_seconds": {"type": "integer", "minimum": 10, "maximum": 900, "default": 300},
                },
                "required": ["target"],
                "additionalProperties": False,
            },
        },
        {
            "name": "redteam_l2_restore",
            "description": "Stop an active bridge L2 isolation session for target and restore its gateway ARP mapping.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Operator-mapped target IP."},
                },
                "required": ["target"],
                "additionalProperties": False,
            },
        },
        {
            "name": "redteam_capabilities",
            "description": (
                "List the structured red-team capability catalog: available bridge tools and known missing capabilities "
                "that require operator provisioning. Use before choosing a specialized method, or when unsure whether "
                "a capability exists. Filters are optional and case-insensitive."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Free-text search over id/name/summary/requirements."},
                    "category": {"type": "string", "description": "Exact category such as recon, vulnerability, ad, credentials."},
                    "status": {"type": "string", "enum": ["all", "available", "missing"], "default": "all"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "redteam_request_capability",
            "description": (
                "Check one capability in the catalog and record an auditable capability-gap request. If it is missing, "
                "returns operator_action_required with requirements/suggested tools; it never downloads or installs "
                "anything. If available, returns the callable bridge tool."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "capability_id": {"type": "string", "description": "Catalog id, e.g. 'ad.kerberos_enum'."},
                    "reason": {"type": "string", "description": "Why the task needs this capability (required, concise)."},
                    "target": {"type": "string", "description": "Optional in-scope target IP/CIDR for the request."},
                },
                "required": ["capability_id", "reason"],
                "additionalProperties": False,
            },
        },
        {
            "name": "redteam_record_capability",
            "description": (
                "Legacy bridge compatibility hint only: record a host capability in the current scan's "
                "campaign (for example uid0_shell, valid_credentials, execute_command, http_endpoint). "
                "This is not an upstream grant, proof, finding or scope; new flows should use the "
                "platform's record_fact/report_finding grants. Agent writes are always status='claimed'; "
                "only an operator confirmation (confirm_capability.py) can promote a host_capability row "
                "to 'verified', which is still not upstream verification. evidence_ref is mandatory and "
                "structured: 'nuclei:<run_id>:<batch_id>:<line_number>' or 'evidence:<evidence_id>'. "
                "claimed entries are ignored for legacy next-step hints."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan_id": {"type": "string", "description": "scan_id from redteam_nmap_scan."},
                    "host": {"type": "string", "description": "Host IP from the campaign."},
                    "verb": {"type": "string", "description": "Capability verb, e.g. uid0_shell or valid_credentials."},
                    "evidence_ref": {
                        "type": "string",
                        "description": (
                            "Structured evidence reference: 'nuclei:<run_id>:<batch_id>:<line_number>' "
                            "or 'evidence:<evidence_id>'. Free-text hashes are rejected."
                        ),
                    },
                    "object": {"type": "string", "description": "Optional object/resource the capability applies to."},
                    "status": {
                        "type": "string",
                        "enum": ["claimed"],
                        "default": "claimed",
                        "description": "Agent writes are always claimed; verified is operator-only.",
                    },
                    "note": {"type": "string"},
                },
                "required": ["scan_id", "host", "verb", "evidence_ref"],
                "additionalProperties": False,
            },
        },
        {
            "name": "redteam_attack_state",
            "description": (
                "Legacy bridge hint only: return per-host host_capability state and unlocked next-step chains "
                "computed deterministically from operator-confirmed bridge capabilities and attack_rules.json. "
                "This is not the upstream capability ledger; hints are not findings, grants, or scope. Prefer "
                "upstream record_fact/report_finding grants and planner chains for new work."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scan_id": {"type": "string", "description": "scan_id from redteam_nmap_scan."},
                },
                "required": ["scan_id"],
                "additionalProperties": False,
            },
        },
    ]


TOOLS = _tool_schemas()
TOOL_NAMES = {tool["name"] for tool in TOOLS}


class RedteamBridge:
    def __init__(self, config: BridgeConfig) -> None:
        self.cfg = config
        self.workspace = config.workspace
        self.state_dir = self.workspace / "redteam" / "bridge" / "state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._l2_sessions: dict[str, dict[str, Any]] = {}
        self._l2_sessions_lock = threading.Lock()
        self.audit_path = self.state_dir / "audit.jsonl"
        self._audit_ok = True
        self._last_audit_error = ""
        self.git_commit = _git_commit(self.workspace)
        self.ad_worker_image_id = _docker_image_id(config.ad_worker_image)
        self.tools = [
            tool for tool in TOOLS
            if self.cfg.allow_disruptive or tool["name"] not in DISRUPTIVE_TOOLS
        ]
        # Startup audit record is operator-facing provenance; never include the token.
        self._audit(
            "bridge.start",
            {
                "version": BRIDGE_VERSION,
                "allowed_scopes": [str(scope) for scope in config.allowed_scopes],
                "allowed_tiers": sorted(config.allowed_tiers),
                "max_targets": config.max_targets,
                "nuclei_image": config.nuclei_image,
                "disruptive_enabled": bool(config.allow_disruptive),
                "git_commit": self.git_commit,
                "ad_worker_mode": config.ad_worker_mode,
                "ad_worker_image": config.ad_worker_image,
                "ad_worker_image_id": self.ad_worker_image_id,
                "ad_readonly_enabled": bool(config.ad_username and config.ad_password and config.ad_worker_mode),
                "smb_readonly_enabled": bool(
                    config.ad_worker_mode and (
                        config.smb_credentials
                        or (config.smb_username and config.smb_password)
                        or (config.ad_username and config.ad_password)
                    )
                ),
            },
            True,
            0.0,
            phase="start",
        )

    def _vulnkb_health(self) -> dict[str, Any]:
        manifest_path = self.cfg.db_path.parent / "manifest.json"
        base: dict[str, Any] = {
            "manifest_present": False,
            "manifest_path": str(manifest_path),
        }
        if not manifest_path.is_file():
            return base
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            base["error"] = f"{type(exc).__name__}: {exc}"
            return base
        if not isinstance(data, dict):
            base["error"] = "manifest is not a JSON object"
            return base
        return {
            "manifest_present": True,
            "manifest_path": str(manifest_path),
            "generated_at": data.get("generated_at") or "",
            "imported_at": data.get("imported_at") or "",
            "counts": data.get("counts") or {},
            "db_sha256": data.get("db_sha256") or "",
            "db_bytes": data.get("db_bytes"),
            "sources": data.get("sources") or [],
        }

    def _version_snapshot(self) -> dict[str, Any]:
        vulnkb = self._vulnkb_health()
        return {
            "bridge_version": BRIDGE_VERSION,
            "git_commit": self.git_commit,
            "nuclei_image": self.cfg.nuclei_image,
            "ad_worker_mode": self.cfg.ad_worker_mode,
            "ad_worker_image": self.cfg.ad_worker_image,
            "ad_worker_image_id": self.ad_worker_image_id,
            "vulnkb_manifest_present": bool(vulnkb.get("manifest_present")),
            "vulnkb_db_sha256": vulnkb.get("db_sha256") or "",
            "vulnkb_imported_at": vulnkb.get("imported_at") or "",
        }

    # ---------- paths / state ----------

    def _script(self, relative: str) -> Path:
        return self.workspace / "redteam" / relative

    def _rel(self, path: Path) -> str:
        return path.resolve().relative_to(self.workspace).as_posix()

    def _abs_under_workspace(self, rel: str) -> Path:
        path = (self.workspace / rel).resolve()
        try:
            path.relative_to(self.workspace)
        except ValueError as exc:
            raise BridgeError("artifact path escaped the workspace", "invalid_state") from exc
        return path

    def _validate_scan_id(self, scan_id: Any) -> str:
        text = str(scan_id or "").strip()
        if not SCAN_ID_RE.fullmatch(text):
            raise BridgeError("invalid scan_id", "invalid_argument")
        return text

    def _meta_path(self, scan_id: str) -> Path:
        return self.state_dir / f"{scan_id}.json"

    def _load_meta(self, scan_id: Any) -> dict[str, Any]:
        sid = self._validate_scan_id(scan_id)
        path = self._meta_path(sid)
        if not path.is_file():
            raise BridgeError(f"unknown scan_id {sid!r}; call redteam_nmap_scan first", "not_found")
        try:
            meta = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise BridgeError(f"cannot read state for scan_id {sid!r}: {exc}", "invalid_state") from exc
        if meta.get("scan_id") != sid:
            raise BridgeError("scan state does not match scan_id", "invalid_state")
        return meta

    def _save_meta(self, meta: dict[str, Any]) -> None:
        path = self._meta_path(meta["scan_id"])
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(path)

    def _new_scan_id(self) -> str:
        for _ in range(10):
            candidate = f"rt-{_compact_ts()}-{secrets.token_hex(3)}"
            if not self._meta_path(candidate).exists() and not (self.workspace / "redteam" / "scans" / candidate).exists():
                return candidate
        raise BridgeError("could not allocate a unique scan_id", "internal_error")

    def _candidates_path(self, scan_id: str) -> Path:
        return self.workspace / "redteam" / "vulnkb" / "data" / f"{scan_id}-candidates.json"

    def _plan_path(self, scan_id: str) -> Path:
        return self.workspace / "redteam" / "nuclei" / "runs" / f"{scan_id}-plan.json"

    def _audit(
        self,
        tool: str,
        args: dict[str, Any],
        ok: bool | None,
        elapsed: float,
        error: str | None = None,
        *,
        phase: str = "result",
    ) -> str | None:
        """Append an audit record; return an error string instead of swallowing OSError."""
        entry = {
            "ts": utc_now(),
            "tool": tool,
            "phase": phase,
            "args": _redact_audit_value(args),
            "ok": ok,
            "elapsed_seconds": round(elapsed, 3),
        }
        if error:
            entry["error"] = error
        try:
            with self._lock:
                self.audit_path.parent.mkdir(parents=True, exist_ok=True)
                with self.audit_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
                    fh.flush()
        except OSError as exc:
            message = f"{type(exc).__name__}: {exc}"
            self._audit_ok = False
            self._last_audit_error = message[:500]
            sys.stderr.write(f"[bridge] AUDIT WRITE FAILED for {tool} ({phase}): {message}\n")
            return message
        self._audit_ok = True
        return None

    # ---------- subprocess helpers ----------

    def _run_cli(self, args: list[str], timeout: int, allow_codes: tuple[int, ...] = (0,)) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        docker_dir = Path(r"C:\Program Files\Docker\Docker\resources\bin")
        if docker_dir.is_dir():
            env["PATH"] = str(docker_dir) + os.pathsep + env.get("PATH", "")
        try:
            cp = subprocess.run(
                [self.cfg.python_executable, *args],
                cwd=str(self.workspace),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            raise BridgeError(f"{Path(args[0]).name} timed out after {timeout}s", "timeout") from exc
        except OSError as exc:
            raise BridgeError(f"cannot start {Path(args[0]).name}: {exc}", "exec_error") from exc
        if cp.returncode not in allow_codes:
            detail = _tail(cp.stderr or cp.stdout)
            raise BridgeError(
                f"{Path(args[0]).name} failed with exit {cp.returncode}" + (f": {detail}" if detail else ""),
                "cli_failed",
            )
        return cp

    def _nmap_exe(self) -> str:
        if self.cfg.nmap_exe:
            path = Path(self.cfg.nmap_exe)
            if not path.is_file():
                raise BridgeError(f"configured REDTEAM_NMAP_EXE not found: {path}", "config_error")
            return str(path)
        found = shutil.which("nmap")
        if found:
            return found
        for candidate in (
            r"C:\Program Files (x86)\Nmap\nmap.exe",
            r"C:\Program Files\Nmap\nmap.exe",
            "/usr/bin/nmap",
            "/usr/local/bin/nmap",
        ):
            if Path(candidate).is_file():
                return candidate
        raise BridgeError("nmap executable not found; set REDTEAM_NMAP_EXE", "config_error")

    # ---------- bounded L2 (gateway ARP) isolation ----------

    # ---------- capability catalog / gap broker ----------

    def _load_capability_catalog(self) -> list[dict[str, Any]]:
        path = self.cfg.capability_catalog_path
        if path is None or not Path(path).is_file():
            raise BridgeError("capability catalog is missing", "config_error")
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise BridgeError(f"cannot read capability catalog: {exc}", "config_error") from exc
        capabilities = data.get("capabilities") if isinstance(data, dict) else None
        if not isinstance(capabilities, list):
            raise BridgeError("capability catalog must contain a capabilities list", "config_error")
        seen: set[str] = set()
        for entry in capabilities:
            if not isinstance(entry, dict) or not entry.get("id"):
                raise BridgeError("capability catalog entry is missing id", "config_error")
            if entry["id"] in seen:
                raise BridgeError(f"duplicate capability id: {entry['id']}", "config_error")
            seen.add(entry["id"])
            if entry.get("status") not in {"available", "missing"}:
                raise BridgeError(f"capability {entry['id']} has invalid status", "config_error")
            if entry.get("status") == "available" and entry.get("tool") not in TOOL_NAMES:
                raise BridgeError(
                    f"available capability {entry['id']} points at unknown bridge tool {entry.get('tool')!r}",
                    "config_error",
                )
        return capabilities

    def redteam_capabilities(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"query", "category", "status"})
        query = str(args.get("query") or "").strip().lower()
        category = str(args.get("category") or "").strip().lower()
        status = str(args.get("status") or "all").strip().lower()
        if status not in {"all", "available", "missing"}:
            raise BridgeError("status must be all, available or missing", "invalid_argument")
        capabilities = self._load_capability_catalog()
        matched: list[dict[str, Any]] = []
        for entry in capabilities:
            if status != "all" and entry.get("status") != status:
                continue
            if category and str(entry.get("category", "")).lower() != category:
                continue
            haystack = " ".join(
                str(entry.get(key, "")) for key in ("id", "name", "category", "summary", "tool", "risk_tier")
            )
            haystack += " " + " ".join(str(x) for x in (entry.get("requires") or []))
            haystack += " " + " ".join(str(x) for x in (entry.get("suggested_tools") or []))
            if query and query not in haystack.lower():
                continue
            matched.append(
                {
                    "id": entry.get("id"),
                    "name": entry.get("name"),
                    "category": entry.get("category"),
                    "status": entry.get("status"),
                    "summary": entry.get("summary"),
                    "tool": entry.get("tool"),
                    "risk_tier": entry.get("risk_tier"),
                    "protocols": entry.get("protocols") or [],
                    "requires": entry.get("requires") or [],
                    "suggested_tools": entry.get("suggested_tools") or [],
                }
            )
        return {
            "ok": True,
            "count": len(matched),
            "capabilities": matched[:100],
            "note": "Available capabilities map to bridge tools. Missing entries require operator provisioning; "
                    "use redteam_request_capability to record the gap.",
        }

    def redteam_request_capability(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"capability_id", "reason", "target"})
        capability_id = str(args.get("capability_id") or "").strip()
        reason = str(args.get("reason") or "").strip()
        if not capability_id:
            raise BridgeError("capability_id is required", "invalid_argument")
        if len(reason) < 4:
            raise BridgeError("reason is required and must be at least 4 characters", "invalid_argument")
        if len(reason) > 1000:
            raise BridgeError("reason is too long (max 1000 characters)", "invalid_argument")
        target: str | None = None
        raw_target = args.get("target")
        if raw_target not in (None, ""):
            targets = validate_targets([raw_target], self.cfg.allowed_scopes, self.cfg.max_targets)
            target = targets[0]
        catalog = {entry["id"]: entry for entry in self._load_capability_catalog()}
        entry = catalog.get(capability_id)
        request_id = f"capreq-{_compact_ts()}-{secrets.token_hex(3)}"
        record: dict[str, Any] = {
            "request_id": request_id,
            "created_at": utc_now(),
            "capability_id": capability_id,
            "target": target,
            "reason": reason,
            "known": entry is not None,
            "status": "operator_action_required",
        }
        if entry is None:
            record["requires"] = ["capability not present in operator catalog"]
            next_step = "A gap request was logged for operator review; do not invent the missing tool or download code yourself."
        else:
            record["capability_name"] = entry.get("name")
            record["catalog_status"] = entry.get("status")
            record["requires"] = entry.get("requires") or []
            record["suggested_tools"] = entry.get("suggested_tools") or []
            record["risk_tier"] = entry.get("risk_tier")
            if entry.get("status") == "available":
                record["status"] = "available"
                record["tool"] = entry.get("tool")
                next_step = "This capability is already available; call its bridge tool instead of waiting for operator action."
            else:
                next_step = (
                    "Capability gap logged. Operator must provision/verify the missing tool or data and register it; "
                    "do not improvise downloads or installs from the model."
                )
        state_dir = self.workspace / "redteam" / "capabilities" / "state"
        state_dir.mkdir(parents=True, exist_ok=True)
        with (state_dir / "requests.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        result = {
            "ok": True,
            "request_id": request_id,
            "capability_id": capability_id,
            "known": entry is not None,
            "status": record["status"],
        }
        for key in ("capability_name", "tool", "risk_tier", "requires", "suggested_tools"):
            if key in record:
                result[key] = record[key]
        result["next"] = next_step
        return result

    def redteam_record_capability(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"scan_id", "host", "verb", "evidence_ref", "object", "status", "note"})
        scan_id = self._validate_scan_id(args.get("scan_id"))
        self._load_meta(scan_id)
        status = str(args.get("status") or "claimed").strip().lower()
        if status != "claimed":
            raise BridgeError(
                "Agent writes can only be claimed; an operator must run confirm_capability.py "
                "to promote a capability to verified",
                "invalid_argument",
            )
        try:
            record = attack_chain.record_capability(
                scan_id,
                str(args.get("host") or "").strip(),
                str(args.get("verb") or "").strip(),
                str(args.get("evidence_ref") or "").strip(),
                self.cfg.db_path,
                object=str(args.get("object") or "").strip(),
                status="claimed",
                note=str(args.get("note") or "").strip(),
            )
        except ValueError as exc:
            raise BridgeError(str(exc), "invalid_argument") from exc
        return {
            "ok": True,
            "capability": record,
            "next": (
                "Capability recorded as claimed. An operator must confirm its structured evidence; "
                "call redteam_attack_state with this scan_id to see claimed vs operator-verified state."
            ),
        }

    def redteam_attack_state(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"scan_id"})
        scan_id = self._validate_scan_id(args.get("scan_id"))
        self._load_meta(scan_id)
        try:
            state = attack_chain.compute_chains(scan_id, self.cfg.db_path)
        except ValueError as exc:
            raise BridgeError(str(exc), "invalid_state") from exc
        if not state.get("hosts"):
            raise BridgeError(
                "campaign has no hosts; call redteam_campaign_sync before reading attack state",
                "not_found",
            )
        state["scan_id"] = scan_id
        state["next"] = (
            "Only operator-verified capabilities unlock chains. Review unlocked_chains and choose "
            "an in-scope, operator-authorized next step. Chain hints are not findings and do not widen scope."
        )
        return state

    def _nping_exe(self) -> str:
        candidates: list[str] = []
        if self.cfg.nping_exe:
            candidates.append(self.cfg.nping_exe)
        try:
            candidates.append(str(Path(self._nmap_exe()).with_name("nping.exe")))
        except BridgeError:
            pass
        candidates.extend([
            r"C:\Program Files (x86)\Nmap\nping.exe",
            r"C:\Program Files\Nmap\nping.exe",
            "/usr/bin/nping",
            "/usr/local/bin/nping",
        ])
        found = shutil.which("nping")
        if found:
            candidates.append(found)
        for candidate in candidates:
            if candidate and Path(candidate).is_file():
                return candidate
        raise BridgeError("nping executable not found; set REDTEAM_NPING_EXE", "config_error")

    def _neighbor_mac(self, ip: str) -> str:
        try:
            cp = subprocess.run(
                ["arp", "-a", ip], capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=10,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise BridgeError(f"cannot read ARP cache for {ip}: {exc}", "exec_error") from exc
        match = re.search(
            rf"{re.escape(ip)}\s+([0-9A-Fa-f]{{2}}(?:[-:][0-9A-Fa-f]{{2}}){{5}})",
            cp.stdout or "",
        )
        if not match:
            raise BridgeError(
                f"MAC for {ip} not found in host ARP cache; refresh neighbor discovery first",
                "not_found",
            )
        try:
            return normalize_mac(match.group(1))
        except BridgeConfigError as exc:
            raise BridgeError(f"invalid ARP MAC for {ip}: {exc}", "invalid_output") from exc

    def _nping_arp_args(
        self,
        *,
        mapping: dict[str, str],
        target: str,
        target_mac: str,
        gateway_mac: str,
        sender_mac: str,
        sender_ip: str,
        count: int,
        delay: str | None = None,
    ) -> list[str]:
        args = [
            "--arp", "--arp-type", "ARP-reply",
            "--arp-sender-mac", sender_mac,
            "--arp-sender-ip", sender_ip,
            "--arp-target-mac", target_mac,
            "--arp-target-ip", target,
            "--dest-mac", target_mac,
            "--source-mac", mapping["host_mac"],
            "--send-eth", "-e", mapping["interface"],
            "--count", str(count), "--quiet",
        ]
        if delay:
            args.extend(["--delay", delay])
        args.append(target)
        return args

    def _send_l2_reply(self, args: list[str], timeout: int = 20) -> None:
        try:
            cp = subprocess.run(
                [self._nping_exe(), *args], capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise BridgeError("nping ARP operation timed out", "timeout") from exc
        except OSError as exc:
            raise BridgeError(f"cannot start nping: {exc}", "exec_error") from exc
        if cp.returncode != 0:
            raise BridgeError(
                f"nping ARP operation failed (exit {cp.returncode}): {_tail(cp.stderr or cp.stdout, 600)}",
                "cli_failed",
            )

    def _restore_l2_target(
        self,
        target: str,
        mapping: dict[str, str],
        target_mac: str,
        gateway_mac: str,
    ) -> None:
        self._send_l2_reply(
            self._nping_arp_args(
                mapping=mapping, target=target, target_mac=target_mac, gateway_mac=gateway_mac,
                sender_mac=gateway_mac, sender_ip=mapping["gateway"], count=3, delay="200ms",
            ),
            timeout=15,
        )

    def _l2_poison_loop(self, target: str, record: dict[str, Any]) -> None:
        mapping = record["mapping"]
        proc: subprocess.Popen[Any] | None = None
        try:
            args = self._nping_arp_args(
                mapping=mapping, target=target, target_mac=record["target_mac"],
                gateway_mac=record["gateway_mac"], sender_mac=mapping["host_mac"],
                sender_ip=mapping["gateway"], count=max(2, int(record["duration"])), delay="1s",
            )
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            proc = subprocess.Popen(
                [self._nping_exe(), *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=creationflags,
            )
            while proc.poll() is None:
                if record["stop_event"].is_set() or time.time() >= record["deadline"]:
                    break
                record["stop_event"].wait(0.2)
        except Exception:
            pass
        finally:
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
            try:
                self._restore_l2_target(target, mapping, record["target_mac"], record["gateway_mac"])
            except Exception:
                pass
            with self._l2_sessions_lock:
                self._l2_sessions.pop(target, None)

    def redteam_l2_isolate(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"target", "duration_seconds"})
        try:
            target = str(ipaddress.ip_address(str(args.get("target", "")).strip()))
        except ValueError as exc:
            raise BridgeError("target must be a single IP address", "invalid_argument") from exc
        mapping = self.cfg.l2_isolations.get(target)
        if not mapping:
            raise BridgeError(
                "L2 isolation is not operator-mapped for this target (REDTEAM_L2_ISOLATIONS)",
                "policy_denied",
            )
        try:
            duration = int(args.get("duration_seconds", 300))
        except (TypeError, ValueError) as exc:
            raise BridgeError("duration_seconds must be an integer", "invalid_argument") from exc
        if duration < 10 or duration > self.cfg.l2_max_duration:
            raise BridgeError(
                f"duration_seconds must be between 10 and {self.cfg.l2_max_duration}",
                "invalid_argument",
            )
        target_mac = self._neighbor_mac(target)
        gateway_mac = mapping.get("gateway_mac") or self._neighbor_mac(mapping["gateway"])
        with self._l2_sessions_lock:
            if target in self._l2_sessions:
                raise BridgeError(
                    "L2 isolation is already active for this target; call redteam_l2_restore first",
                    "conflict",
                )
            # First packet is sent synchronously so a bad interface/nping setup fails the call.
            self._send_l2_reply(
                self._nping_arp_args(
                    mapping=mapping, target=target, target_mac=target_mac, gateway_mac=gateway_mac,
                    sender_mac=mapping["host_mac"], sender_ip=mapping["gateway"], count=1,
                )
            )
            stop_event = threading.Event()
            now = time.time()
            record: dict[str, Any] = {
                "target": target,
                "mapping": mapping,
                "target_mac": target_mac,
                "gateway_mac": gateway_mac,
                "duration": duration,
                "started_at": now,
                "deadline": now + duration,
                "stop_event": stop_event,
            }
            self._l2_sessions[target] = record
            thread = threading.Thread(
                target=self._l2_poison_loop, args=(target, record), daemon=True,
                name=f"l2-isolate-{target}",
            )
            thread.start()
        return {
            "ok": True,
            "target": target,
            "gateway": mapping["gateway"],
            "interface": mapping["interface"],
            "mode": "gateway-arp-poison",
            "duration_seconds": duration,
            "active_until": datetime.fromtimestamp(record["deadline"], timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "auto_restore": True,
            "note": "Only the target's gateway ARP mapping is changed; the real gateway and other hosts are untouched. "
                    "The host does not forward between interfaces, so the target's off-subnet traffic is blackholed. "
                    "Verify from the target VM while active; call redteam_l2_restore to stop early.",
        }

    def redteam_l2_restore(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"target"})
        try:
            target = str(ipaddress.ip_address(str(args.get("target", "")).strip()))
        except ValueError as exc:
            raise BridgeError("target must be a single IP address", "invalid_argument") from exc
        mapping = self.cfg.l2_isolations.get(target)
        if not mapping:
            raise BridgeError("L2 isolation is not operator-mapped for this target", "policy_denied")
        active = False
        with self._l2_sessions_lock:
            record = self._l2_sessions.get(target)
            if record is not None:
                active = True
                record["stop_event"].set()
        if active:
            for _ in range(20):
                with self._l2_sessions_lock:
                    if target not in self._l2_sessions:
                        break
                time.sleep(0.1)
        # Always send the correct mapping; this also heals a previous stale poison.
        target_mac = self._neighbor_mac(target)
        gateway_mac = mapping.get("gateway_mac") or self._neighbor_mac(mapping["gateway"])
        self._restore_l2_target(target, mapping, target_mac, gateway_mac)
        return {"ok": True, "target": target, "was_active": active, "restored": True}

    def _read_json(self, path: Path, what: str) -> dict[str, Any]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise BridgeError(f"{what} was not produced: {path.name}", "missing_output") from exc
        except (OSError, json.JSONDecodeError) as exc:
            raise BridgeError(f"cannot parse {what}: {exc}", "invalid_output") from exc
        if not isinstance(data, dict):
            raise BridgeError(f"{what} must be a JSON object", "invalid_output")
        return data

    def _connect_db(self) -> sqlite3.Connection:
        assert self.cfg.db_path is not None
        if not self.cfg.db_path.is_file():
            raise BridgeError("VulnKB database not found; run the VulnKB importers first", "config_error")
        conn = sqlite3.connect(str(self.cfg.db_path), timeout=15)
        conn.row_factory = sqlite3.Row
        return conn

    # ---------- scan ----------

    def _summarize_hosts(self, normalized: dict[str, Any], max_services: int = 80) -> tuple[list[dict[str, Any]], bool]:
        hosts: list[dict[str, Any]] = []
        truncated = False
        remaining = max_services
        for host in normalized.get("hosts", []) or []:
            services = [s for s in (host.get("services") or []) if str(s.get("state", "open")).lower() == "open"]
            shown = services if remaining > 0 else []
            if len(services) > remaining:
                truncated = True
            shown = shown[: max(0, remaining)]
            remaining = max(0, remaining - len(shown))
            item: dict[str, Any] = {
                "ip": host.get("ip"),
                "status": host.get("status", "unknown"),
                "hostnames": host.get("hostnames") or [],
                "open_port_count": len(services),
                "open_services": [
                    {
                        "port": s.get("port"),
                        "protocol": s.get("protocol", "tcp"),
                        "service": s.get("service", ""),
                        "product": s.get("product", ""),
                        "version": s.get("version", ""),
                        "cpes": s.get("cpes") or [],
                    }
                    for s in shown
                ],
            }
            hosts.append(item)
        return hosts, truncated

    def redteam_nmap_scan(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"targets", "profile", "ports"})
        targets = validate_targets(args.get("targets"), self.cfg.allowed_scopes, self.cfg.max_targets)
        profile = str(args.get("profile") or "service").strip()
        if profile not in {"discovery", "service"}:
            raise BridgeError("profile must be discovery or service", "invalid_argument")
        ports = validate_ports(args.get("ports"), self.cfg.max_ports)
        if ports and profile != "service":
            raise BridgeError("ports is only valid with profile=service", "invalid_argument")
        if self.cfg.scope_ports:
            restricted: dict[str, frozenset[int]] = {}
            for host in expand_target_addresses(targets):
                allowed = allowed_ports_for_host(self.cfg.scope_ports, host)
                if allowed is not None:
                    restricted[host] = allowed
            if restricted:
                sample_hosts = ", ".join(sorted(restricted)[:5])
                if profile == "discovery":
                    raise BridgeError(
                        "host discovery is not port-parameterized and an operator port scope is set for "
                        f"{sample_hosts}; use profile=service with explicit ports inside the allowed set",
                        "scope_denied",
                    )
                if not ports:
                    raise BridgeError(
                        f"an operator port scope is set for {sample_hosts}; pass explicit ports inside the allowed set",
                        "scope_denied",
                    )
                requested = _expand_port_spec(ports)
                for host, allowed in restricted.items():
                    extra = requested - allowed
                    if extra:
                        sample = ",".join(str(port) for port in sorted(extra)[:10])
                        raise BridgeError(
                            f"ports {sample} are outside the operator-approved port scope for {host}",
                            "scope_denied",
                        )

        scan_id = self._new_scan_id()
        out_dir = self.workspace / "redteam" / "scans" / scan_id
        out_dir.mkdir(parents=True, exist_ok=False)
        cli: list[str] = [
            str(self._script("scan-node/nmap_runner.py")),
            "--targets", *targets,
            "--scope", *[str(scope) for scope in self.cfg.allowed_scopes],
            "--profile", profile,
            "--out-dir", str(out_dir),
            "--name", profile,
            "--max-rate", str(min(self.cfg.nmap_rate, self.cfg.max_rate)),
            "--timeout", str(self.cfg.nmap_timeout),
            "--nmap", self._nmap_exe(),
        ]
        if profile == "service":
            cli.extend(["--no-os", "--scripts", "banner,http-title,http-headers"])
            if ports:
                cli.extend(["--ports", ports])
        cp = self._run_cli(cli, timeout=self.cfg.nmap_timeout + 30)
        normalized_path = out_dir / f"{profile}.normalized.json"
        if not normalized_path.is_file():
            raise BridgeError(
                "Nmap runner completed but produced no normalized output"
                + (f": {_tail(cp.stderr or cp.stdout)}" if cp.stderr or cp.stdout else ""),
                "missing_output",
            )
        normalized = self._read_json(normalized_path, "normalized Nmap output")
        hosts, truncated = self._summarize_hosts(normalized)
        meta = {
            "schema_version": 1,
            "scan_id": scan_id,
            "created_at": utc_now(),
            "targets": targets,
            "profile": profile,
            "ports": ports,
            "normalized_path": self._rel(normalized_path),
            "scan_dir": self._rel(out_dir),
            "versions": self._version_snapshot(),
        }
        self._save_meta(meta)
        stats = normalized.get("stats") or {}
        result = {
            "ok": True,
            "scan_id": scan_id,
            "profile": profile,
            "targets": targets,
            "status": _scan_status(stats),
            "hosts_up": int(stats.get("hosts_up") or 0),
            "hosts_down": int(stats.get("hosts_down") or 0),
            "services_open": int(stats.get("services_open") or 0),
            "summary": stats,
            "hosts": hosts,
            "artifacts": {"normalized": meta["normalized_path"]},
            "versions": meta["versions"],
            "next": "Call redteam_match_assets with this scan_id.",
        }
        if truncated:
            result["services_truncated"] = True
        return result

    # ---------- vulnerability correlation ----------

    def _priority_candidates(self, candidates: list[dict[str, Any]], max_results: int) -> list[dict[str, Any]]:
        def key(item: dict[str, Any]) -> tuple[Any, ...]:
            templates = item.get("nuclei_templates") or []
            edb = item.get("exploit_refs") or []
            best_sev = min((SEVERITY_ORDER.get(str(t.get("severity", "info")).lower(), 9) for t in templates), default=9)
            return (
                0 if templates else 1,
                best_sev,
                0 if edb else 1,
                CONFIDENCE_ORDER.get(str(item.get("confidence", "low")).lower(), 9),
                str(item.get("cve_id", "")),
            )

        selected: list[dict[str, Any]] = []
        for item in sorted(candidates, key=key)[:max_results]:
            templates = item.get("nuclei_templates") or []
            edb = item.get("exploit_refs") or []
            reasons = item.get("reasons") or []
            legacy = item.get("legacy") or {}
            selected.append(
                {
                    "cve_id": item.get("cve_id"),
                    "service": item.get("service_key"),
                    "product": " ".join(x for x in (str(item.get("product") or ""), str(item.get("version") or "")) if x).strip(),
                    "confidence": item.get("confidence"),
                    "stage": item.get("stage"),
                    "match_basis": [r.get("kind") for r in reasons][:3],
                    "app_guess": legacy.get("app_guess"),
                    "eol_status": legacy.get("eol_status"),
                    "legacy_score": int(legacy.get("legacy_score") or 0),
                    "legacy_reasons": legacy.get("legacy_reasons") or [],
                    "nuclei_templates": [
                        {
                            "template_id": t.get("template_id"),
                            "severity": t.get("severity"),
                            "auto_tier": t.get("auto_tier"),
                        }
                        for t in templates
                    ],
                    "edb_ids": [str(e.get("external_id")) for e in edb if e.get("external_id")],
                }
            )
        return selected

    def redteam_match_assets(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"scan_id", "max_results"})
        scan_id = self._validate_scan_id(args.get("scan_id"))
        meta = self._load_meta(scan_id)
        try:
            max_results = int(args.get("max_results", 15))
        except (TypeError, ValueError) as exc:
            raise BridgeError("max_results must be an integer", "invalid_argument") from exc
        if not 1 <= max_results <= 30:
            raise BridgeError("max_results must be between 1 and 30", "invalid_argument")
        assets_path = self._abs_under_workspace(str(meta.get("normalized_path") or ""))
        if not assets_path.is_file():
            raise BridgeError("normalized scan output is missing; re-run redteam_nmap_scan", "missing_output")
        candidates_path = self._candidates_path(scan_id)
        candidates_path.parent.mkdir(parents=True, exist_ok=True)
        cli = [
            str(self._script("vulnkb/match_assets.py")),
            "--assets", str(assets_path),
            "--out", str(candidates_path),
            "--scan-id", scan_id,
            "--task-id", "artex-mcp",
        ]
        self._run_cli(cli, timeout=180)
        data = self._read_json(candidates_path, "candidate output")
        candidates = data.get("candidates") or []
        # A previous plan is now stale because candidates were rebuilt.
        plan_path = self._plan_path(scan_id)
        invalidated = False
        if plan_path.exists():
            plan_path.unlink()
            invalidated = True
        meta["candidates_path"] = self._rel(candidates_path)
        meta["matched_at"] = utc_now()
        meta["plan_path"] = None
        self._save_meta(meta)

        candidate_service_keys = {str(c.get("service_key")) for c in candidates if c.get("service_key")}
        try:
            normalized = self._read_json(assets_path, "normalized Nmap output")
        except BridgeError:
            normalized = {}
        unmatched: list[dict[str, Any]] = []
        for host in normalized.get("hosts", []) or []:
            for svc in host.get("services", []) or []:
                if str(svc.get("state", "open")).lower() != "open":
                    continue
                service_key = f"{host.get('ip')}:{svc.get('port')}/{svc.get('protocol', 'tcp')}"
                if service_key not in candidate_service_keys:
                    unmatched.append(
                        {
                            "service": service_key,
                            "service_name": svc.get("service", ""),
                            "product": svc.get("product", ""),
                            "version": svc.get("version", ""),
                        }
                    )
        summary = data.get("summary") or {}
        priority = self._priority_candidates(candidates, max_results)
        services_doc = data.get("services") or []
        cves_by_service: dict[str, list[str]] = {}
        for c in candidates:
            key = str(c.get("service_key") or "")
            cid = str(c.get("cve_id") or "")
            if key and cid:
                cves_by_service.setdefault(key, [])
                if cid not in cves_by_service[key]:
                    cves_by_service[key].append(cid)
        legacy_services: list[dict[str, Any]] = []
        for s in services_doc[:30]:
            key = str(s.get("service_key") or "")
            legacy_services.append(
                {
                    "service": key,
                    "ip": s.get("ip"),
                    "port": s.get("port"),
                    "protocol": s.get("protocol"),
                    "service_name": s.get("service"),
                    "product": s.get("product"),
                    "version": s.get("version"),
                    "app_guess": s.get("app_guess"),
                    "app_category": s.get("app_category"),
                    "app_confidence": s.get("app_confidence"),
                    "version_guess": s.get("version_guess"),
                    "eol_status": s.get("eol_status"),
                    "eol_date": s.get("eol_date"),
                    "eol_cycle": s.get("eol_cycle"),
                    "legacy_score": int(s.get("legacy_score") or 0),
                    "legacy_reasons": s.get("legacy_reasons") or [],
                    "cve_candidates": cves_by_service.get(key, [])[:5],
                    "cve_candidate_count": int(s.get("cve_candidate_count") or 0),
                    "nuclei_templates": [
                        {
                            "template_id": t.get("template_id"),
                            "auto_tier": t.get("auto_tier"),
                            "severity": t.get("severity"),
                        }
                        for t in (s.get("nuclei_templates") or [])[:8]
                    ],
                }
            )
        legacy_total = len(services_doc)
        next_step = (
            "Call redteam_plan_nuclei with this scan_id to select risk-tiered templates; "
            "unmatched services need manual review or a different detection method."
            if any(p.get("nuclei_templates") for p in priority)
            else "No Nuclei-linked candidates; review the priority list and unmatched services manually."
        )
        if legacy_total:
            next_step += " legacy_services lists fingerprinted apps/old systems sorted by legacy_score; call redteam_plan_nuclei to include their templates."
        return {
            "ok": True,
            "scan_id": scan_id,
            "summary": summary,
            "priority_candidates": priority,
            "legacy_services": legacy_services,
            "legacy_services_total": legacy_total,
            "legacy_services_eol": sum(1 for s in services_doc if s.get("eol_status") == "eol"),
            "unmatched_services": unmatched[:20],
            "unmatched_services_total": len(unmatched),
            "artifacts": {"candidates": meta["candidates_path"]},
            "plan_invalidated": invalidated,
            "next": next_step,
        }

    # ---------- Nuclei plan / run ----------

    def _validate_plan_tiers(self, plan: dict[str, Any]) -> None:
        allowed = set(self.cfg.allowed_tiers)
        for batch in plan.get("batches") or []:
            for template in batch.get("templates") or []:
                tier = str(template.get("auto_tier") or "")
                if tier not in allowed:
                    raise BridgeError(
                        f"plan contains template tier {tier!r}, which is not enabled by the bridge policy",
                        "policy_denied",
                    )

    def _require_fixed_port(self, host: str, port: int, label: str) -> None:
        allowed = allowed_ports_for_host(self.cfg.scope_ports, host)
        if allowed is not None and port not in allowed:
            raise BridgeError(
                f"{label} requires port {port} on {host}, which is outside the operator-approved port scope",
                "scope_denied",
            )

    def _validate_plan_scope_ports(self, plan: dict[str, Any]) -> None:
        for batch in plan.get("batches") or []:
            target = str(batch.get("target") or "").strip()
            if not target:
                continue
            # Plan targets are normally URLs, but older plans and fixtures may
            # carry a bare "host:port"; parse both without guessing a scheme.
            raw_target = target if "://" in target else "//" + target
            parsed = urllib.parse.urlsplit(raw_target)
            host = parsed.hostname or ""
            if not host:
                raise BridgeError(f"Nuclei plan target {target!r} has no host", "policy_denied")
            validate_targets([host], self.cfg.allowed_scopes, 1)
            try:
                port = parsed.port
            except ValueError as exc:
                raise BridgeError(
                    f"Nuclei plan target {target!r} has an invalid port", "policy_denied"
                ) from exc
            if port is None:
                port = 443 if parsed.scheme == "https" else 80
            self._require_fixed_port(host, port, "Nuclei plan target")

    def redteam_plan_nuclei(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"scan_id"})
        scan_id = self._validate_scan_id(args.get("scan_id"))
        meta = self._load_meta(scan_id)
        candidates_rel = meta.get("candidates_path")
        if not candidates_rel:
            raise BridgeError("no candidates for this scan; call redteam_match_assets first", "not_found")
        candidates_path = self._abs_under_workspace(str(candidates_rel))
        if not candidates_path.is_file():
            raise BridgeError("candidate output is missing; call redteam_match_assets again", "missing_output")
        plan_path = self._plan_path(scan_id)
        plan_path.parent.mkdir(parents=True, exist_ok=True)
        cli = [
            str(self._script("nuclei/plan_nuclei.py")),
            "--candidates-json", str(candidates_path),
            "--out", str(plan_path),
            "--task-id", "artex-mcp",
        ]
        if "needs-approval" in self.cfg.allowed_tiers:
            cli.append("--include-needs-approval")
        if "exploit-approved" in self.cfg.allowed_tiers:
            cli.append("--include-exploit-approved")
        self._run_cli(cli, timeout=120)
        plan = self._read_json(plan_path, "Nuclei plan")
        self._validate_plan_tiers(plan)
        self._validate_plan_scope_ports(plan)
        meta["plan_path"] = self._rel(plan_path)
        meta["planned_at"] = utc_now()
        meta["planned_tiers"] = sorted(self.cfg.allowed_tiers)
        self._save_meta(meta)
        batches: list[dict[str, Any]] = []
        for batch in (plan.get("batches") or [])[:50]:
            batches.append(
                {
                    "batch_id": batch.get("batch_id"),
                    "lane": batch.get("lane"),
                    "target": batch.get("target"),
                    "template_ids": batch.get("template_ids") or [],
                    "highest_risk_tier": batch.get("highest_risk_tier"),
                }
            )
        total_batches = len(plan.get("batches") or [])
        next_step = (
            "Call redteam_run_nuclei with this scan_id."
            if total_batches
            else "No eligible Nuclei templates were selected; do not run a broad template scan; review manual leads."
        )
        return {
            "ok": True,
            "scan_id": scan_id,
            "allowed_tiers": sorted(self.cfg.allowed_tiers),
            "selection": plan.get("selection") or {},
            "summary": plan.get("summary") or {},
            "batches": batches,
            "batch_count": total_batches,
            "batches_truncated": total_batches > len(batches),
            "artifacts": {"plan": meta["plan_path"]},
            "versions": self._version_snapshot(),
            "next": next_step,
        }

    def _evidence_query(self, run_id: str, limit: int) -> list[sqlite3.Row]:
        conn = self._connect_db()
        try:
            return conn.execute(
                """SELECT run_id,batch_id,line_number,scan_id,template_id,template_path,name,severity,
                          result_type,host,matched_at,ip,port,url,matcher_name,extracted_results_json,
                          has_request,has_response,request_sha256,response_sha256,raw_jsonl_path,
                          raw_line_sha256,status,created_at
                   FROM nuclei_evidence WHERE run_id=? ORDER BY batch_id,line_number LIMIT ?""",
                (run_id, limit),
            ).fetchall()
        except sqlite3.Error as exc:
            raise BridgeError(f"cannot query evidence: {exc}", "db_error") from exc
        finally:
            conn.close()

    def _evidence_brief(self, row: sqlite3.Row) -> dict[str, Any]:
        try:
            extracted = json.loads(row["extracted_results_json"] or "[]")
        except json.JSONDecodeError:
            extracted = []
        evidence_id = f"{row['run_id']}:{row['batch_id']}:{row['line_number']}"
        return {
            "evidence_id": evidence_id,
            "evidence_ref": f"nuclei:{evidence_id}",
            "template_id": row["template_id"],
            "name": row["name"],
            "severity": row["severity"],
            "matched_at": row["matched_at"],
            "ip": row["ip"],
            "port": row["port"],
            "matcher_name": row["matcher_name"],
            "extracted_results": extracted,
            "has_request": bool(row["has_request"]),
            "has_response": bool(row["has_response"]),
            "request_sha256": row["request_sha256"],
            "response_sha256": row["response_sha256"],
            "status": row["status"],
            "batch_id": row["batch_id"],
        }

    def redteam_run_nuclei(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"scan_id"})
        scan_id = self._validate_scan_id(args.get("scan_id"))
        meta = self._load_meta(scan_id)
        plan_rel = meta.get("plan_path")
        if not plan_rel:
            raise BridgeError("no Nuclei plan for this scan; call redteam_plan_nuclei first", "not_found")
        plan_path = self._abs_under_workspace(str(plan_rel))
        if not plan_path.is_file():
            raise BridgeError("Nuclei plan file is missing; call redteam_plan_nuclei again", "missing_output")
        plan = self._read_json(plan_path, "Nuclei plan")
        if plan.get("scan_id") != scan_id:
            raise BridgeError("Nuclei plan does not belong to this scan_id", "invalid_state")
        self._validate_plan_tiers(plan)
        self._validate_plan_scope_ports(plan)
        if not (plan.get("batches") or []):
            return {
                "ok": True,
                "scan_id": scan_id,
                "status": "skipped_no_templates",
                "run_id": None,
                "run_dir": None,
                "total_results": 0,
                "hits": [],
                "batch_failures": [],
                "reason": (
                    "Nuclei plan has no eligible templates; review manual leads and record a coverage gap "
                    "instead of running a broad template scan."
                ),
                "plan": {
                    "plan_path": plan_rel,
                    "summary": plan.get("summary") or {},
                    "selection": plan.get("selection") or {},
                },
                "artifacts": {"plan": plan_rel},
                "versions": self._version_snapshot(),
                "next": (
                    "Do not call redteam_run_nuclei again for this plan and do not call redteam_get_evidence "
                    "without a run_id. Refresh campaign state to record the coverage gap."
                ),
            }
        run_id = f"{scan_id}-run-{_compact_ts()}-{secrets.token_hex(2)}"
        if not RUN_ID_RE.fullmatch(run_id):
            raise BridgeError("generated run_id is invalid", "internal_error")
        run_dir = self.workspace / "redteam" / "nuclei" / "runs" / run_id
        cli = [
            str(self._script("nuclei/run_nuclei.py")),
            "--plan", str(plan_path),
            "--run-dir", str(run_dir),
            "--docker-image", self.cfg.nuclei_image,
            "--rate-limit", str(self.cfg.nuclei_rate_limit),
            "--concurrency", str(self.cfg.nuclei_concurrency),
            "--bulk-size", "1",
            "--template-timeout", "10",
            "--retries", "0",
            "--batch-timeout", str(self.cfg.nuclei_batch_timeout),
        ]
        cp = self._run_cli(cli, timeout=self.cfg.nuclei_timeout, allow_codes=(0, 2))
        run_json_path = run_dir / "run.json"
        if not run_json_path.is_file():
            raise BridgeError(
                "Nuclei run produced no run.json"
                + (f": {_tail(cp.stderr or cp.stdout)}" if cp.stderr or cp.stdout else ""),
                "missing_output",
            )
        run_info = self._read_json(run_json_path, "Nuclei run summary")
        rows = self._evidence_query(run_id, 50)
        hits = [self._evidence_brief(row) for row in rows]
        failures = [
            {
                "batch_id": b.get("batch_id"),
                "target": b.get("target"),
                "exit_code": b.get("exit_code"),
                "stderr_tail": _tail(b.get("stderr_tail"), 400),
            }
            for b in (run_info.get("batches") or [])
            if b.get("exit_code") not in (0, None)
        ]
        meta["last_run_id"] = run_id
        meta["last_run_dir"] = self._rel(run_dir)
        meta["last_run_at"] = utc_now()
        self._save_meta(meta)
        next_step = (
            "Call redteam_get_evidence to inspect proof excerpts, then independently verify any hit. "
            "Call redteam_campaign_sync to refresh the campaign state. Hits remain observed_unverified."
            if hits
            else "No Nuclei hits. Refresh the campaign state and consider manual validation of strong service clues; "
            "do not conclude the target is safe from missing template coverage."
        )
        return {
            "ok": not failures,
            "scan_id": scan_id,
            "run_id": run_id,
            "mode": run_info.get("mode"),
            "total_batches": run_info.get("total_batches"),
            "total_results": run_info.get("total_results"),
            "hits": hits,
            "hits_truncated": len(rows) >= 50,
            "batch_failures": failures,
            "artifacts": {"run_dir": meta["last_run_dir"]},
            "versions": self._version_snapshot(),
            "next": next_step,
        }

    def _read_raw_excerpts(self, raw_path: str, line_number: int) -> dict[str, Any]:
        runs_root = (self.workspace / "redteam" / "nuclei" / "runs").resolve()
        try:
            path = Path(raw_path).resolve()
            path.relative_to(runs_root)
        except (OSError, ValueError):
            return {"excerpt_error": "raw JSONL path is outside the workspace runs directory"}
        if not path.is_file() or line_number < 1:
            return {"excerpt_error": "raw JSONL file or line is unavailable"}
        try:
            line = ""
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                for index, current in enumerate(fh, 1):
                    if index == line_number:
                        line = current
                        break
            if not line:
                return {"excerpt_error": "raw JSONL line not found"}
            obj = json.loads(line)
        except (OSError, json.JSONDecodeError) as exc:
            return {"excerpt_error": f"cannot read raw JSONL: {exc}"}
        out: dict[str, Any] = {}
        limit = self.cfg.max_excerpt_chars
        for key in ("request", "response"):
            value = obj.get(key)
            if isinstance(value, str) and value:
                out[f"{key}_excerpt"] = value if len(value) <= limit else value[:limit] + "\n...[truncated]"
        if obj.get("extracted-results"):
            out["raw_extracted_results"] = obj.get("extracted-results")
        return out

    def _run_scan_id(self, run_id: str) -> str | None:
        conn = self._connect_db()
        try:
            row = conn.execute(
                "SELECT scan_id FROM nuclei_run WHERE run_id=?", (run_id,)
            ).fetchone()
            return None if row is None else str(row["scan_id"] or "")
        except sqlite3.Error as exc:
            raise BridgeError(f"cannot query Nuclei run: {exc}", "db_error") from exc
        finally:
            conn.close()

    def redteam_register_evidence(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(
            args,
            {
                "scan_id", "host", "port", "protocol", "kind", "summary",
                "transcript", "transcript_base64", "declared_sha256", "tool",
            },
        )
        scan_id = self._validate_scan_id(args.get("scan_id"))
        self._load_meta(scan_id)
        try:
            result = evidence_registry.register_evidence(
                scan_id,
                str(args.get("host") or "").strip(),
                args.get("port"),
                str(args.get("protocol") or "").strip(),
                str(args.get("kind") or "").strip(),
                str(args.get("summary") or ""),
                transcript=args.get("transcript"),
                transcript_base64=args.get("transcript_base64"),
                declared_sha256=str(args.get("declared_sha256") or ""),
                tool=str(args.get("tool") or ""),
                db_path=self.cfg.db_path,
            )
        except ValueError as exc:
            raise BridgeError(str(exc), "invalid_argument") from exc
        result["scan_id"] = scan_id
        result["status"] = "registered"
        result["next"] = (
            "Cite evidence_ref in redteam_record_capability; the capability remains claimed "
            "until an operator confirms it."
        )
        return result

    def redteam_ad_readonly(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(
            args,
            {"scan_id", "host", "mode", "domain", "base_dn", "share", "limit", "store_evidence"},
        )
        scan_id = self._validate_scan_id(args.get("scan_id"))
        host = str(args.get("host") or "").strip()
        validate_targets([host], self.cfg.allowed_scopes, 1)
        self._load_meta(scan_id)
        conn = self._connect_db()
        try:
            member = conn.execute(
                "SELECT 1 FROM campaign_host WHERE campaign_id=? AND ip=? LIMIT 1", (scan_id, host)
            ).fetchone()
        finally:
            conn.close()
        if member is None:
            raise BridgeError(
                "host is not part of this scan campaign; call redteam_campaign_sync first",
                "invalid_argument",
            )
        if not (self.cfg.ad_username and self.cfg.ad_password and self.cfg.ad_worker_mode):
            raise BridgeError(
                "AD read-only is not configured; set REDTEAM_AD_USERNAME, REDTEAM_AD_PASSWORD and "
                "REDTEAM_AD_WORKER_IMAGE (preferred) or REDTEAM_AD_CONTAINER before starting the bridge",
                "config_error",
            )
        mode = str(args.get("mode") or "overview").strip().lower()
        if mode not in {
            "overview", "users", "groups", "kerberos-clues", "ldapdomaindump", "smb-shares", "all",
        }:
            raise BridgeError(
                "mode must be overview, users, groups, kerberos-clues, ldapdomaindump, smb-shares, or all",
                "invalid_argument",
            )
        if mode == "smb-shares":
            self._require_fixed_port(host, 445, "AD SMB share listing")
        elif mode == "all":
            self._require_fixed_port(host, 389, "AD LDAP read")
            self._require_fixed_port(host, 445, "AD SMB share listing")
        else:
            self._require_fixed_port(host, 389, "AD LDAP read")
        try:
            limit = int(args.get("limit", 200))
        except (TypeError, ValueError) as exc:
            raise BridgeError("limit must be an integer", "invalid_argument") from exc
        if not 1 <= limit <= 500:
            raise BridgeError("limit must be between 1 and 500", "invalid_argument")
        store_evidence = args.get("store_evidence", True)
        if not isinstance(store_evidence, bool):
            raise BridgeError("store_evidence must be a boolean", "invalid_argument")
        domain = str(args.get("domain") or self.cfg.ad_domain or "").strip()
        base_dn = str(args.get("base_dn") or "").strip()
        if mode != "smb-shares" and not domain and not base_dn:
            raise BridgeError(
                "domain or base_dn is required for LDAP modes; set REDTEAM_AD_DOMAIN or pass domain",
                "invalid_argument",
            )
        request = {
            "mode": mode,
            "domain": domain,
            "base_dn": base_dn,
            "dc_ip": host,
            "smb_target": host,
            "share": str(args.get("share") or ""),
            "username": self.cfg.ad_username,
            "password": self.cfg.ad_password,
            "limit": limit,
        }
        try:
            result = run_ad_readonly.run_request(
                request, container=self.cfg.ad_container, image=self.cfg.ad_worker_image, timeout=120
            )
        except Exception as exc:
            raise BridgeError(f"AD read-only failed: {exc}", "ad_error") from exc
        if not result.get("ok"):
            raise BridgeError(str(result.get("error") or "AD read-only failed"), "ad_error")
        if store_evidence:
            transcript = json.dumps(result, ensure_ascii=False)
            encoded = transcript.encode("utf-8")
            if len(encoded) > 60 * 1024:
                transcript = encoded[:60 * 1024].decode("utf-8", errors="replace") + "\n...[truncated]"
            try:
                ev = evidence_registry.register_evidence(
                    scan_id, host, 445 if mode == "smb-shares" else 389, "tcp",
                    "command_output", f"AD read-only {mode} via redteam bridge",
                    transcript=transcript, tool="redteam_ad_readonly", db_path=self.cfg.db_path,
                )
            except ValueError as exc:
                raise BridgeError(
                    f"AD read-only succeeded but evidence registration failed: {exc}", "internal_error"
                ) from exc
            result["evidence_id"] = ev["evidence_id"]
            result["evidence_ref"] = ev["evidence_ref"]
            result["evidence_sha256"] = ev["sha256"]
        result["scan_id"] = scan_id
        result["host"] = host
        result["mode"] = mode
        result["versions"] = self._version_snapshot()
        result["next"] = (
            "AD read-only output is unverified context; cite evidence_ref or record reviewed "
            "findings/capabilities through the normal workflow."
        )
        return result

    def _smb_credentials_for(self, host: str) -> tuple[dict[str, str] | None, str]:
        credentials = self.cfg.smb_credentials.get(host)
        if credentials:
            return credentials, "host-profile"
        if self.cfg.smb_username and self.cfg.smb_password:
            return {
                "username": self.cfg.smb_username,
                "password": self.cfg.smb_password,
            }, "smb-fallback"
        if self.cfg.ad_username and self.cfg.ad_password:
            return {
                "username": self.cfg.ad_username,
                "password": self.cfg.ad_password,
            }, "ad-fallback"
        return None, ""

    def redteam_smb_readonly(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"scan_id", "host", "mode", "share", "limit", "store_evidence"})
        scan_id = self._validate_scan_id(args.get("scan_id"))
        host = str(args.get("host") or "").strip()
        validate_targets([host], self.cfg.allowed_scopes, 1)
        self._load_meta(scan_id)
        conn = self._connect_db()
        try:
            member = conn.execute(
                "SELECT 1 FROM campaign_host WHERE campaign_id=? AND ip=? LIMIT 1", (scan_id, host)
            ).fetchone()
        finally:
            conn.close()
        if member is None:
            raise BridgeError(
                "host is not part of this scan campaign; call redteam_campaign_sync first",
                "invalid_argument",
            )
        if not self.cfg.ad_worker_mode:
            raise BridgeError(
                "SMB worker is not configured; set REDTEAM_AD_WORKER_IMAGE (preferred) or "
                "REDTEAM_AD_CONTAINER before starting bridge",
                "config_error",
            )
        mode = str(args.get("mode") or "shares").strip().lower()
        if mode not in {"shares", "samr", "acl"}:
            raise BridgeError("mode must be shares, samr, or acl", "invalid_argument")
        self._require_fixed_port(host, 445, "SMB read-only")
        share = str(args.get("share") or "").strip()
        if share and (
            len(share) > 128
            or share in {".", ".."}
            or any(ch in share for ch in ("\\", "/", "\x00"))
        ):
            raise BridgeError("share must be a simple share name", "invalid_argument")
        credentials, credential_source = self._smb_credentials_for(host)
        if not credentials:
            raise BridgeError(
                "no SMB credentials for this host; set REDTEAM_SMB_CREDENTIALS_FILE or "
                "REDTEAM_SMB_USERNAME/REDTEAM_SMB_PASSWORD before starting the bridge",
                "config_error",
            )
        try:
            limit = int(args.get("limit", 200))
        except (TypeError, ValueError) as exc:
            raise BridgeError("limit must be an integer", "invalid_argument") from exc
        if not 1 <= limit <= 500:
            raise BridgeError("limit must be between 1 and 500", "invalid_argument")
        store_evidence = args.get("store_evidence", True)
        if not isinstance(store_evidence, bool):
            raise BridgeError("store_evidence must be a boolean", "invalid_argument")
        request = {
            "mode": {"shares": "smb-shares", "samr": "samr-enum", "acl": "smb-acl"}[mode],
            "smb_target": host,
            "share": share,
            "username": credentials["username"],
            "password": credentials["password"],
            "limit": limit,
        }
        try:
            result = run_ad_readonly.run_request(
                request, container=self.cfg.ad_container, image=self.cfg.ad_worker_image, timeout=120
            )
        except Exception as exc:
            raise BridgeError(f"SMB read-only failed: {exc}", "smb_error") from exc
        if not result.get("ok"):
            raise BridgeError(str(result.get("error") or "SMB read-only failed"), "smb_error")
        if store_evidence:
            transcript = json.dumps(result, ensure_ascii=False)
            encoded = transcript.encode("utf-8")
            if len(encoded) > 60 * 1024:
                transcript = encoded[:60 * 1024].decode("utf-8", errors="replace") + "\n...[truncated]"
            try:
                ev = evidence_registry.register_evidence(
                    scan_id, host, 445, "tcp", "command_output",
                    f"SMB read-only {mode} on {host} via redteam bridge",
                    transcript=transcript, tool="redteam_smb_readonly", db_path=self.cfg.db_path,
                )
            except ValueError as exc:
                raise BridgeError(
                    f"SMB read-only succeeded but evidence registration failed: {exc}", "internal_error"
                ) from exc
            result["evidence_id"] = ev["evidence_id"]
            result["evidence_ref"] = ev["evidence_ref"]
            result["evidence_sha256"] = ev["sha256"]
        result["scan_id"] = scan_id
        result["host"] = host
        result["mode"] = mode
        result["credential_source"] = credential_source
        result["versions"] = self._version_snapshot()
        result["next"] = (
            "SMB output is read-only inventory; confirm access and record reviewed capabilities/findings."
        )
        return result

    def redteam_smb_security(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"scan_id", "host", "store_evidence"})
        scan_id = self._validate_scan_id(args.get("scan_id"))
        host = str(args.get("host") or "").strip()
        validate_targets([host], self.cfg.allowed_scopes, 1)
        self._load_meta(scan_id)
        conn = self._connect_db()
        try:
            member = conn.execute(
                "SELECT 1 FROM campaign_host WHERE campaign_id=? AND ip=? LIMIT 1", (scan_id, host)
            ).fetchone()
        finally:
            conn.close()
        if member is None:
            raise BridgeError(
                "host is not part of this scan campaign; call redteam_campaign_sync first",
                "invalid_argument",
            )
        store_evidence = args.get("store_evidence", True)
        if not isinstance(store_evidence, bool):
            raise BridgeError("store_evidence must be a boolean", "invalid_argument")
        self._require_fixed_port(host, 445, "SMB security probe")
        out_dir = (
            self.workspace / "redteam" / "scans" / scan_id
            / f"smb-security-{_compact_ts()}-{secrets.token_hex(2)}"
        )
        out_dir.mkdir(parents=True, exist_ok=False)
        cli = [
            str(self._script("scan-node/nmap_runner.py")),
            "--targets", host,
            "--scope", *[str(scope) for scope in self.cfg.allowed_scopes],
            "--profile", "service",
            "--ports", "445",
            "--scripts", "smb2-security-mode,smb2-capabilities",
            "--max-rate", str(min(self.cfg.nmap_rate, self.cfg.max_rate)),
            "--timeout", str(min(self.cfg.nmap_timeout, 120)),
            "--no-os",
            "--out-dir", str(out_dir),
            "--name", "smb-security",
            "--nmap", self._nmap_exe(),
        ]
        self._run_cli(cli, timeout=min(self.cfg.nmap_timeout, 120) + 30)
        normalized_path = out_dir / "smb-security.normalized.json"
        if not normalized_path.is_file():
            raise BridgeError(
                "SMB security probe completed but produced no normalized output", "missing_output"
            )
        normalized = self._read_json(normalized_path, "normalized SMB security output")
        result = windows_services.analyze_smb_security(normalized)
        result["scan_id"] = scan_id
        result["host"] = host
        result["versions"] = self._version_snapshot()
        result["artifacts"] = {"normalized": self._rel(normalized_path)}
        if store_evidence:
            transcript = json.dumps(result, ensure_ascii=False)
            encoded = transcript.encode("utf-8")
            if len(encoded) > 60 * 1024:
                transcript = encoded[:60 * 1024].decode("utf-8", errors="replace") + "\n...[truncated]"
            try:
                ev = evidence_registry.register_evidence(
                    scan_id, host, 445, "tcp", "command_output",
                    f"SMB2 security-mode probe on {host} via redteam bridge",
                    transcript=transcript, tool="redteam_smb_security", db_path=self.cfg.db_path,
                )
            except ValueError as exc:
                raise BridgeError(
                    f"SMB security probe succeeded but evidence registration failed: {exc}",
                    "internal_error",
                ) from exc
            result["evidence_id"] = ev["evidence_id"]
            result["evidence_ref"] = ev["evidence_ref"]
            result["evidence_sha256"] = ev["sha256"]
        result["next"] = (
            "SMB signing result is a configuration observation, not an exploit; "
            "review it as a lead and cite evidence_ref if recording a finding/capability."
        )
        return result

    def redteam_windows_services(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"scan_id"})
        scan_id = self._validate_scan_id(args.get("scan_id"))
        meta = self._load_meta(scan_id)
        normalized_path = self._abs_under_workspace(str(meta.get("normalized_path") or ""))
        if not normalized_path.is_file():
            raise BridgeError(
                "normalized scan output is missing; re-run redteam_nmap_scan", "missing_output"
            )
        normalized = self._read_json(normalized_path, "normalized Nmap output")
        result = windows_services.analyze(normalized)
        if not result.get("hosts"):
            result["status"] = "no_hosts"
        elif not result["summary"].get("exposure_counts"):
            result["status"] = "no_windows_services"
        else:
            result["status"] = "exposures_found"
        result["scan_id"] = scan_id
        result["versions"] = self._version_snapshot()
        result["next"] = (
            "Service exposure is an inventory, not a finding; confirm with scoped, reviewed "
            "checks and register evidence for any capability or finding."
        )
        return result

    def redteam_get_evidence(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"scan_id", "run_id", "evidence_id", "include_excerpts", "max_items"})
        scan_id = self._validate_scan_id(args.get("scan_id"))
        meta = self._load_meta(scan_id)
        include_excerpts = args.get("include_excerpts", True)
        if not isinstance(include_excerpts, bool):
            raise BridgeError("include_excerpts must be a boolean", "invalid_argument")
        try:
            max_items = int(args.get("max_items", 5))
        except (TypeError, ValueError) as exc:
            raise BridgeError("max_items must be an integer", "invalid_argument") from exc
        max_items = max(1, min(max_items, self.cfg.max_evidence_items, 20))
        raw_evidence_id = str(args.get("evidence_id") or "").strip()
        if raw_evidence_id:
            if args.get("run_id"):
                raise BridgeError("evidence_id and run_id are mutually exclusive", "invalid_argument")
            evidence_id = raw_evidence_id
            if evidence_id.startswith("evidence:"):
                evidence_id = evidence_id.split(":", 1)[1]
            try:
                item = evidence_registry.get_evidence(evidence_id, self.cfg.db_path)
            except ValueError as exc:
                raise BridgeError(str(exc), "not_found") from exc
            belongs = (
                item.get("scan_id") == scan_id or item.get("campaign_id") == scan_id
            )
            if not belongs:
                raise BridgeError("evidence does not belong to this scan_id", "invalid_state")
            if not include_excerpts:
                item.pop("transcript_excerpt", None)
            return {
                "ok": True,
                "scan_id": scan_id,
                "status": "evidence",
                "evidence_id": evidence_id,
                "evidence_ref": item.get("evidence_ref"),
                "run_id": None,
                "evidence": [item],
                "evidence_returned": 1,
                "include_excerpts": include_excerpts,
                "notes": [
                    "Generic evidence is bridge-owned and hash-backed; only a redacted excerpt is returned.",
                ],
                "next": (
                    "Cite evidence_ref in redteam_record_capability (claimed); operator confirmation "
                    "is still required before it unlocks chains."
                ),
            }
        raw_run_id = args.get("run_id")
        run_id = str(raw_run_id or meta.get("last_run_id") or "").strip()
        if not run_id:
            return {
                "ok": True,
                "scan_id": scan_id,
                "status": "no_run",
                "run_id": None,
                "evidence": [],
                "evidence_returned": 0,
                "include_excerpts": include_excerpts,
                "reason": "No Nuclei run is recorded for this scan; there is no evidence to inspect.",
                "notes": [
                    "Do not retry redteam_get_evidence without a run_id.",
                    "No run or no eligible templates is a coverage gap, not evidence that the target is safe.",
                ],
                "next": "Record the coverage gap in the campaign and review manual service/candidate leads.",
            }
        if not RUN_ID_RE.fullmatch(run_id):
            raise BridgeError("invalid run_id", "invalid_argument")
        run_scan_id = self._run_scan_id(run_id)
        if run_scan_id is None:
            raise BridgeError(f"run_id {run_id!r} was not found", "not_found")
        if run_scan_id and run_scan_id != scan_id:
            raise BridgeError("run_id does not belong to this scan_id", "invalid_state")
        rows = self._evidence_query(run_id, max_items)
        evidence: list[dict[str, Any]] = []
        for row in rows:
            item = self._evidence_brief(row)
            item["raw_line_sha256"] = row["raw_line_sha256"]
            if include_excerpts:
                item.update(self._read_raw_excerpts(str(row["raw_jsonl_path"] or ""), int(row["line_number"] or 0)))
            evidence.append(item)
        return {
            "ok": True,
            "scan_id": scan_id,
            "status": "ready" if evidence else "no_evidence",
            "run_id": run_id,
            "evidence": evidence,
            "evidence_returned": len(evidence),
            "include_excerpts": include_excerpts,
            "notes": [
                "Nuclei evidence is observed_unverified; confirm the actual response matches the vulnerability question.",
                "A template match or extracted version string alone may be insufficient proof.",
            ],
            "next": "If a hit is independently confirmed, record verification and any capability in ARTEX; otherwise continue triage.",
        }

    # ---------- campaign ----------

    def _campaign_exists(self, campaign_id: str) -> bool:
        assert self.cfg.db_path is not None
        if not self.cfg.db_path.is_file():
            return False
        try:
            conn = sqlite3.connect(str(self.cfg.db_path), timeout=15)
            try:
                row = conn.execute(
                    "SELECT 1 FROM campaign_scan WHERE campaign_id=? LIMIT 1", (campaign_id,)
                ).fetchone()
                return row is not None
            finally:
                conn.close()
        except sqlite3.Error:
            return False

    def _summarize_campaign(self, state: dict[str, Any]) -> dict[str, Any]:
        hosts = []
        for host in (state.get("hosts") or [])[:50]:
            hosts.append(
                {
                    "ip": host.get("ip"),
                    "hostname": host.get("hostname", ""),
                    "status": host.get("status"),
                    "open_ports": host.get("open_ports"),
                    "candidate_count": host.get("candidate_count"),
                    "evidence_count": host.get("evidence_count"),
                    "updated_at": host.get("updated_at"),
                }
            )
        steps = [
            {
                "id": s.get("id"),
                "created_at": s.get("created_at"),
                "phase": s.get("phase"),
                "action": s.get("action"),
                "subject": s.get("subject"),
                "status": s.get("status"),
                "detail": s.get("detail"),
            }
            for s in (state.get("steps") or [])[-10:]
        ]
        return {
            "campaign_id": state.get("campaign_id"),
            "summary": state.get("summary") or {},
            "hosts": hosts,
            "recent_steps": steps,
            "coverage_gaps": (state.get("coverage_gaps") or [])[:50],
            "allowed_next_states_note": "Only evidence-backed stages should advance beyond nuclei_observed.",
        }

    def redteam_campaign_sync(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"scan_id"})
        scan_id = self._validate_scan_id(args.get("scan_id"))
        meta = self._load_meta(scan_id)
        assets_rel = meta.get("normalized_path")
        candidates_rel = meta.get("candidates_path")
        if not assets_rel or not candidates_rel:
            raise BridgeError("scan/matching is incomplete; call redteam_match_assets first", "not_found")
        assets_path = self._abs_under_workspace(str(assets_rel))
        candidates_path = self._abs_under_workspace(str(candidates_rel))
        plan_path: Path | None = None
        plan_rel = meta.get("plan_path")
        if plan_rel:
            candidate_plan = self._abs_under_workspace(str(plan_rel))
            if candidate_plan.is_file():
                plan_path = candidate_plan
        plan_args = ["--plan", str(plan_path)] if plan_path else []
        target_list = [str(t) for t in (meta.get("targets") or []) if str(t).strip()]
        targets_args = ["--targets", ",".join(target_list)] if target_list else []
        script = str(self._script("campaign/campaign.py"))
        if self._campaign_exists(scan_id):
            cli = [script, "sync", "--campaign-id", scan_id, *plan_args]
            action = "sync"
        else:
            cli = [
                script, "init", "--campaign-id", scan_id,
                "--assets", str(assets_path),
                "--candidates", str(candidates_path),
                *plan_args, *targets_args,
            ]
            action = "init"
        cp = self._run_cli(cli, timeout=120)
        try:
            state = json.loads(cp.stdout)
        except json.JSONDecodeError as exc:
            raise BridgeError(f"campaign output is not JSON: {exc}", "invalid_output") from exc
        result = {"ok": True, "scan_id": scan_id, "action": action}
        result.update(self._summarize_campaign(state))
        result["versions"] = self._version_snapshot()
        result["next"] = (
            "Campaign is current to observed facts. Use evidence excerpts to verify hits before claiming access."
        )
        return result

    def redteam_campaign_status(self, args: dict[str, Any]) -> dict[str, Any]:
        _reject_unknown(args, {"scan_id"})
        scan_id = self._validate_scan_id(args.get("scan_id"))
        self._load_meta(scan_id)
        if not self._campaign_exists(scan_id):
            raise BridgeError("campaign not initialized; call redteam_campaign_sync first", "not_found")
        cp = self._run_cli(
            [str(self._script("campaign/campaign.py")), "show", "--campaign-id", scan_id],
            timeout=120,
        )
        try:
            state = json.loads(cp.stdout)
        except json.JSONDecodeError as exc:
            raise BridgeError(f"campaign output is not JSON: {exc}", "invalid_output") from exc
        result = {"ok": True, "scan_id": scan_id}
        result.update(self._summarize_campaign(state))
        result["versions"] = self._version_snapshot()
        return result

    # ---------- dispatch ----------

    def call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        funcs: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "redteam_nmap_scan": self.redteam_nmap_scan,
            "redteam_match_assets": self.redteam_match_assets,
            "redteam_plan_nuclei": self.redteam_plan_nuclei,
            "redteam_run_nuclei": self.redteam_run_nuclei,
            "redteam_get_evidence": self.redteam_get_evidence,
            "redteam_register_evidence": self.redteam_register_evidence,
            "redteam_ad_readonly": self.redteam_ad_readonly,
            "redteam_smb_readonly": self.redteam_smb_readonly,
            "redteam_smb_security": self.redteam_smb_security,
            "redteam_windows_services": self.redteam_windows_services,
            "redteam_campaign_sync": self.redteam_campaign_sync,
            "redteam_campaign_status": self.redteam_campaign_status,
            "redteam_l2_isolate": self.redteam_l2_isolate,
            "redteam_l2_restore": self.redteam_l2_restore,
            "redteam_capabilities": self.redteam_capabilities,
            "redteam_request_capability": self.redteam_request_capability,
            "redteam_record_capability": self.redteam_record_capability,
            "redteam_attack_state": self.redteam_attack_state,
        }
        if name not in funcs:
            raise BridgeError(f"unknown tool: {name}", "unknown_tool")
        if not isinstance(args, dict):
            raise BridgeError("tool arguments must be an object", "invalid_argument")
        if name in DISRUPTIVE_TOOLS and not self.cfg.allow_disruptive:
            raise BridgeError(
                "disruptive tools are disabled by default; set REDTEAM_ALLOW_DISRUPTIVE=1 "
                "or start the bridge with -AllowDisruptive for an explicitly approved lab",
                "policy_denied",
            )
        start = time.monotonic()
        is_write = name in WRITE_TOOLS
        if is_write:
            begin_error = self._audit(name, args, None, 0.0, phase="begin")
            if begin_error:
                raise BridgeError(
                    "audit log is not writable; refusing state-changing tool call. "
                    f"Check {self.audit_path}: {begin_error}",
                    "audit_error",
                )
        try:
            with self._lock:
                result = funcs[name](args)
        except BridgeError as exc:
            audit_error = self._audit(name, args, False, time.monotonic() - start, str(exc))
            if audit_error:
                raise BridgeError(
                    f"{exc} (audit write also failed: {audit_error})", exc.code
                ) from exc
            raise
        except Exception as exc:  # don't leak a traceback to the model
            audit_error = self._audit(
                name, args, False, time.monotonic() - start, f"internal error: {exc}"
            )
            message = f"internal bridge error: {type(exc).__name__}: {exc}"
            if audit_error:
                message += f" (audit write also failed: {audit_error})"
            raise BridgeError(message, "internal_error") from exc
        audit_error = self._audit(name, args, True, time.monotonic() - start)
        if audit_error:
            if isinstance(result, dict):
                result = dict(result)
                result["audit_ok"] = False
                result["audit_error"] = audit_error
                if is_write:
                    result["warning"] = (
                        "State-changing call completed, but the completion audit record could not "
                        "be written; check /health and the bridge stderr before trusting the audit trail."
                    )
            else:
                result = {
                    "ok": True,
                    "result": result,
                    "audit_ok": False,
                    "audit_error": audit_error,
                }
        return result


class _RpcError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _rpc_result(rid: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def _rpc_error(rid: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def _dispatch_rpc(bridge: RedteamBridge, req: Any) -> tuple[dict[str, Any] | None, int]:
    """Return (response body or None, HTTP status)."""
    if not isinstance(req, dict):
        raise _RpcError(-32600, "Invalid Request")
    has_id = "id" in req
    rid = req.get("id")
    method = req.get("method")
    params = req.get("params") or {}
    if not isinstance(method, str):
        raise _RpcError(-32600, "Invalid Request")
    if method.startswith("notifications/"):
        return None, 202
    if method == "initialize":
        version = params.get("protocolVersion") if isinstance(params, dict) else None
        result = {
            "protocolVersion": version or "2025-06-18",
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "artex-redteam-bridge", "version": BRIDGE_VERSION},
        }
        return _rpc_result(rid, result), 200
    if method == "ping":
        return _rpc_result(rid, {}), 200
    if method == "tools/list":
        return _rpc_result(rid, {"tools": bridge.tools}), 200
    if method == "tools/call":
        if not isinstance(params, dict):
            raise _RpcError(-32602, "Invalid params")
        name = params.get("name")
        args = params.get("arguments") or {}
        if not isinstance(name, str):
            raise _RpcError(-32602, "Invalid params: name is required")
        try:
            result = bridge.call_tool(name, args)
            text = json.dumps(result, ensure_ascii=False)
            return _rpc_result(
                rid,
                {"content": [{"type": "text", "text": text}], "isError": False},
            ), 200
        except BridgeError as exc:
            text = json.dumps(
                {"ok": False, "error": {"code": exc.code, "message": str(exc)}},
                ensure_ascii=False,
            )
            return _rpc_result(
                rid,
                {"content": [{"type": "text", "text": text}], "isError": True},
            ), 200
    raise _RpcError(-32601, f"Method not found: {method}")


def build_handler(bridge: RedteamBridge) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "artex-redteam-bridge/1.0"

        def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
            sys.stderr.write("[bridge] " + (fmt % args) + "\n")

        def _send_json(self, status: int, obj: Any) -> None:
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _authenticated(self) -> bool:
            header = self.headers.get("Authorization", "")
            expected = f"Bearer {bridge.cfg.token}"
            if not header or not hmac.compare_digest(header, expected):
                self._send_json(401, {"error": "unauthorized"})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            if self.path.split("?", 1)[0] != "/health":
                self._send_json(404, {"error": "not found"})
                return
            if not self._authenticated():
                return
            self._send_json(
                200,
                {
                    "ok": True,
                    "service": "artex-redteam-bridge",
                    "bridge_version": BRIDGE_VERSION,
                    "git_commit": bridge.git_commit,
                    "tools": len(bridge.tools),
                    "nuclei_image": bridge.cfg.nuclei_image,
                    "scopes_configured": len(bridge.cfg.allowed_scopes),
                    "allowed_scopes": [str(scope) for scope in bridge.cfg.allowed_scopes],
                    "scope_ports": [
                        {
                            "scope": str(net),
                            "ports": "all" if ports is None else sorted(ports),
                        }
                        for net, ports in bridge.cfg.scope_ports
                    ],
                    "allowed_tiers": sorted(bridge.cfg.allowed_tiers),
                    "disruptive_enabled": bool(bridge.cfg.allow_disruptive),
                    "ad_worker_mode": bridge.cfg.ad_worker_mode,
                    "ad_worker_image": bridge.cfg.ad_worker_image,
                    "ad_worker_image_id": bridge.ad_worker_image_id,
                    "ad_readonly_enabled": bool(
                        bridge.cfg.ad_username and bridge.cfg.ad_password and bridge.cfg.ad_worker_mode
                    ),
                    "smb_readonly_enabled": bool(
                        bridge.cfg.ad_worker_mode and (
                            bridge.cfg.smb_credentials
                            or (bridge.cfg.smb_username and bridge.cfg.smb_password)
                            or (bridge.cfg.ad_username and bridge.cfg.ad_password)
                        )
                    ),
                    "audit_ok": bool(bridge._audit_ok),
                    "last_audit_error": bridge._last_audit_error,
                    "vulnkb": bridge._vulnkb_health(),
                },
            )

        def do_POST(self) -> None:  # noqa: N802
            if self.path.split("?", 1)[0] != "/mcp":
                self._send_json(404, {"error": "not found"})
                return
            if not self._authenticated():
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "invalid Content-Length"})
                return
            if length <= 0 or length > MAX_BODY_BYTES:
                self._send_json(413 if length > MAX_BODY_BYTES else 400, {"error": "invalid request body size"})
                return
            try:
                req = json.loads(self.rfile.read(length).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, _rpc_error(None, -32700, "Parse error"))
                return
            rid = req.get("id") if isinstance(req, dict) else None
            try:
                response, status = _dispatch_rpc(bridge, req)
            except _RpcError as exc:
                self._send_json(200, _rpc_error(rid, exc.code, exc.message))
                return
            except Exception as exc:  # noqa: BLE001
                self._send_json(200, _rpc_error(rid, -32603, f"Internal error: {type(exc).__name__}"))
                return
            if response is None:
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._send_json(status, response)

        def do_DELETE(self) -> None:  # noqa: N802
            if self.path.split("?", 1)[0] != "/mcp":
                self._send_json(404, {"error": "not found"})
                return
            if not self._authenticated():
                return
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()

    return Handler


def make_server(bridge: RedteamBridge, host: str | None = None, port: int | None = None) -> ThreadingHTTPServer:
    bind_host = host or bridge.cfg.bridge_host
    bind_port = bridge.cfg.bridge_port if port is None else port
    httpd = ThreadingHTTPServer((bind_host, bind_port), build_handler(bridge))
    httpd.daemon_threads = True
    return httpd


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ARTEX red-team MCP bridge")
    parser.add_argument("--host", default=None, help="bind address (default REDTEAM_BRIDGE_HOST or 127.0.0.1)")
    parser.add_argument("--port", type=int, default=None, help="bind port (default REDTEAM_BRIDGE_PORT or 8791)")
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        config = BridgeConfig.from_env()
        bridge = RedteamBridge(config)
        httpd = make_server(bridge, args.host, args.port)
    except BridgeConfigError as exc:
        print(f"CONFIG ERROR: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"ERROR: cannot bind bridge: {exc}", file=sys.stderr)
        return 1
    bound_host, bound_port = httpd.server_address[:2]
    print(
        json.dumps(
            {
                "service": "artex-redteam-bridge",
                "listen": f"http://{bound_host}:{bound_port}/mcp",
                "health": f"http://{bound_host}:{bound_port}/health",
                "tools": [tool["name"] for tool in bridge.tools],
                "scopes_configured": len(config.allowed_scopes),
                "allowed_tiers": sorted(config.allowed_tiers),
                "disruptive_enabled": bool(config.allow_disruptive),
                "ad_worker_mode": config.ad_worker_mode,
                "ad_readonly_enabled": bool(
                    config.ad_username and config.ad_password and config.ad_worker_mode
                ),
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    try:
        httpd.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
