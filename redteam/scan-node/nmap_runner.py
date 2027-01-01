#!/usr/bin/env python3
"""Scoped Nmap Scanner Node runner.

Generates the Nmap argv itself from fixed profiles and validated parameters;
never invokes a shell. Targets must be inside --scope/--scope-file when a scope
is supplied. Outputs XML + normalized JSON + auditable command metadata.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from nmap_normalize import normalize_nmap_xml  # noqa: E402

HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
PORTS_RE = re.compile(r"^[0-9T:,U\-]+$")
SCRIPTS_RE = re.compile(r"^[A-Za-z0-9_.,() \-]+$")
RISK_SCRIPT_WORDS = {"vuln", "auth", "brute", "dos", "exploit", "malware", "intrusive"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def read_lines_file(path: Path) -> list[str]:
    out: list[str] = []
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            out.append(line)
    return out


def parse_scope(scope_items: list[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets = []
    for item in scope_items:
        try:
            nets.append(ipaddress.ip_network(item.strip(), strict=False))
        except ValueError as exc:
            raise ValueError(f"invalid scope CIDR/IP: {item!r}") from exc
    return nets


def validate_targets(targets: list[str], scope: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> list[str]:
    if not targets:
        raise ValueError("no targets supplied")
    clean: list[str] = []
    for t in targets:
        target = t.strip()
        if not target or target.startswith("-"):
            raise ValueError(f"invalid target {t!r}")
        if target in clean:
            continue
        is_ip = False
        try:
            net = ipaddress.ip_network(target, strict=False)
            is_ip = True
        except ValueError:
            net = None
        if is_ip and net is not None:
            if scope:
                if not any(net.version == s.version and net.subnet_of(s) for s in scope):  # type: ignore[arg-type]
                    raise ValueError(f"target {target} is outside supplied scope")
        else:
            if scope:
                raise ValueError(f"hostname target {target!r} cannot be proven inside numeric scope; use an IP/CIDR")
            if not HOSTNAME_RE.match(target):
                raise ValueError(f"invalid target hostname/CIDR {target!r}")
        clean.append(target)
    return clean


def build_command(nmap_exe: str, profile: str, targets: list[str], xml_path: Path,
                  ports: str | None, scripts: str | None, max_rate: int | None,
                  max_retries: int | None, host_timeout: str | None,
                  no_os: bool, allow_risk_scripts: bool) -> list[str]:
    if profile not in {"discovery", "service"}:
        raise ValueError("profile must be discovery or service")
    cmd = [nmap_exe]
    if profile == "discovery":
        cmd += ["-sn", "-n"]
    else:
        cmd += ["-Pn", "-n", "-sV"]
        if not no_os:
            cmd += ["-O", "--osscan-limit"]
        # Keep default baseline scoped to the requested hosts: Nmap's `default`
        # category includes broadcast pre-scan scripts that sniff/probe local
        # subnets and interfaces beyond --targets. Exclude broadcast explicitly.
        chosen_scripts = scripts or "safe and not broadcast,discovery and not broadcast"
        if not SCRIPTS_RE.match(chosen_scripts):
            raise ValueError("scripts contains invalid characters")
        words = {w.lower() for w in re.findall(r"[A-Za-z_][A-Za-z0-9_-]*", chosen_scripts)}
        if words & RISK_SCRIPT_WORDS and not allow_risk_scripts:
            raise ValueError("vuln/auth/brute/dos NSE categories require --allow-risk-scripts")
        cmd += ["--script", chosen_scripts]
    if ports:
        if not PORTS_RE.match(ports):
            raise ValueError("ports contains invalid characters")
        cmd += ["-p", ports]
    if max_rate is not None:
        if max_rate <= 0:
            raise ValueError("max-rate must be > 0")
        cmd += ["--max-rate", str(max_rate)]
    if max_retries is not None:
        if max_retries < 0:
            raise ValueError("max-retries must be >= 0")
        cmd += ["--max-retries", str(max_retries)]
    if host_timeout:
        if not re.match(r"^[0-9]+(ms|s|m|h)?$", host_timeout):
            raise ValueError("invalid --host-timeout, examples: 60s, 5m")
        cmd += ["--host-timeout", host_timeout]
    cmd += ["-oX", str(xml_path), "--stats-every", "30s"] + targets
    return cmd


def find_nmap(explicit: str | None) -> str:
    if explicit:
        return explicit
    found = shutil.which("nmap")
    if found:
        return found
    for cand in (r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe", "/usr/bin/nmap", "/usr/local/bin/nmap"):
        if Path(cand).is_file():
            return cand
    raise FileNotFoundError("nmap executable not found; pass --nmap")


def run_scan(args: argparse.Namespace) -> dict[str, Any]:
    targets: list[str] = []
    for t in (args.targets or []):
        targets.extend(x.strip() for x in t.split(",") if x.strip())
    if args.targets_file:
        targets.extend(read_lines_file(args.targets_file))
    scope_items: list[str] = list(args.scope or [])
    if args.scope_file:
        scope_items.extend(read_lines_file(args.scope_file))
    scope = parse_scope(scope_items) if scope_items else []
    targets = validate_targets(targets, scope)
    nmap_exe = find_nmap(args.nmap)
    outdir = args.out_dir.resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    name = args.name or ("nmap-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S"))
    if not re.match(r"^[A-Za-z0-9_.-]+$", name):
        raise ValueError("name may contain only letters, digits, _, ., -")
    xml_path = outdir / f"{name}.xml"
    norm_path = outdir / f"{name}.normalized.json"
    stdout_path = outdir / f"{name}.stdout.log"
    stderr_path = outdir / f"{name}.stderr.log"
    meta_path = outdir / f"{name}.command.json"
    cmd = build_command(nmap_exe, args.profile, targets, xml_path, args.ports, args.scripts,
                        args.max_rate, args.max_retries, args.host_timeout, args.no_os,
                        args.allow_risk_scripts)
    meta: dict[str, Any] = {
        "schema_version": 1, "created_at": utc_now(), "profile": args.profile,
        "targets": targets, "scope": scope_items, "argv": cmd, "name": name,
        "outdir": str(outdir), "dry_run": bool(args.dry_run),
    }
    if args.dry_run:
        return meta
    if xml_path.exists() and not args.overwrite:
        raise FileExistsError(f"output exists (use --overwrite or another name): {xml_path}")
    started = time.monotonic()
    timed_out = False
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=args.timeout, check=False)
        rc = proc.returncode
        stdout_b = proc.stdout
        stderr_b = proc.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        rc = 124
        stdout_b = exc.stdout or b""
        stderr_b = (exc.stderr or b"") + f"\n[runner] timeout after {args.timeout}s\n".encode()
    elapsed = round(time.monotonic() - started, 3)
    stdout_path.write_bytes(stdout_b)
    stderr_path.write_bytes(stderr_b)
    meta.update({"exit_code": rc, "timed_out": timed_out, "elapsed_seconds": elapsed,
                 "xml_path": str(xml_path), "stdout_log": str(stdout_path),
                 "stderr_log": str(stderr_path),
                 "stdout_sha256": hashlib.sha256(stdout_b).hexdigest(),
                 "stderr_sha256": hashlib.sha256(stderr_b).hexdigest(),
                 "finished_at": utc_now()})
    if timed_out or rc != 0:
        meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        raise RuntimeError(f"nmap exited with {rc} (timed_out={timed_out}); see {stderr_path}")
    if not xml_path.is_file():
        meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        raise RuntimeError(f"nmap finished but XML missing: {xml_path}")
    normalized = normalize_nmap_xml(xml_path)
    norm_path.write_text(json.dumps(normalized, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    meta.update({"normalized_path": str(norm_path), "summary": normalized["stats"]})
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return meta


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--targets", nargs="+", default=[], help="IPs/CIDRs/hostnames (comma-separated allowed)")
    ap.add_argument("--targets-file", type=Path)
    ap.add_argument("--scope", nargs="*", default=[], help="authorized CIDRs/IPs; every target must be inside")
    ap.add_argument("--scope-file", type=Path)
    ap.add_argument("--profile", choices=["discovery", "service"], default="discovery")
    ap.add_argument("--ports", default=None, help="Nmap -p value (validated)")
    ap.add_argument("--scripts", default=None, help="NSE script selection expression for service profile (default: 'safe and not broadcast,discovery and not broadcast')")
    ap.add_argument("--allow-risk-scripts", action="store_true")
    ap.add_argument("--max-rate", type=int, default=None)
    ap.add_argument("--max-retries", type=int, default=None)
    ap.add_argument("--host-timeout", default=None)
    ap.add_argument("--no-os", action="store_true", help="omit -O/--osscan-limit (useful without raw-socket privileges)")
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--name", default=None)
    ap.add_argument("--nmap", default=None)
    ap.add_argument("--timeout", type=int, default=1200, help="wall timeout seconds for whole nmap run")
    ap.add_argument("--overwrite", action="store_true")
    ap.add_argument("--dry-run", action="store_true", help="validate and print argv JSON without scanning")
    args = ap.parse_args(argv)
    try:
        result = run_scan(args)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
