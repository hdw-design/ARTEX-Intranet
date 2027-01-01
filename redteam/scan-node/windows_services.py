#!/usr/bin/env python3
"""Deterministic Windows/AD service-exposure view from normalized Nmap output.

No new probing and no credentials: this only labels open ports already found by
the scoped Nmap service scan. It is usable for both domain and workgroup hosts.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

PORT_EXPOSURE = {
    53: "dns",
    88: "kerberos",
    135: "rpc",
    139: "netbios",
    389: "ldap",
    445: "smb",
    464: "kpasswd",
    636: "ldaps",
    1433: "mssql",
    3268: "global-catalog",
    3269: "global-catalog-tls",
    3389: "rdp",
    5985: "winrm-http",
    5986: "winrm-https",
}


def analyze(normalized: dict[str, Any]) -> dict[str, Any]:
    hosts = []
    exposure_counts: dict[str, int] = {}
    hosts_with: dict[str, list[str]] = {}
    for host in normalized.get("hosts") or []:
        if not isinstance(host, dict):
            continue
        ip = str(host.get("ip") or "")
        exposures = []
        for svc in host.get("services") or []:
            if not isinstance(svc, dict) or str(svc.get("state", "open")).lower() != "open":
                continue
            try:
                port = int(svc.get("port"))
            except (TypeError, ValueError):
                continue
            kind = PORT_EXPOSURE.get(port)
            if not kind:
                continue
            scripts = []
            for script in (svc.get("scripts") or [])[:5]:
                if isinstance(script, dict):
                    scripts.append({
                        "id": script.get("id"),
                        "output": str(script.get("output") or "")[:300],
                    })
            exposures.append({
                "type": kind,
                "port": port,
                "protocol": svc.get("protocol") or "tcp",
                "service": svc.get("service") or "",
                "product": svc.get("product") or "",
                "version": svc.get("version") or "",
                "scripts": scripts,
            })
            exposure_counts[kind] = exposure_counts.get(kind, 0) + 1
            hosts_with.setdefault(kind, [])
            if ip not in hosts_with[kind]:
                hosts_with[kind].append(ip)
        hosts.append({
            "ip": ip,
            "status": host.get("status") or "up",
            "exposures": exposures,
            "exposure_types": sorted({e["type"] for e in exposures}),
        })
    return {
        "ok": True,
        "hosts": hosts,
        "summary": {
            "hosts": len(hosts),
            "exposure_counts": dict(sorted(exposure_counts.items())),
            "hosts_with": {key: sorted(value) for key, value in sorted(hosts_with.items())},
        },
        "note": "Derived only from existing normalized Nmap service results; no new network probe or credential was used.",
    }


def analyze_smb_security(normalized: dict[str, Any]) -> dict[str, Any]:
    """Extract SMB2 security-mode/capability NSE output from normalized Nmap."""
    found_scripts: list[dict[str, Any]] = []
    signing = "unknown"
    for host in normalized.get("hosts") or []:
        if not isinstance(host, dict):
            continue
        script_groups = []
        for svc in host.get("services") or []:
            if not isinstance(svc, dict) or str(svc.get("state", "open")).lower() != "open":
                continue
            try:
                if int(svc.get("port")) != 445:
                    continue
            except (TypeError, ValueError):
                continue
            script_groups.append(svc.get("scripts") or [])
        # smb2-security-mode and smb2-capabilities are host-level scripts in
        # Nmap XML/normalized output, not port-level scripts.
        script_groups.append(host.get("host_scripts") or [])
        for script_group in script_groups:
            for script in script_group:
                if not isinstance(script, dict):
                    continue
                script_id = str(script.get("id") or "")
                if script_id not in {"smb2-security-mode", "smb2-capabilities"}:
                    continue
                output = str(script.get("output") or "")
                found_scripts.append({"id": script_id, "output": output[:1200]})
                lowered = output.lower()
                if "signing enabled and required" in lowered or "message signing enabled and required" in lowered:
                    signing = "required"
                elif "signing enabled but not required" in lowered or "message signing enabled but not required" in lowered:
                    signing = "not_required"
                elif "not required" in lowered and "signing" in lowered:
                    signing = "not_required"
                elif "required" in lowered and "signing" in lowered and signing == "unknown":
                    signing = "required"
    return {
        "ok": True,
        "signing": signing,
        "scripts": found_scripts,
        "note": "Read-only SMB2 negotiation result from Nmap NSE; no SMB session or credential was used.",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets", required=True, type=Path)
    args = parser.parse_args(argv)
    data = json.loads(args.assets.read_text(encoding="utf-8"))
    print(json.dumps(analyze(data), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
