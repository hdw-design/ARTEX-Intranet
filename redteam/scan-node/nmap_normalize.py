#!/usr/bin/env python3
"""Normalize Nmap XML into the ARTEX red-team asset JSON (schema_version 1)."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _text(elem: ET.Element | None, default: str = "") -> str:
    return (elem.text or default).strip() if elem is not None else default


def _int(value: Any) -> int | None:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None


def normalize_nmap_xml(xml_path: Path) -> dict[str, Any]:
    xml_path = xml_path.resolve()
    raw = xml_path.read_bytes()
    root = ET.fromstring(raw)
    if root.tag != "nmaprun":
        raise ValueError(f"not an nmap XML (root={root.tag})")
    hosts_out: list[dict[str, Any]] = []
    service_count = 0
    script_count = 0
    hosts_up = 0
    for host in root.findall("host"):
        status = host.find("status")
        state = status.get("state", "unknown") if status is not None else "unknown"
        if state == "up":
            hosts_up += 1
        addresses: list[dict[str, str]] = []
        ip = ""
        mac = None
        for addr in host.findall("address"):
            a = {"addr": addr.get("addr", ""), "addrtype": addr.get("addrtype", ""), "vendor": addr.get("vendor", "")}
            addresses.append(a)
            if a["addrtype"] in {"ipv4", "ipv6"} and not ip:
                ip = a["addr"]
            if a["addrtype"] == "mac" and mac is None:
                mac = a["addr"]
        if not ip:
            continue
        hostnames: list[str] = []
        for hn in host.findall("./hostnames/hostname"):
            name = hn.get("name")
            if name and name not in hostnames:
                hostnames.append(name)
        services: list[dict[str, Any]] = []
        for port in host.findall("./ports/port"):
            st = port.find("state")
            port_state = st.get("state", "unknown") if st is not None else "unknown"
            if port_state not in {"open", "open|filtered"}:
                continue
            svc = port.find("service")
            cpes: list[str] = []
            service: dict[str, Any] = {}
            if svc is not None:
                service = {
                    "name": svc.get("name", ""), "product": svc.get("product", ""),
                    "version": svc.get("version", ""), "extrainfo": svc.get("extrainfo", ""),
                    "ostype": svc.get("ostype", ""), "devicetype": svc.get("devicetype", ""),
                    "method": svc.get("method", ""), "conf": _int(svc.get("conf")),
                    "tunnel": svc.get("tunnel", ""),
                }
                for cpe in svc.findall("cpe"):
                    val = _text(cpe)
                    if val and val not in cpes:
                        cpes.append(val)
            scripts = []
            for sc in port.findall("script"):
                scripts.append({"id": sc.get("id", ""), "output": sc.get("output", "")})
            script_count += len(scripts)
            services.append({
                "port": _int(port.get("portid")), "protocol": port.get("protocol", "tcp"),
                "state": port_state, "state_reason": st.get("reason", "") if st is not None else "",
                "service": service.get("name", ""), "product": service.get("product", ""),
                "version": service.get("version", ""), "extrainfo": service.get("extrainfo", ""),
                "ostype": service.get("ostype", ""), "devicetype": service.get("devicetype", ""),
                "method": service.get("method", ""), "conf": service.get("conf"),
                "tunnel": service.get("tunnel", ""), "cpes": cpes, "scripts": scripts,
            })
            if port_state == "open":
                service_count += 1
        hostscripts = []
        for sc in host.findall("./hostscript/script"):
            hostscripts.append({"id": sc.get("id", ""), "output": sc.get("output", "")})
        script_count += len(hostscripts)
        osmatch_out = []
        for om in host.findall("./os/osmatch"):
            cpes_os: list[str] = []
            for cpe in om.findall("./osclass/cpe"):
                val = _text(cpe)
                if val and val not in cpes_os:
                    cpes_os.append(val)
            osmatch_out.append({"name": om.get("name", ""), "accuracy": _int(om.get("accuracy")), "cpes": cpes_os})
        hosts_out.append({
            "ip": ip, "mac": mac, "addresses": addresses, "hostnames": hostnames,
            "status": state, "status_reason": status.get("reason", "") if status is not None else "",
            "os_matches": osmatch_out, "services": services, "host_scripts": hostscripts,
        })
    runstats = root.find("runstats")
    finished = runstats.find("finished") if runstats is not None else None
    hosts_summary = runstats.find("hosts") if runstats is not None else None
    stats = {
        "hosts_total": _int(hosts_summary.get("total")) if hosts_summary is not None else len(hosts_out),
        "hosts_up": _int(hosts_summary.get("up")) if hosts_summary is not None else hosts_up,
        "hosts_down": _int(hosts_summary.get("down")) if hosts_summary is not None else None,
        "services_open": service_count, "scripts_seen": script_count,
    }
    xml_sha = hashlib.sha256(raw).hexdigest()
    result = {
        "schema_version": 1, "scan_id": "nmap-" + xml_sha[:12],
        "source": {
            "format": "nmap-xml", "file": str(xml_path), "xml_sha256": xml_sha,
            "scanner": root.get("scanner", ""), "nmap_version": root.get("version", ""),
            "args": root.get("args", ""), "start": root.get("start", ""),
            "startstr": root.get("startstr", ""),
            "finished_time": finished.get("time", "") if finished is not None else "",
            "finished_timestr": finished.get("timestr", "") if finished is not None else "",
            "elapsed": finished.get("elapsed", "") if finished is not None else "",
            "exit": finished.get("exit", "") if finished is not None else "",
        },
        "generated_at": utc_now(), "stats": stats, "hosts": hosts_out,
    }
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--xml", required=True, type=Path)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)
    try:
        doc = normalize_nmap_xml(args.xml)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    text = json.dumps(doc, ensure_ascii=False, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
        print(f"written: {args.out}")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
