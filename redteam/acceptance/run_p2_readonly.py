#!/usr/bin/env python3
"""P2 read-only acceptance checks against a running red-team bridge.

This is an operator-run acceptance helper for the P2 AD/SMB work. It never
stores credentials or raw LDAP exports; the live case reports only counts,
file sizes, status, and evidence references.
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REDTEAM_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TOKEN_FILE = REDTEAM_ROOT / "bridge" / "state" / "bridge-token.txt"
DOC_TARGET = "198.51.100.7"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class BridgeClient:
    def __init__(self, url: str, token: str, timeout: int = 120) -> None:
        self.url = url
        self.token = token
        self.timeout = timeout
        self._id = 0

    def call(self, name: str, arguments: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        self._id += 1
        payload = {
            "jsonrpc": "2.0",
            "id": self._id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
        request = urllib.request.Request(
            self.url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": "Bearer " + self.token,
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            envelope = json.loads(response.read().decode("utf-8"))
        if envelope.get("error"):
            error = envelope["error"]
            return True, {"ok": False, "error": {"code": "rpc_error", "message": error}}
        result = envelope.get("result") or {}
        content = result.get("content") or []
        if not content or not isinstance(content[0], dict):
            return True, {"ok": False, "error": {"code": "bad_response", "message": "empty MCP result"}}
        try:
            data = json.loads(content[0].get("text") or "{}")
        except json.JSONDecodeError as exc:
            return True, {"ok": False, "error": {"code": "bad_response", "message": str(exc)}}
        return bool(result.get("isError")), data


def _case(name: str, status: str, detail: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
    item: dict[str, Any] = {"case": name, "status": status, "detail": detail}
    if data:
        item["data"] = data
    return item


def run(args: argparse.Namespace) -> dict[str, Any]:
    token = args.token_file.read_text(encoding="utf-8").strip()
    if not token:
        raise ValueError("bridge token file is empty")
    client = BridgeClient(args.bridge_url, token, timeout=args.timeout)
    cases: list[dict[str, Any]] = []

    # 1) Capability catalog reflects the read-only AD tools.
    is_error, data = client.call("redteam_capabilities", {"category": "ad"})
    caps = {str(item.get("id")): item for item in (data.get("capabilities") or []) if isinstance(item, dict)}
    bad = [
        cap_id for cap_id in ("ad.ldap_enum", "ad.kerberos_enum")
        if not isinstance(caps.get(cap_id), dict)
        or caps[cap_id].get("status") != "available"
        or caps[cap_id].get("tool") != "redteam_ad_readonly"
    ]
    if is_error or bad:
        cases.append(_case(
            "catalog_ad", "failed",
            "AD capability catalog entries missing or not mapped to redteam_ad_readonly: " + ", ".join(bad),
        ))
    else:
        cases.append(_case("catalog_ad", "passed", "ad.ldap_enum and ad.kerberos_enum are available"))

    # 2) An out-of-scope host must be refused before any target contact.
    scan_for_scope = args.scan_id or "rt-20000101-000000-000000"
    is_error, data = client.call(
        "redteam_ad_readonly",
        {"scan_id": scan_for_scope, "host": DOC_TARGET, "mode": "overview"},
    )
    code = ((data.get("error") or {}) if isinstance(data, dict) else {}).get("code")
    if is_error and code == "scope_denied":
        cases.append(_case("scope_denied", "passed", "out-of-scope AD target rejected before execution"))
    else:
        cases.append(_case(
            "scope_denied", "failed",
            f"expected scope_denied, got isError={is_error}, code={code!r}",
        ))

    # 3) Live read-only AD call is optional: the operator supplies scan_id/host.
    if args.scan_id and args.host:
        is_error, data = client.call(
            "redteam_ad_readonly",
            {
                "scan_id": args.scan_id,
                "host": args.host,
                "mode": args.mode,
                "store_evidence": True,
            },
        )
        if is_error:
            cases.append(_case(
                "ad_live", "failed",
                f"live AD call failed: {json.dumps(data.get('error') or data, ensure_ascii=False)[:400]}",
            ))
        elif not data.get("evidence_ref"):
            cases.append(_case("ad_live", "failed", "live AD call succeeded without evidence_ref"))
        else:
            summary: dict[str, Any] = {
                "mode": args.mode,
                "evidence_ref": data.get("evidence_ref"),
                "worker_backend": data.get("worker_backend"),
            }
            if args.mode == "ldapdomaindump":
                summary["source_format"] = data.get("source_format")
                summary["file_sizes"] = data.get("file_sizes") or {}
                summary["skipped_files"] = sorted((data.get("skipped_files") or {}).keys())
                ok = data.get("source_format") == "ldapdomaindump" and bool(data.get("files"))
                summary["files"] = sorted((data.get("files") or {}).keys())
            else:
                overview = data.get("overview") if isinstance(data.get("overview"), dict) else {}
                summary["overview_users"] = (overview.get("users") or {}).get("count")
                summary["overview_groups"] = (overview.get("groups") or {}).get("count")
                ok = isinstance(data.get("overview"), dict)
            cases.append(_case("ad_live", "passed" if ok else "failed", "live AD read-only call completed", summary))
    else:
        cases.append(_case("ad_live", "skipped", "pass --scan-id and --host to run the live AD check"))

    # 4) Optional SMB checks for the member host.
    if args.smb_scan_id and args.smb_host:
        is_error, data = client.call(
            "redteam_smb_security",
            {"scan_id": args.smb_scan_id, "host": args.smb_host, "store_evidence": True},
        )
        signing = data.get("signing") if isinstance(data, dict) else None
        if is_error or not data.get("evidence_ref") or signing not in {"required", "not_required"}:
            cases.append(_case(
                "smb_security", "failed",
                f"SMB security observation failed or signing unknown (isError={is_error}, signing={signing!r})",
            ))
        else:
            cases.append(_case(
                "smb_security", "passed", "SMB signing observation completed",
                {"signing": signing, "evidence_ref": data.get("evidence_ref")},
            ))

        is_error, data = client.call(
            "redteam_smb_readonly",
            {"scan_id": args.smb_scan_id, "host": args.smb_host, "mode": "shares", "store_evidence": True},
        )
        shares = [str(item.get("name")) for item in (data.get("shares") or []) if isinstance(item, dict)]
        if is_error or not data.get("evidence_ref") or not shares:
            cases.append(_case(
                "smb_shares", "failed",
                f"SMB share listing failed (isError={is_error}, shares={len(shares)})",
            ))
        else:
            cases.append(_case(
                "smb_shares", "passed", "SMB share listing completed",
                {"share_count": len(shares), "evidence_ref": data.get("evidence_ref")},
            ))

        if args.smb_share:
            is_error, data = client.call(
                "redteam_smb_readonly",
                {
                    "scan_id": args.smb_scan_id,
                    "host": args.smb_host,
                    "mode": "acl",
                    "share": args.smb_share,
                    "store_evidence": True,
                },
            )
            items = data.get("shares") or []
            observed = int(data.get("observed_count") or 0)
            denied = int(data.get("denied_count") or 0)
            if is_error or not data.get("evidence_ref") or not items:
                cases.append(_case(
                    "smb_acl", "failed",
                    f"SMB ACL observation failed (isError={is_error}, items={len(items)})",
                ))
            else:
                cases.append(_case(
                    "smb_acl", "passed",
                    "SMB share-root ACL observation completed (object ACL only)",
                    {
                        "status": data.get("status"),
                        "checked_count": data.get("checked_count"),
                        "observed_count": observed,
                        "denied_count": denied,
                        "evidence_ref": data.get("evidence_ref"),
                    },
                ))

        if args.smb_samr:
            is_error, data = client.call(
                "redteam_smb_readonly",
                {
                    "scan_id": args.smb_scan_id,
                    "host": args.smb_host,
                    "mode": "samr",
                    "store_evidence": True,
                },
            )
            domains = data.get("domains") if isinstance(data, dict) else {}
            domains = domains if isinstance(domains, dict) else {}
            total_users = sum(
                int(item.get("users_count") or 0)
                for item in domains.values() if isinstance(item, dict)
            )
            total_groups = sum(
                int(item.get("groups_count") or 0)
                for item in domains.values() if isinstance(item, dict)
            )
            total_aliases = sum(
                int(item.get("aliases_count") or 0)
                for item in domains.values() if isinstance(item, dict)
            )
            ok = (
                not is_error
                and bool(data.get("evidence_ref"))
                and bool(domains)
                and total_users > 0
                and (total_groups + total_aliases) > 0
            )
            if ok:
                cases.append(_case(
                    "smb_samr", "passed",
                    "SAMR local/domain users and groups (including Builtin aliases) enumerated",
                    {
                        "domains": sorted(domains),
                        "users_count": total_users,
                        "groups_count": total_groups,
                        "aliases_count": total_aliases,
                        "evidence_ref": data.get("evidence_ref"),
                    },
                ))
            else:
                cases.append(_case(
                    "smb_samr", "failed",
                    "SAMR enumeration failed or returned no users/groups; check admin credentials "
                    "and LocalAccountTokenFilterPolicy on member hosts",
                ))

    counts = {
        status: sum(1 for case in cases if case["status"] == status)
        for status in ("passed", "failed", "skipped")
    }
    return {
        "schema_version": 1,
        "generated_at": utc_now(),
        "bridge_url": args.bridge_url,
        "scan_id": args.scan_id or "",
        "host": args.host or "",
        "mode": args.mode,
        "counts": counts,
        "ok": counts["failed"] == 0,
        "cases": cases,
        "limitations": [
            "Acceptance helper only; it does not perform active exploitation tests.",
            "SAMR is opt-in via --smb-samr because it needs local-admin credentials; member hosts "
            "with a non-built-in local admin may also need LocalAccountTokenFilterPolicy=1.",
            "Live results contain references and counts, not raw LDAP exports or credentials.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bridge-url", default="http://127.0.0.1:8791/mcp")
    parser.add_argument("--token-file", type=Path, default=DEFAULT_TOKEN_FILE)
    parser.add_argument("--scan-id", default="", help="Campaign scan_id for the optional live AD check.")
    parser.add_argument("--host", default="", help="In-scope DC host for the optional live AD check.")
    parser.add_argument("--smb-scan-id", default="", help="Campaign scan_id for the optional SMB checks.")
    parser.add_argument("--smb-host", default="", help="In-scope member host for the optional SMB checks.")
    parser.add_argument("--smb-share", default="", help="Optional share name for the SMB ACL check.")
    parser.add_argument("--smb-samr", action="store_true", help="Also run the opt-in SAMR users/groups acceptance check (needs admin credentials).")
    parser.add_argument("--mode", choices=["overview", "ldapdomaindump"], default="overview")
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        result = run(args)
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["ok"] else 1
    except (OSError, ValueError, urllib.error.URLError, urllib.error.HTTPError) as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
