#!/usr/bin/env python3
"""Read-only AD enumeration worker.

Runs inside a Python environment that has ldap3 and impacket (the ARTEX panel
container in the current test stack).  It reads one JSON request from stdin,
uses fixed read-only LDAP queries and SMB share listing, and prints one JSON
object.  It never writes to AD, never performs password spraying, and never
performs Kerberos ticket requests.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import struct
import sys
import tempfile
from typing import Any

UAC_FLAGS = (
    ("ACCOUNTDISABLE", 0x2),
    ("NORMAL_ACCOUNT", 0x200),
    ("DONT_EXPIRE_PASSWORD", 0x10000),
    ("DONT_REQ_PREAUTH", 0x400000),
)
PRIVILEGED_GROUPS = (
    "Domain Admins",
    "Enterprise Admins",
    "Schema Admins",
    "Administrators",
    "Remote Desktop Users",
    "Remote Management Users",
)

_ACE_TYPE_NAMES = {
    0x00: "ACCESS_ALLOWED",
    0x01: "ACCESS_DENIED",
    0x02: "SYSTEM_AUDIT",
    0x03: "SYSTEM_ALARM",
    0x05: "ACCESS_ALLOWED_OBJECT",
    0x06: "ACCESS_DENIED_OBJECT",
    0x09: "ACCESS_ALLOWED_CALLBACK",
    0x0A: "ACCESS_DENIED_CALLBACK",
    0x11: "ACCESS_ALLOWED_CALLBACK_OBJECT",
    0x12: "ACCESS_DENIED_CALLBACK_OBJECT",
    0x13: "SYSTEM_MANDATORY_LABEL",
}
_OBJECT_ACE_TYPES = {0x05, 0x06, 0x07, 0x08, 0x11, 0x12}
_ACE_FLAG_NAMES = (
    (0x01, "OBJECT_INHERIT_ACE"),
    (0x02, "CONTAINER_INHERIT_ACE"),
    (0x04, "NO_PROPAGATE_INHERIT_ACE"),
    (0x08, "INHERIT_ONLY_ACE"),
    (0x10, "INHERITED_ACE"),
    (0x40, "SUCCESSFUL_ACCESS_ACE_FLAG"),
    (0x80, "FAILED_ACCESS_ACE_FLAG"),
)
_ACCESS_MASK_BITS = (
    (0x00000001, "FILE_LIST_DIRECTORY_OR_READ_DATA"),
    (0x00000002, "FILE_WRITE_DATA_OR_ADD_FILE"),
    (0x00000004, "FILE_APPEND_DATA_OR_ADD_SUBDIRECTORY"),
    (0x00000008, "FILE_READ_EA"),
    (0x00000010, "FILE_WRITE_EA"),
    (0x00000020, "FILE_EXECUTE_OR_TRAVERSE"),
    (0x00000040, "FILE_DELETE_CHILD"),
    (0x00000080, "FILE_READ_ATTRIBUTES"),
    (0x00000100, "FILE_WRITE_ATTRIBUTES"),
    (0x00010000, "DELETE"),
    (0x00020000, "READ_CONTROL"),
    (0x00040000, "WRITE_DAC"),
    (0x00080000, "WRITE_OWNER"),
    (0x00100000, "SYNCHRONIZE"),
    (0x01000000, "ACCESS_SYSTEM_SECURITY"),
    (0x10000000, "GENERIC_ALL"),
    (0x20000000, "GENERIC_EXECUTE"),
    (0x40000000, "GENERIC_WRITE"),
    (0x80000000, "GENERIC_READ"),
)
_SD_CONTROL_FLAGS = (
    (0x0001, "SE_OWNER_DEFAULTED"),
    (0x0002, "SE_GROUP_DEFAULTED"),
    (0x0004, "SE_DACL_PRESENT"),
    (0x0008, "SE_DACL_DEFAULTED"),
    (0x0010, "SE_SACL_PRESENT"),
    (0x0020, "SE_SACL_DEFAULTED"),
    (0x0100, "SE_DACL_AUTO_INHERIT_REQ"),
    (0x0200, "SE_SACL_AUTO_INHERIT_REQ"),
    (0x0400, "SE_DACL_AUTO_INHERITED"),
    (0x0800, "SE_SACL_AUTO_INHERITED"),
    (0x1000, "SE_DACL_PROTECTED"),
    (0x2000, "SE_SACL_PROTECTED"),
    (0x4000, "SE_RM_CONTROL_VALID"),
    (0x8000, "SE_SELF_RELATIVE"),
)
_WELL_KNOWN_SIDS = {
    "S-1-0-0": "NULL SID",
    "S-1-1-0": "Everyone",
    "S-1-2-0": "LOCAL",
    "S-1-3-0": "CREATOR OWNER",
    "S-1-3-1": "CREATOR GROUP",
    "S-1-5-7": "ANONYMOUS LOGON",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-12": "RESTRICTED",
    "S-1-5-18": "LOCAL SYSTEM",
    "S-1-5-19": "NT AUTHORITY\\LOCAL SERVICE",
    "S-1-5-20": "NT AUTHORITY\\NETWORK SERVICE",
    "S-1-5-32-544": "BUILTIN\\Administrators",
    "S-1-5-32-545": "BUILTIN\\Users",
    "S-1-5-32-546": "BUILTIN\\Guests",
    "S-1-5-32-547": "BUILTIN\\Power Users",
    "S-1-5-32-548": "BUILTIN\\Account Operators",
    "S-1-5-32-549": "BUILTIN\\Server Operators",
    "S-1-5-32-550": "BUILTIN\\Print Operators",
    "S-1-5-32-551": "BUILTIN\\Backup Operators",
    "S-1-5-32-552": "BUILTIN\\Replicator",
    "S-1-5-32-554": "BUILTIN\\Pre-Windows 2000 Compatible Access",
    "S-1-5-32-555": "BUILTIN\\Remote Desktop Users",
    "S-1-5-32-556": "BUILTIN\\Network Configuration Operators",
    "S-1-5-32-559": "BUILTIN\\Performance Log Users",
    "S-1-5-32-562": "BUILTIN\\Distributed COM Users",
    "S-1-5-32-568": "BUILTIN\\IIS_IUSRS",
    "S-1-5-32-573": "BUILTIN\\Event Log Readers",
    "S-1-5-32-574": "BUILTIN\\Certificate Service DCOM Access",
    "S-1-5-32-580": "BUILTIN\\Remote Management Users",
}


def _domain_to_dn(domain: str) -> str:
    parts = [part for part in re.split(r"[.]", domain.strip()) if part]
    if not parts or not all(re.fullmatch(r"[A-Za-z0-9-]+", part) for part in parts):
        raise ValueError("invalid AD domain name")
    return ",".join("DC=" + part for part in parts)


def _uac_flags(value: Any) -> list[str]:
    try:
        number = int(value[0] if isinstance(value, list) else value)
    except (TypeError, ValueError):
        return []
    return [name for name, bit in UAC_FLAGS if number & bit]


def _ldap_connection(dc_ip: str, username: str, password: str):
    from ldap3 import SIMPLE, Connection, Server

    server = Server(dc_ip, port=389, get_info=None, connect_timeout=5)
    conn = Connection(
        server,
        user=username,
        password=password,
        authentication=SIMPLE,
        auto_bind=False,
        receive_timeout=10,
    )
    if not conn.bind():
        result = dict(conn.result or {})
        try:
            conn.unbind()
        except Exception:
            pass
        raise PermissionError(f"LDAP bind failed: {result.get('description', 'unknown')}")
    return conn


def _attrs(entry: dict[str, Any]) -> dict[str, Any]:
    raw = entry.get("attributes") or entry.get("raw_attributes") or {}
    if isinstance(raw, dict):
        return raw
    # ldap3 returns a CaseInsensitiveDict here; it is a Mapping, not dict.
    try:
        return dict(raw)
    except Exception:
        return {}


def _first(value: Any) -> Any:
    if isinstance(value, list):
        return value[0] if value else None
    return value


def ldap_overview(conn, base_dn: str) -> dict[str, Any]:
    from ldap3 import BASE, SUBTREE

    out: dict[str, Any] = {}
    ok = conn.search(
        base_dn, "(objectClass=*)", search_scope=BASE,
        attributes=[
            "name", "distinguishedName", "dnsHostName", "objectClass",
            "lockoutThreshold", "minPwdLength", "pwdHistoryLength",
            "pwdMaxAge", "lockoutDuration", "lockoutObservationWindow",
            "ms-DS-MachineAccountQuota",
        ],
    )
    out["domain"] = {
        "ok": bool(ok), "result": dict(conn.result or {}),
        "attributes": _attrs(conn.response[0]) if conn.response else {},
    }
    ok = conn.search(
        base_dn, "(objectClass=user)", search_scope=SUBTREE,
        attributes=["sAMAccountName", "userAccountControl", "servicePrincipalName", "dontRequirePreAuth"],
        size_limit=500,
    )
    users = [_attrs(r) for r in conn.response or [] if r.get("type") == "searchResEntry"]
    out["users"] = {
        "ok": bool(ok), "count": len(users),
        "sam": sorted(str(_first(a.get("sAMAccountName")) or "") for a in users if _first(a.get("sAMAccountName"))),
        "users_with_user_spn": sorted(
            str(_first(a.get("sAMAccountName"))) for a in users
            if _first(a.get("servicePrincipalName"))
            and not str(_first(a.get("sAMAccountName")) or "").endswith("$")
            and str(_first(a.get("sAMAccountName")) or "").lower() != "krbtgt"
        ),
        "users_without_preauth": sorted(
            str(_first(a.get("sAMAccountName"))) for a in users
            if str(_first(a.get("dontRequirePreAuth"))).lower() in {"true", "1"}
        ),
    }
    ok = conn.search(
        base_dn, "(objectClass=group)", search_scope=SUBTREE,
        attributes=["sAMAccountName", "member"], size_limit=500,
    )
    groups = [_attrs(r) for r in conn.response or [] if r.get("type") == "searchResEntry"]
    out["groups"] = {"ok": bool(ok), "count": len(groups)}
    privileged: dict[str, Any] = {}
    for name in PRIVILEGED_GROUPS:
        ok = conn.search(
            base_dn, f"(&(objectClass=group)(sAMAccountName={name}))", search_scope=SUBTREE,
            attributes=["member"], size_limit=2,
        )
        attrs = _attrs(conn.response[0]) if conn.response else {}
        members = attrs.get("member") or []
        privileged[name] = {"found": bool(conn.response), "member_count": len(members), "members": members[:50]}
    out["privileged_groups"] = privileged
    return out


def ldap_users(conn, base_dn: str, limit: int) -> dict[str, Any]:
    from ldap3 import SUBTREE

    ok = conn.search(
        base_dn, "(objectClass=user)", search_scope=SUBTREE,
        attributes=[
            "sAMAccountName", "userPrincipalName", "distinguishedName", "memberOf",
            "servicePrincipalName", "userAccountControl", "pwdLastSet",
            "lastLogonTimestamp", "adminCount", "dontRequirePreAuth",
        ],
        size_limit=limit,
    )
    users = []
    for entry in conn.response or []:
        if entry.get("type") != "searchResEntry":
            continue
        a = _attrs(entry)
        users.append({
            "dn": entry.get("dn"),
            "sam": _first(a.get("sAMAccountName")),
            "upn": _first(a.get("userPrincipalName")),
            "uac": _first(a.get("userAccountControl")),
            "uac_flags": _uac_flags(_first(a.get("userAccountControl"))),
            "service_principals": a.get("servicePrincipalName") or [],
            "dont_require_preauth": a.get("dontRequirePreAuth") or [],
            "member_of_count": len(a.get("memberOf") or []),
            "admin_count": _first(a.get("adminCount")),
        })
    return {"ok": bool(ok), "result": dict(conn.result or {}), "count": len(users), "users": users[:limit]}


def ldap_groups(conn, base_dn: str, limit: int) -> dict[str, Any]:
    from ldap3 import SUBTREE

    ok = conn.search(
        base_dn, "(objectClass=group)", search_scope=SUBTREE,
        attributes=["sAMAccountName", "distinguishedName", "member", "adminCount"],
        size_limit=limit,
    )
    groups = []
    for entry in conn.response or []:
        if entry.get("type") != "searchResEntry":
            continue
        a = _attrs(entry)
        groups.append({
            "dn": entry.get("dn"),
            "sam": _first(a.get("sAMAccountName")),
            "member_count": len(a.get("member") or []),
            "admin_count": _first(a.get("adminCount")),
        })
    return {"ok": bool(ok), "result": dict(conn.result or {}), "count": len(groups), "groups": groups[:limit]}


def ldap_kerberos_clues(conn, base_dn: str, limit: int) -> dict[str, Any]:
    """Directory-attribute clues only: no TGS/AS-REQ is sent."""
    from ldap3 import SUBTREE

    ok = conn.search(
        base_dn, "(objectClass=user)", search_scope=SUBTREE,
        attributes=[
            "sAMAccountName", "userPrincipalName", "distinguishedName",
            "servicePrincipalName", "userAccountControl", "dontRequirePreAuth",
        ],
        size_limit=limit,
    )
    spn_accounts = []
    without_preauth = []
    for entry in conn.response or []:
        if entry.get("type") != "searchResEntry":
            continue
        a = _attrs(entry)
        sam = str(_first(a.get("sAMAccountName")) or "")
        spns = a.get("servicePrincipalName") or []
        flags = _uac_flags(_first(a.get("userAccountControl")))
        no_preauth = "DONT_REQ_PREAUTH" in flags or str(_first(a.get("dontRequirePreAuth"))).lower() in {"true", "1"}
        kind = "computer" if sam.endswith("$") else ("krbtgt" if sam.lower() == "krbtgt" else "user")
        if spns:
            spn_accounts.append({
                "sam": sam, "kind": kind, "dn": entry.get("dn"),
                "spn_count": len(spns), "service_principals": list(spns)[:50],
                "uac_flags": flags,
            })
        if no_preauth:
            without_preauth.append({
                "sam": sam, "kind": kind, "dn": entry.get("dn"), "uac_flags": flags,
            })
    return {
        "ok": bool(ok),
        "result": dict(conn.result or {}),
        "spn_accounts": spn_accounts,
        "user_spn_accounts": [x for x in spn_accounts if x["kind"] == "user"],
        "without_preauth": without_preauth,
        "notes": [
            "Directory attributes only; no TGS or AS-REQ was sent.",
            "SPN-bearing machine/krbtgt accounts are listed separately from ordinary users.",
            "No passwords were guessed, changed, or sprayed.",
        ],
    }


def ldapdomaindump_export(dc_ip: str, base_dn: str, username: str, password: str) -> dict[str, Any]:
    """Export standard ldapdomaindump JSON for upstream ingest_ad_surface.

    The library version shipped in the worker has a bytes/str SID compatibility
    issue with current ldap3; the local mapGroupsIdsToDns wrapper normalizes the
    SID representation without changing the export format.
    """
    from ldap3 import SIMPLE, Connection, Server
    from ldapdomaindump import domainDumper, domainDumpConfig

    def _sid_text(value: Any) -> str:
        if isinstance(value, str):
            if value.startswith("S-"):
                return value
            try:
                value = value.encode("latin1")
            except Exception:
                return value
        if not isinstance(value, (bytes, bytearray)) or len(value) < 8:
            return str(value)
        revision = value[0]
        count = value[1]
        if count > 15 or len(value) < 8 + 4 * count:
            return bytes(value).hex()
        authority = int.from_bytes(value[2:8], "big")
        subs = [struct.unpack_from("<I", value, 8 + 4 * index)[0] for index in range(count)]
        return f"S-{revision}-{authority}" + "".join(f"-{sub}" for sub in subs)

    server = Server(dc_ip, port=389, get_info=None, connect_timeout=5)
    conn = Connection(
        server, user=username, password=password, authentication=SIMPLE,
        auto_bind=False, receive_timeout=20,
    )
    if not conn.bind():
        result = dict(conn.result or {})
        raise PermissionError(f"LDAP bind failed: {result.get('description', 'unknown')}")
    tempdir = tempfile.mkdtemp(prefix="ldapdomaindump-")
    original_map = domainDumper.mapGroupsIdsToDns
    try:
        def _fixed_map(self: Any) -> dict[int, str]:
            dnmap: dict[int, str] = {}
            for group in self.groups:
                sid = _sid_text(group.objectSid.value)
                dn = group.distinguishedName.values[0]
                if isinstance(dn, bytes):
                    dn = dn.decode("utf-8", "replace")
                dnmap[int(sid.split("-")[-1])] = dn
            self.groups_dnmap = dnmap
            return dnmap

        domainDumper.mapGroupsIdsToDns = _fixed_map
        config = domainDumpConfig()
        config.basepath = tempdir
        config.outputhtml = False
        config.outputgrep = False
        config.outputjson = True
        config.groupedjson = False
        config.lookuphostnames = False
        dumper = domainDumper(server, conn, config, root=base_dn)
        dumper.domainDump()

        files: dict[str, str] = {}
        skipped: dict[str, dict[str, Any]] = {}
        sizes: dict[str, int] = {}
        for name in sorted(os.listdir(tempdir)):
            if not name.endswith(".json"):
                continue
            path = os.path.join(tempdir, name)
            raw = open(path, "rb").read()
            sizes[name] = len(raw)
            if len(raw) > 900 * 1024:
                skipped[name] = {
                    "bytes": len(raw),
                    "reason": "exceeds the 900 KiB bridge content limit; use a larger export path",
                }
                continue
            try:
                data = json.loads(raw.decode("utf-8"))
                if isinstance(data, list):
                    for entry in data:
                        if not isinstance(entry, dict):
                            continue
                        attrs = entry.get("attributes")
                        if isinstance(attrs, dict):
                            for key in list(attrs.keys()):
                                if str(key).lower() in {"unicodepwd", "ms-mcs-admpwd", "userpassword"}:
                                    del attrs[key]
                    files[name] = json.dumps(data, ensure_ascii=False)
                else:
                    files[name] = raw.decode("utf-8")
            except Exception as exc:
                skipped[name] = {
                    "bytes": len(raw),
                    "reason": f"JSON parse failed: {type(exc).__name__}: {exc}",
                }
        return {
            "ok": True,
            "target": dc_ip,
            "source_format": "ldapdomaindump",
            "files": files,
            "file_sizes": sizes,
            "skipped_files": skipped,
            "notes": [
                "Standard ldapdomaindump JSON; no target writes and no password guessing.",
                "Password-like attributes are removed before returning content.",
                "Pass each file content to upstream ingest_ad_surface; use target_host for a DC when only IP scope is available.",
            ],
        }
    finally:
        domainDumper.mapGroupsIdsToDns = original_map
        try:
            conn.unbind()
        except Exception:
            pass
        shutil.rmtree(tempdir, ignore_errors=True)


def _sid_to_text(blob: bytes, offset: int) -> tuple[str, int]:
    """Parse a binary SID and return (S-R-I-S..., end_offset)."""
    if offset < 0 or offset + 8 > len(blob):
        raise ValueError("SID header out of bounds")
    revision = blob[offset]
    count = blob[offset + 1]
    if count > 15:
        raise ValueError("SID sub-authority count out of range")
    end = offset + 8 + 4 * count
    if end > len(blob):
        raise ValueError("SID sub-authorities out of bounds")
    authority = int.from_bytes(blob[offset + 2:offset + 8], "big")
    parts = [
        str(struct.unpack_from("<I", blob, offset + 8 + 4 * index)[0])
        for index in range(count)
    ]
    text = f"S-{revision}-{authority}" + "".join("-" + part for part in parts)
    return text, end


def _flag_names(value: int, table: tuple[tuple[int, str], ...]) -> list[str]:
    return [name for bit, name in table if value & bit]


def _access_mask_names(mask: int) -> list[str]:
    return [name for bit, name in _ACCESS_MASK_BITS if mask & bit]


def _parse_acl(blob: bytes, offset: int, limit: int) -> dict[str, Any]:
    if offset <= 0 or offset + 8 > len(blob):
        raise ValueError("ACL header out of bounds")
    revision, _sbz1, acl_size, ace_count, _sbz2 = struct.unpack_from("<BBHHH", blob, offset)
    end = offset + acl_size
    if acl_size < 8 or end > len(blob):
        raise ValueError("ACL size out of bounds")
    aces: list[dict[str, Any]] = []
    errors: list[str] = []
    position = offset + 8
    for index in range(ace_count):
        if position + 8 > end:
            errors.append(f"ACE {index}: truncated header")
            break
        ace_type, ace_flags, ace_size, mask = struct.unpack_from("<BBHI", blob, position)
        if ace_size < 8 or position + ace_size > end:
            errors.append(f"ACE {index}: invalid size {ace_size}")
            break
        ace_end = position + ace_size
        sid: str | None = None
        object_flags: int | None = None
        try:
            if ace_type in _OBJECT_ACE_TYPES:
                if position + 12 > ace_end:
                    raise ValueError("object ACE flags out of bounds")
                object_flags = struct.unpack_from("<I", blob, position + 8)[0]
                sid_offset = position + 12
                if object_flags & 0x1:
                    sid_offset += 16
                if object_flags & 0x2:
                    sid_offset += 16
            else:
                sid_offset = position + 8
            sid_text, _sid_end = _sid_to_text(blob[:ace_end], sid_offset)
            sid = sid_text
        except Exception as exc:
            errors.append(f"ACE {index}: SID parse failed: {exc}")
        if len(aces) < limit:
            entry: dict[str, Any] = {
                "type": ace_type,
                "type_name": _ACE_TYPE_NAMES.get(ace_type, f"UNKNOWN_0x{ace_type:02X}"),
                "flags": _flag_names(ace_flags, _ACE_FLAG_NAMES),
                "access_mask": f"0x{mask:08X}",
                "rights": _access_mask_names(mask),
                "sid": sid,
                "sid_label": _WELL_KNOWN_SIDS.get(sid) if sid else None,
            }
            if object_flags is not None:
                entry["object_flags"] = f"0x{object_flags:08X}"
            aces.append(entry)
        position = ace_end
    return {
        "revision": revision,
        "acl_size": acl_size,
        "ace_count": ace_count,
        "aces": aces,
        "truncated": ace_count > len(aces),
        "parse_errors": errors[:20],
    }


def parse_security_descriptor(blob: bytes, limit: int = 200) -> dict[str, Any]:
    """Parse the owner/group/DACL portion of a self-relative SD, read-only."""
    if not isinstance(blob, (bytes, bytearray)):
        raise TypeError("security descriptor must be bytes")
    data = bytes(blob)
    if len(data) < 20:
        raise ValueError("security descriptor shorter than its header")
    revision, _sbz1, control, owner_off, group_off, sacl_off, dacl_off = struct.unpack_from(
        "<BBHIIII", data, 0
    )
    owner_sid = None
    group_sid = None
    errors: list[str] = []
    try:
        if owner_off:
            owner_sid, _ = _sid_to_text(data, owner_off)
    except Exception as exc:
        errors.append(f"owner SID: {exc}")
    try:
        if group_off:
            group_sid, _ = _sid_to_text(data, group_off)
    except Exception as exc:
        errors.append(f"group SID: {exc}")

    dacl_present = bool(control & 0x0004)
    dacl: dict[str, Any] | None = None
    dacl_status = "not_present"
    if dacl_off:
        try:
            dacl = _parse_acl(data, dacl_off, limit)
            dacl_status = "present"
        except Exception as exc:
            dacl_status = "parse_error"
            errors.append(f"DACL: {exc}")
    elif dacl_present:
        dacl_status = "null_dacl"

    return {
        "revision": revision,
        "control": f"0x{control:04X}",
        "control_flags": _flag_names(control, _SD_CONTROL_FLAGS),
        "owner_sid": owner_sid,
        "owner_sid_label": _WELL_KNOWN_SIDS.get(owner_sid) if owner_sid else None,
        "group_sid": group_sid,
        "group_sid_label": _WELL_KNOWN_SIDS.get(group_sid) if group_sid else None,
        "sacl_offset": sacl_off,
        "dacl_status": dacl_status,
        "dacl": dacl,
        "parse_errors": errors,
    }


def samr_local_enum(target: str, username: str, password: str, limit: int = 200) -> dict[str, Any]:
    """Enumerate local (or domain) SAM domains/users/groups over SAMR, read-only."""
    from impacket.dcerpc.v5 import samr, transport as dcerpc_transport

    user, domain = _split_smb_username(username)
    trans = None
    dce = None
    try:
        connected = False
        last_exc: Exception | None = None
        # Local-account forms such as HOST\user or .\user: Windows accepts the
        # local SAM logon with an empty domain; if the host prefix was taken
        # as an AD domain the server answers STATUS_LOGON_FAILURE. Retry once
        # with an empty domain so workgroup-style credential files work.
        for dom in ([domain, ""] if domain else [""]):
            try:
                trans = dcerpc_transport.SMBTransport(
                    target, remote_host=target, filename="samr",
                    username=user, password=password, domain=dom,
                )
                dce = trans.get_dce_rpc()
                dce.connect()
                connected = True
                break
            except Exception as exc:
                last_exc = exc
                if dce is not None:
                    try:
                        dce.disconnect()
                    except Exception:
                        pass
                if trans is not None:
                    try:
                        trans.get_smb_connection().logoff()
                    except Exception:
                        pass
                trans = None
                dce = None
                if dom and _is_logon_failure(exc):
                    continue
                raise
        if not connected:
            if last_exc is not None:
                raise last_exc
            raise RuntimeError("SAMR transport did not connect")
        dce.bind(samr.MSRPC_UUID_SAMR)
        server = samr.hSamrConnect(dce, "\\\\" + target)["ServerHandle"]
        enum = samr.hSamrEnumerateDomainsInSamServer(dce, server)

        def _names(response: Any) -> list[str]:
            result = []
            for item in (response["Buffer"]["Buffer"] if response else []):
                try:
                    result.append(str(item["Name"]))
                except Exception:
                    continue
            return result

        domains: dict[str, Any] = {}
        for item in enum["Buffer"]["Buffer"]:
            name = str(item["Name"])
            entry: dict[str, Any] = {}
            try:
                domain_id = samr.hSamrLookupDomainInSamServer(dce, server, name)["DomainId"]
                handle = samr.hSamrOpenDomain(
                    dce, server, samr.DOMAIN_LOOKUP | samr.DOMAIN_LIST_ACCOUNTS, domain_id
                )["DomainHandle"]
                try:
                    try:
                        users = _names(samr.hSamrEnumerateUsersInDomain(dce, handle))
                        entry["users"] = users[:limit]
                        entry["users_count"] = len(users)
                    except Exception as exc:
                        entry["users_error"] = f"{type(exc).__name__}: {exc}"
                    try:
                        groups = _names(samr.hSamrEnumerateGroupsInDomain(dce, handle))
                        entry["groups"] = groups[:limit]
                        entry["groups_count"] = len(groups)
                    except Exception as exc:
                        entry["groups_error"] = f"{type(exc).__name__}: {exc}"
                    # Local groups on a member/workgroup host are SAM aliases
                    # (the Builtin domain), not domain groups. Enumerate them
                    # explicitly so a local Administrators/Users list is visible.
                    try:
                        aliases = _names(samr.hSamrEnumerateAliasesInDomain(dce, handle))
                        entry["aliases"] = aliases[:limit]
                        entry["aliases_count"] = len(aliases)
                    except Exception as exc:
                        entry["aliases_error"] = f"{type(exc).__name__}: {exc}"
                finally:
                    try:
                        samr.hSamrCloseHandle(dce, handle)
                    except Exception:
                        pass
            except Exception as exc:
                entry["error"] = f"{type(exc).__name__}: {exc}"
            domains[name] = entry
        return {
            "ok": True,
            "target": target,
            "domains": domains,
            "notes": [
                "SAMR enumeration is read-only; no account, group, or password was changed.",
                "Local workgroup hosts typically expose an account domain named after the computer plus Builtin.",
                "Local groups (for example Administrators) are returned as 'aliases' under the Builtin domain.",
            ],
        }
    finally:
        try:
            if dce is not None:
                dce.disconnect()
        except Exception:
            pass
        try:
            if trans is not None:
                trans.get_smb_connection().logoff()
        except Exception:
            pass


def _ndr_text(obj: Any) -> str:
    try:
        data = obj.fields["Data"]
        text = data.fields["Data"] if hasattr(data, "fields") else data
        if isinstance(text, (bytes, bytearray)):
            text = text.decode("utf-16le", errors="replace")
        return str(text or "").rstrip("\x00")
    except Exception:
        return ""


def _validate_share_name(share: str) -> str:
    name = str(share or "").strip()
    if not name:
        return ""
    if (
        len(name) > 128
        or name in {".", ".."}
        or any(ch in name for ch in ("\\", "/", "\x00"))
    ):
        raise ValueError("invalid share name")
    return name


def _split_smb_username(username: str) -> tuple[str, str]:
    """Return (user, domain) for impacket SMB/SAMR logons.

    HOST\\user and .\\user are local-account forms; an empty domain is the
    portable spelling for the local SAM logon (a literal "." is normalised).
    """
    raw = str(username or "").strip()
    user = raw
    domain = ""
    if "\\" in raw:
        domain, user = raw.split("\\", 1)
        domain = domain.strip()
        user = user.strip()
        if domain == ".":
            domain = ""
    return user, domain


def _is_logon_failure(exc: BaseException) -> bool:
    text = str(exc)
    return "STATUS_LOGON_FAILURE" in text or "STATUS_WRONG_PASSWORD" in text


def _smb_login(conn: Any, target: str, username: str, password: str) -> Any:
    """Log in with domain format plus a local-account empty-domain fallback."""
    from impacket.smbconnection import SMBConnection

    user, domain = _split_smb_username(username)
    try:
        conn.login(user, password, domain)
        return conn
    except Exception as exc:
        if not domain or not _is_logon_failure(exc):
            raise
        try:
            conn.logoff()
        except Exception:
            pass
    retry = SMBConnection(target, target, sess_port=445, timeout=10)
    retry.login(user, password)
    return retry


def smb_shares(target: str, username: str, password: str, share: str = "", limit: int = 200) -> dict[str, Any]:
    from impacket.smbconnection import SMBConnection

    share = _validate_share_name(share)
    conn = None
    out: dict[str, Any] = {"target": target}
    try:
        conn = SMBConnection(target, target, sess_port=445, timeout=10)
        conn = _smb_login(conn, target, username, password)
        shares = []
        for s in conn.listShares():
            try:
                share_type = s.fields["shi1_type"].fields.get("Data")
            except Exception:
                share_type = None
            shares.append({
                "name": _ndr_text(s.fields["shi1_netname"]),
                "type": share_type,
                "remark": _ndr_text(s.fields["shi1_remark"]),
            })
        out["shares"] = shares
        if share:
            conn.connectTree(share)
            entries = []
            for f in conn.listPath(share, "*"):
                try:
                    name = f.get_longname()
                except Exception:
                    name = None
                if name in {".", ".."} or not name:
                    continue
                entries.append({"name": name, "size": getattr(f, "file_size", None)})
            out["share_entries"] = entries[:limit]
        out["ok"] = True
    except Exception as exc:
        out["ok"] = False
        out["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        if conn is not None:
            try:
                conn.logoff()
            except Exception:
                pass
    return out


def smb_acl(target: str, username: str, password: str, share: str = "", limit: int = 200) -> dict[str, Any]:
    """Read owner/group/DACL security descriptors of SMB share roots.

    This requests READ_CONTROL only and uses SMB2 QUERY_INFO(SECURITY).  It
    never writes an ACL, changes ownership, or uses a setter.  When ``share``
    is omitted every listed share is attempted; per-share access-denied is a
    structured observation rather than a top-level tool failure.
    """
    from impacket.smbconnection import SMBConnection
    from impacket.smb3structs import (
        DACL_SECURITY_INFORMATION,
        FILE_DIRECTORY_FILE,
        FILE_OPEN,
        FILE_READ_ATTRIBUTES,
        GROUP_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION,
        READ_CONTROL,
        SMB2_0_INFO_SECURITY,
    )

    share = _validate_share_name(share)
    conn = None
    out: dict[str, Any] = {"target": target}
    try:
        conn = SMBConnection(target, target, sess_port=445, timeout=10)
        conn = _smb_login(conn, target, username, password)
        if share:
            names = [share]
        else:
            names = []
            for item in conn.listShares():
                name = _ndr_text(item.fields["shi1_netname"]).strip()
                if name:
                    names.append(name)
        names = names[:limit]
        results: list[dict[str, Any]] = []
        for name in names:
            record: dict[str, Any] = {
                "name": name,
                "scope": "ntfs_share_root_security_descriptor",
            }
            tid = None
            fid = None
            try:
                tid = conn.connectTree(name)
                fid = conn.openFile(
                    tid,
                    "",
                    desiredAccess=READ_CONTROL | FILE_READ_ATTRIBUTES,
                    shareMode=0x7,
                    creationOption=FILE_DIRECTORY_FILE,
                    creationDisposition=FILE_OPEN,
                    fileAttributes=0,
                )
                blob = conn._SMBConnection.queryInfo(
                    tid,
                    fid,
                    infoType=SMB2_0_INFO_SECURITY,
                    fileInfoClass=0,
                    additionalInformation=(
                        OWNER_SECURITY_INFORMATION
                        | GROUP_SECURITY_INFORMATION
                        | DACL_SECURITY_INFORMATION
                    ),
                )
                if isinstance(blob, str):
                    blob = blob.encode("latin1", errors="replace")
                record["security_descriptor"] = parse_security_descriptor(bytes(blob), limit)
                record.update({"ok": True, "status": "acl_observed"})
            except Exception as exc:
                message = f"{type(exc).__name__}: {exc}"
                lowered = message.lower()
                if "access_denied" in lowered or "access denied" in lowered:
                    status = "access_denied"
                elif "object_name_not_found" in lowered or "bad_network_name" in lowered:
                    status = "share_not_found"
                else:
                    status = "error"
                record.update({"ok": False, "status": status, "error": message[:500]})
            finally:
                if fid is not None:
                    try:
                        conn.closeFile(tid, fid)
                    except Exception:
                        pass
                if tid is not None:
                    try:
                        conn.disconnectTree(tid)
                    except Exception:
                        pass
            results.append(record)
        observed = sum(1 for item in results if item.get("ok"))
        denied = sum(1 for item in results if item.get("status") == "access_denied")
        if observed:
            status = "acl_observed"
        elif denied:
            status = "access_denied"
        else:
            status = "no_acl_observed"
        out.update({
            "ok": True,
            "status": status,
            "shares": results,
            "checked_count": len(results),
            "observed_count": observed,
            "denied_count": denied,
            "limitations": [
                "Reads the share-root SMB object security descriptor (owner/group/DACL).",
                "Does not read the Server Service share-level ACL; that requires separate permissions.",
                "ACEs are observations, not an effective-access decision for any account.",
                "No permission, owner, or object was changed.",
            ],
        })
    except Exception as exc:
        out["ok"] = False
        out["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        if conn is not None:
            try:
                conn.logoff()
            except Exception:
                pass
    return out


def main() -> int:
    try:
        request = json.load(sys.stdin)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": f"invalid request JSON: {exc}"}, ensure_ascii=False))
        return 1
    if not isinstance(request, dict):
        print(json.dumps({"ok": False, "error": "request must be a JSON object"}, ensure_ascii=False))
        return 1
    try:
        mode = str(request.get("mode") or "overview").strip().lower()
        dc_ip = str(request.get("dc_ip") or "").strip()
        username = str(request.get("username") or "").strip()
        password = str(request.get("password") or "")
        domain = str(request.get("domain") or "").strip()
        base_dn = str(request.get("base_dn") or "").strip()
        if not username or not password:
            raise ValueError("username and password are required")
        ldap_mode = mode in {"overview", "users", "groups", "kerberos-clues", "ldapdomaindump", "all"}
        if ldap_mode and not base_dn:
            base_dn = _domain_to_dn(domain)
        if ldap_mode and not dc_ip:
            raise ValueError("dc_ip, username and password are required for LDAP modes")
        if mode in {"smb-shares", "samr-enum", "smb-acl"} and not (request.get("smb_target") or dc_ip):
            raise ValueError("smb_target or dc_ip is required for SMB/SAMR modes")
        limit = max(1, min(int(request.get("limit") or 200), 500))
        if mode == "smb-shares":
            result = smb_shares(
                str(request.get("smb_target") or dc_ip), username, password,
                str(request.get("share") or ""), limit,
            )
        elif mode == "samr-enum":
            result = samr_local_enum(
                str(request.get("smb_target") or dc_ip), username, password, limit
            )
        elif mode == "smb-acl":
            result = smb_acl(
                str(request.get("smb_target") or dc_ip), username, password,
                str(request.get("share") or ""), limit,
            )
        elif mode == "all":
            conn = _ldap_connection(dc_ip, username, password)
            try:
                result = {
                    "ok": True,
                    "ldap": {
                        "overview": ldap_overview(conn, base_dn),
                        "users": ldap_users(conn, base_dn, limit),
                        "groups": ldap_groups(conn, base_dn, limit),
                        "kerberos_clues": ldap_kerberos_clues(conn, base_dn, limit),
                    },
                    "smb": smb_shares(str(request.get("smb_target") or dc_ip), username, password, str(request.get("share") or ""), limit),
                }
            finally:
                try:
                    conn.unbind()
                except Exception:
                    pass
        else:
            conn = _ldap_connection(dc_ip, username, password)
            try:
                if mode == "overview":
                    result = {"ok": True, "overview": ldap_overview(conn, base_dn)}
                elif mode == "users":
                    result = {"ok": True, "users": ldap_users(conn, base_dn, limit)}
                elif mode == "groups":
                    result = {"ok": True, "groups": ldap_groups(conn, base_dn, limit)}
                elif mode == "kerberos-clues":
                    result = {"ok": True, "kerberos_clues": ldap_kerberos_clues(conn, base_dn, limit)}
                elif mode == "ldapdomaindump":
                    result = ldapdomaindump_export(dc_ip, base_dn, username, password)
                else:
                    raise ValueError(
                        "mode must be overview, users, groups, kerberos-clues, smb-shares, "
                        "smb-acl, samr-enum, ldapdomaindump, or all"
                    )
            finally:
                try:
                    conn.unbind()
                except Exception:
                    pass
    except Exception as exc:
        result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    print(json.dumps(result, ensure_ascii=False, default=str))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
