from __future__ import annotations

import json
import struct
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import ad_readonly  # noqa: E402
import run_ad_readonly  # noqa: E402


def _sid(*subauthorities: int) -> bytes:
    authority = 5 if subauthorities else 0
    data = bytes([1, len(subauthorities)]) + authority.to_bytes(6, "big")
    for value in subauthorities:
        data += struct.pack("<I", value)
    return data


def _ace(ace_type: int, flags: int, mask: int, sid: bytes) -> bytes:
    size = 8 + len(sid)
    return struct.pack("<BBHI", ace_type, flags, size, mask) + sid


def _sample_descriptor(*, with_dacl: bool = True, control_extra: int = 0) -> bytes:
    owner = _sid(32, 544)
    group = _sid(11)
    header_size = 20
    owner_off = header_size
    group_off = owner_off + len(owner)
    dacl_off = group_off + len(group)
    dacl = b""
    if with_dacl:
        aces = [
            _ace(0x00, 0x00, 0x001200A9, _sid(11)),
            _ace(0x01, 0x0B, 0x00000002, _sid(32, 544)),
        ]
        body = b"".join(aces)
        dacl = struct.pack("<BBHHH", 2, 0, 8 + len(body), len(aces), 0) + body
    dacl_offset = dacl_off if with_dacl else 0
    control = 0x8000 | 0x0004 | control_extra
    header = struct.pack(
        "<BBHIIII", 1, 0, control, owner_off, group_off, 0, dacl_offset
    )
    return header + owner + group + dacl


class SecurityDescriptorParseTests(unittest.TestCase):
    def test_parses_owner_group_dacl_and_aces(self) -> None:
        parsed = ad_readonly.parse_security_descriptor(_sample_descriptor())
        self.assertEqual(parsed["owner_sid"], "S-1-5-32-544")
        self.assertEqual(parsed["owner_sid_label"], "BUILTIN\\Administrators")
        self.assertEqual(parsed["group_sid"], "S-1-5-11")
        self.assertEqual(parsed["group_sid_label"], "Authenticated Users")
        self.assertEqual(parsed["dacl_status"], "present")
        self.assertEqual(parsed["dacl"]["ace_count"], 2)
        self.assertFalse(parsed["dacl"]["truncated"])
        first, second = parsed["dacl"]["aces"]
        self.assertEqual(first["type_name"], "ACCESS_ALLOWED")
        self.assertEqual(first["sid_label"], "Authenticated Users")
        self.assertIn("FILE_LIST_DIRECTORY_OR_READ_DATA", first["rights"])
        self.assertIn("READ_CONTROL", first["rights"])
        self.assertEqual(second["type_name"], "ACCESS_DENIED")
        self.assertEqual(second["sid"], "S-1-5-32-544")
        self.assertIn("INHERIT_ONLY_ACE", second["flags"])
        self.assertIn("CONTAINER_INHERIT_ACE", second["flags"])
        self.assertEqual(parsed["parse_errors"], [])

    def test_aces_are_bounded_by_limit(self) -> None:
        parsed = ad_readonly.parse_security_descriptor(_sample_descriptor(), limit=1)
        self.assertEqual(len(parsed["dacl"]["aces"]), 1)
        self.assertTrue(parsed["dacl"]["truncated"])

    def test_null_dacl_is_reported_as_absent_not_allow(self) -> None:
        parsed = ad_readonly.parse_security_descriptor(_sample_descriptor(with_dacl=False))
        self.assertEqual(parsed["dacl_status"], "null_dacl")
        self.assertIsNone(parsed["dacl"])
        self.assertIn("SE_DACL_PRESENT", parsed["control_flags"])

    def test_truncated_security_descriptor_rejected(self) -> None:
        with self.assertRaises(ValueError):
            ad_readonly.parse_security_descriptor(b"\x01\x00\x04\x94")

    def test_share_name_validation(self) -> None:
        self.assertEqual(ad_readonly._validate_share_name(" share "), "share")
        self.assertEqual(ad_readonly._validate_share_name(""), "")
        for bad in ("..", "a/b", "a\\b", "bad\x00name", "x" * 129):
            with self.assertRaises(ValueError):
                ad_readonly._validate_share_name(bad)


class WorkerRunnerTests(unittest.TestCase):
    def test_image_request_is_read_only_and_keeps_password_out_of_argv(self) -> None:
        completed = mock.Mock(stdout=json.dumps({"ok": True, "target": "192.0.2.5"}), stderr="")
        with mock.patch.object(run_ad_readonly, "_docker", return_value="docker"), \
                mock.patch.object(run_ad_readonly.subprocess, "run", return_value=completed) as run:
            result = run_ad_readonly._run_image_request(
                {"username": "u", "password": "fixture-secret"}, "artex-redteam-worker:test", 30
            )
        argv = run.call_args.args[0]
        self.assertEqual(argv[0], "docker")
        self.assertIn("--read-only", argv)
        self.assertIn("--cap-drop", argv)
        self.assertEqual(argv[argv.index("--cap-drop") + 1], "ALL")
        self.assertIn("--security-opt", argv)
        self.assertEqual(argv[-1], "artex-redteam-worker:test")
        self.assertNotIn("fixture-secret", " ".join(argv))
        self.assertIn("fixture-secret", run.call_args.kwargs["input"])
        self.assertEqual(result["ok"], True)
        self.assertEqual(result["worker_backend"], "image")
        self.assertEqual(result["worker_target"], "artex-redteam-worker:test")

    def test_image_request_rejects_invalid_reference(self) -> None:
        result = run_ad_readonly._run_image_request({}, "bad image; rm", 30)
        self.assertFalse(result["ok"])
        self.assertIn("invalid", result["error"])


class SamrEnumerationTests(unittest.TestCase):
    def test_local_groups_are_enumerated_as_builtin_aliases(self) -> None:
        class FakeDCE:
            def connect(self) -> None:
                pass

            def bind(self, uuid: object) -> None:
                pass

            def disconnect(self) -> None:
                pass

        class FakeSmbConnection:
            def logoff(self) -> None:
                pass

        class FakeTransport:
            def __init__(self, *args: object, **kwargs: object) -> None:
                pass

            def get_dce_rpc(self) -> FakeDCE:
                return FakeDCE()

            def get_smb_connection(self) -> FakeSmbConnection:
                return FakeSmbConnection()

        samr = types.ModuleType("impacket.dcerpc.v5.samr")
        transport = types.ModuleType("impacket.dcerpc.v5.transport")
        transport.SMBTransport = FakeTransport  # type: ignore[attr-defined]
        samr.MSRPC_UUID_SAMR = object()  # type: ignore[attr-defined]
        samr.DOMAIN_LOOKUP = 1  # type: ignore[attr-defined]
        samr.DOMAIN_LIST_ACCOUNTS = 2  # type: ignore[attr-defined]
        samr.hSamrConnect = lambda dce, name: {"ServerHandle": "srv"}  # type: ignore[attr-defined]
        samr.hSamrEnumerateDomainsInSamServer = lambda dce, srv: {  # type: ignore[attr-defined]
            "Buffer": {"Buffer": [{"Name": "DESKTOP-TEST"}, {"Name": "Builtin"}]}
        }
        samr.hSamrLookupDomainInSamServer = lambda dce, srv, name: {"DomainId": name}  # type: ignore[attr-defined]
        samr.hSamrOpenDomain = lambda dce, srv, mask, did: {"DomainHandle": did}  # type: ignore[attr-defined]
        samr.hSamrEnumerateUsersInDomain = lambda dce, handle: {  # type: ignore[attr-defined]
            "Buffer": {
                "Buffer": [{"Name": "Administrator"}, {"Name": "localadmin"}]
                if handle == "DESKTOP-TEST" else []
            }
        }
        samr.hSamrEnumerateGroupsInDomain = lambda dce, handle: {  # type: ignore[attr-defined]
            "Buffer": {"Buffer": [{"Name": "None"}] if handle == "DESKTOP-TEST" else []}
        }
        samr.hSamrEnumerateAliasesInDomain = lambda dce, handle: {  # type: ignore[attr-defined]
            "Buffer": {
                "Buffer": [{"Name": "Administrators"}, {"Name": "Users"}]
                if handle == "Builtin" else []
            }
        }
        samr.hSamrCloseHandle = lambda dce, handle: None  # type: ignore[attr-defined]
        with mock.patch.dict(
            sys.modules,
            {
                "impacket": types.ModuleType("impacket"),
                "impacket.dcerpc": types.ModuleType("impacket.dcerpc"),
                "impacket.dcerpc.v5": types.ModuleType("impacket.dcerpc.v5"),
                "impacket.dcerpc.v5.samr": samr,
                "impacket.dcerpc.v5.transport": transport,
            },
        ):
            result = ad_readonly.samr_local_enum("192.0.2.10", "localadmin", "fixture-secret", limit=10)
        self.assertTrue(result["ok"])
        desktop = result["domains"]["DESKTOP-TEST"]
        self.assertEqual(desktop["users"], ["Administrator", "localadmin"])
        self.assertEqual(desktop["aliases_count"], 0)
        builtin = result["domains"]["Builtin"]
        self.assertEqual(builtin["aliases"], ["Administrators", "Users"])
        self.assertEqual(builtin["aliases_count"], 2)
        self.assertEqual(builtin["groups_count"], 0)
        self.assertIn("aliases", " ".join(result["notes"]))
        self.assertNotIn("fixture-secret", json.dumps(result))


class SmbLoginTests(unittest.TestCase):
    def test_split_smb_username_forms(self) -> None:
        self.assertEqual(ad_readonly._split_smb_username(r"DESKTOP-TEST\localadmin"), ("localadmin", "DESKTOP-TEST"))
        self.assertEqual(ad_readonly._split_smb_username(r".\localadmin"), ("localadmin", ""))
        self.assertEqual(ad_readonly._split_smb_username("localadmin"), ("localadmin", ""))
        self.assertEqual(ad_readonly._split_smb_username(r"LABDOMAIN\domainuser"), ("domainuser", "LABDOMAIN"))

    def test_smb_login_retries_local_account_with_empty_domain(self) -> None:
        created: list[object] = []

        class FakeConn:
            def __init__(self, *args: object, **kwargs: object) -> None:
                self.logins: list[tuple[object, ...]] = []
                self.logged_off = False
                created.append(self)

            def login(self, *args: object, **kwargs: object) -> None:
                self.logins.append(args)
                if len(created) == 1:
                    raise RuntimeError("SMB SessionError: STATUS_LOGON_FAILURE")

            def logoff(self) -> None:
                self.logged_off = True

        mod = types.ModuleType("impacket.smbconnection")
        mod.SMBConnection = FakeConn  # type: ignore[attr-defined]
        with mock.patch.dict(
            sys.modules,
            {"impacket": types.ModuleType("impacket"), "impacket.smbconnection": mod},
        ):
            result = ad_readonly._smb_login(
                FakeConn(), "192.0.2.20", r"DESKTOP-TEST\localadmin", "fixture-secret"
            )
        self.assertIs(result, created[1])
        first = created[0]
        second = created[1]
        self.assertEqual(first.logins, [("localadmin", "fixture-secret", "DESKTOP-TEST")])
        self.assertTrue(first.logged_off)
        self.assertEqual(second.logins, [("localadmin", "fixture-secret")])


if __name__ == "__main__":
    unittest.main()
