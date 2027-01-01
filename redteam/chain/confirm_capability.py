#!/usr/bin/env python3
"""Operator-only capability confirmation CLI.

The MCP bridge can only write ``claimed`` capabilities.  This CLI is the
deliberate operator action that re-validates structured evidence and promotes
one claimed capability to ``verified``.  Without ``--confirm`` it is a
read-only preview.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

CHAIN_DIR = Path(__file__).resolve().parent
if str(CHAIN_DIR) not in sys.path:
    sys.path.insert(0, str(CHAIN_DIR))

import attack_chain  # noqa: E402


def _default_operator() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return os.environ.get("USERNAME") or os.environ.get("USER") or "operator"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Confirm one claimed capability as operator-verified (not an Agent tool)."
    )
    parser.add_argument("--scan-id", required=True, help="Scan/campaign id from redteam_nmap_scan.")
    parser.add_argument("--campaign-id", default="", help="Optional campaign id; defaults to --scan-id.")
    parser.add_argument("--capability-id", type=int, required=True, help="host_capability.id to confirm.")
    parser.add_argument(
        "--evidence-id",
        default=None,
        help=(
            "Structured evidence_ref to attest for this capability. Supported: "
            "evidence:<id>, nuclei:<run_id>:<batch_id>:<line_number>, or "
            "finding:<finding_id>[:<sha256>] (operator attestation). "
            "Defaults to the capability's stored evidence_ref."
        ),
    )
    parser.add_argument(
        "--transcript-sha256",
        default="",
        help="64-hex transcript hash for an operator-attested finding:<id> reference.",
    )
    parser.add_argument("--verified-by", default="", help="Operator identity; defaults to the OS user.")
    parser.add_argument("--note", default="", help="Optional operator review note (appended).")
    parser.add_argument("--confirm", action="store_true", help="Actually promote to verified.")
    parser.add_argument("--db", type=Path, default=attack_chain.DEFAULT_DB)
    args = parser.parse_args(argv)
    try:
        result = attack_chain.confirm_capability(
            args.campaign_id or args.scan_id,
            args.capability_id,
            args.db,
            evidence_ref=args.evidence_id,
            transcript_sha256=args.transcript_sha256,
            verified_by=args.verified_by or _default_operator(),
            note=args.note,
            confirm=args.confirm,
        )
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
