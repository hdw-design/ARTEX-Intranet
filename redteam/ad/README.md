# AD Read-only Framework (P2 step 1)

This is the first P2 building block: fixed-schema, read-only AD enumeration
using the operator-provided lab account. It is available both as the operator
CLI below and as the bridge MCP tool `redteam_ad_readonly`. It does **not**
perform password spraying, Kerberos ticket requests, SMB relay, writes, or
exploitation.

## Backend

The bridge/host venv does not ship `ldap3` or `impacket`. The preferred
backend is the dedicated worker image `artex-redteam-worker:0.2.0`, built by
`build-worker.ps1` from `Dockerfile.worker` (Debian 12 / Python 3.11, pinned
`python3-ldap3=2.9.1-2` and `python3-impacket=0.10.0-4`, worker baked at
`/opt/redteam/ad_readonly.py`). The host runner starts one ephemeral
container with a read-only root filesystem, drops all capabilities, and sends
one JSON request over stdin. The credential is read from `REDTEAM_AD_USERNAME`
/ `REDTEAM_AD_PASSWORD` on the host (or a no-echo prompt) and is never written
to the project, logs or reports.

Set `REDTEAM_AD_WORKER_IMAGE` (or pass `--worker-image`) to use the image.
It takes precedence over the legacy `REDTEAM_AD_CONTAINER` / `--container`
path, which copies the worker to `/tmp` in the test panel container. The
bridge `/health` reports `ad_worker_mode` and `ad_worker_image`; tool results
and evidence reports include `worker_backend=image` and `worker_target`.
The host CLI has no built-in lab IP; pass `--dc-ip DC_IP` (or set
`REDTEAM_AD_DC_IP`) for LDAP modes.

For the MCP tool, set `REDTEAM_AD_USERNAME`, `REDTEAM_AD_PASSWORD`,
`REDTEAM_AD_CONTAINER` and `REDTEAM_AD_DOMAIN` in the environment that starts
the bridge; `/health` exposes only `ad_readonly_enabled` (no values). The tool
does not accept credentials in its arguments. It requires the host to already
belong to the scan campaign, records an evidence row by default, and returns
`evidence_ref=evidence:<id>`.

## Commands

```powershell
$env:REDTEAM_AD_USERNAME = "test@example.test"
$env:REDTEAM_AD_PASSWORD = "<lab password>"   # keep out of shell history/docs
$py = "redteam\.venv\Scripts\python.exe"

& powershell.exe -NoProfile -ExecutionPolicy Bypass -File redteam\ad\build-worker.ps1
& $py redteam\ad\run_ad_readonly.py --mode overview --dc-ip DC_IP
& $py redteam\ad\run_ad_readonly.py --mode overview --dc-ip DC_IP --worker-image artex-redteam-worker:0.2.0
& $py redteam\ad\run_ad_readonly.py --mode users --dc-ip DC_IP
& $py redteam\ad\run_ad_readonly.py --mode groups --dc-ip DC_IP
& $py redteam\ad\run_ad_readonly.py --mode ldapdomaindump --dc-ip DC_IP
& $py redteam\ad\run_ad_readonly.py --mode smb-shares --smb-target WIN_IP --share "测试"
& $py redteam\ad\run_ad_readonly.py --mode smb-acl --smb-target DC_IP --share NETLOGON
```

Modes:

- `overview`: domain/password-policy attributes, user/group counts, user SPN
  and pre-auth flags, privileged group members.
- `users`: bounded user attributes (`servicePrincipalName`, `userAccountControl`,
  `dontRequirePreAuth`, group count).
- `groups`: bounded group list and member counts.
- `kerberos-clues`: LDAP attribute clues only (SPN-bearing accounts and
  `DONT_REQ_PREAUTH` accounts); no TGS/AS-REQ is sent and no Kerberoasting or
  AS-REP request is performed.
- `ldapdomaindump`: exports standard `ldapdomaindump` JSON (users, groups,
  computers, policy, trusts) through the worker's ldap3 connection. The result
  returns each file's text under `files` (up to 900 KiB per file), strips
  password-like attributes, and is ready to be passed to upstream
  `ingest_ad_surface` / `ad_attack_paths` for offline AD graph analysis. Tested
  against the upstream `adgraph` parser with zero skipped records.
- `smb-shares`: authenticated share listing; optional read-only directory
  listing for one named share.
- `smb-acl`: read owner/group/DACL of SMB share roots with SMB2
  `QUERY_INFO(SECURITY)` using `READ_CONTROL`; returns ACE type/flags,
  access mask/rights labels and SID. With `--share` it checks one share,
  otherwise every listed share (bounded by `--limit`). Per-share
  `access_denied` is a structured observation.
- `all`: LDAP overview + users + groups + Kerberos clues + SMB shares (no file
  contents).

## Current limits / next P2 steps

- The MCP tool `redteam_ad_readonly` now wraps the same fixed request schema,
  requires scope/campaign membership, is audited, and registers evidence.
- Generic SMB share enumeration for workgroup hosts is exposed separately as
  `redteam_smb_readonly`: it accepts operator-provided per-host local
  credentials via `REDTEAM_SMB_CREDENTIALS_FILE` (or a single fallback account),
  lists shares/optional directory entries, and registers evidence.
  `mode=samr` additionally enumerates local SAM domains/users/groups read-only
  through impacket's SAMR transport (same per-host credentials).
- `mode=acl` (worker `smb-acl`) reads the **share-root object security
  descriptor** (NTFS/file-system ACL). It does not read the Server Service
  share-level ACL (the ordinary test account received `access_denied` for
  levels 502/503), and it is not an effective-access engine. On `WIN_IP` the
  `测试` share returned 4 ACEs, including `Everyone` with mask `0x001F01FF`;
  treat this as an observation, not a finding by itself.
- Kerberos-specific checks are surfaced as attributes only (`kerberos-clues`);
  no TGS/AS-REQ requests are made here.
- WinRM/RDP/MSSQL service discovery is still done through Nmap; protocol
  adapters and evidence registration come after the LDAP/SMB MVP.
- The dedicated image path is implemented and has been shadow-tested against
  the old panel-container path (`overview`, `shares`, `samr`, `acl`). The
current base is the project's hardened `artex-worker-intranet:0.7.3` tag,
  not a minimal Python slim image; base digest pinning/minimization remains
  for a later build when the registry is reachable. The legacy panel-container
  path remains an explicit fallback via `REDTEAM_AD_CONTAINER`.
