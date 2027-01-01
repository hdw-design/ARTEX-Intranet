---
name: redteam-intranet
description: "Invoke for authorized pure red-team internal-network engagements in this fork. Nuclei-first autonomous kill-chain playbook: scoped Nmap discovery, offline VulnKB correlation, risk-tiered Nuclei validation, hash-backed evidence, independent verification, and next-hop campaign reasoning."
mcps: redteam-intranet
---

# Red-team intranet playbook (Nuclei-first, autonomous)

Use this skill for an operator-authorized internal-network engagement. The target and goal come from the task; the operator-configured bridge enforces which targets and template risk tiers are actually allowed. Never widen scope, invent authorization, or try to route around a denied tool call.

## Primary interface: call the redteam MCP tools

When the `redteam-intranet` MCP server is available, these tools are exposed under the `mcp__redteam-intranet__` prefix. **Use them instead of manually running CLI commands** — the CLI paths on the operator host are not available inside the worker sandbox.

| Tool (suffix after `mcp__redteam-intranet__`) | Purpose |
|---|---|
| `redteam_nmap_scan` | Scoped Nmap discovery/service scan. Returns a `scan_id`. |
| `redteam_match_assets` | Correlate the scan with offline VulnKB; returns candidate CVEs, Nuclei templates, EDB leads, unmatched services, and `legacy_services` (app_guess/version_guess/EOL/legacy_score, sorted old-system leads). |
| `redteam_plan_nuclei` | Build a plan using only operator-enabled risk tiers. `forbidden-auto` is never selected. |
| `redteam_run_nuclei` | Execute the plan in the bundled Nuclei worker; persists raw JSONL and hash-backed evidence (`observed_unverified`). |
| `redteam_get_evidence` | Read Nuclei evidence (latest run or `run_id`), or one generic evidence record with `evidence_id`, including redacted excerpts. |
| `redteam_register_evidence` | Register bounded bridge-owned evidence for non-HTTP verification (TCP transcript, command output, etc.); returns `evidence_ref` = `evidence:<evidence_id>`. Never takes file paths; raw transcript is not stored. |
| `redteam_ad_readonly` | Read-only AD LDAP/SMB enumeration for a host already in the campaign (`overview`/`users`/`groups`/`kerberos-clues`/`ldapdomaindump`/`smb-shares`/`all`). `ldapdomaindump` returns standard JSON files for upstream `ingest_ad_surface` / `ad_attack_paths`. Uses operator-configured lab credentials; never pass credentials in tool arguments or prompts. Returns `evidence_ref` for registry-backed output. |
| `redteam_smb_readonly` | Generic read-only SMB for a campaign host: `mode=shares` lists shares/optional directory; `mode=samr` enumerates local SAM users/groups (local groups are reported as Builtin-domain `aliases`/`aliases_count`; `groups` is domain groups); `mode=acl` reads the share-root owner/group/DACL security descriptor (not the Server Service share-level ACL or an effective-access decision). Supports workgroup local accounts configured by the operator (`HOST\user`/`.\user`) via per-host credentials. No writes; returns `evidence_ref`. |
| `redteam_smb_security` | Fixed Nmap SMB2 signing/capability probe on an in-scope campaign host (`smb2-security-mode`, `smb2-capabilities`); no SMB login/credential, returns signing state and `evidence_ref`. |
| `redteam_windows_services` | Derive WinRM/RDP/MSSQL/SMB/LDAP/Kerberos service exposure from an existing Nmap scan (`scan_id`). No new probe, no credentials; exposure is inventory, not a finding. |
| `redteam_campaign_sync` | Initialize/refresh deterministic campaign state from observed facts. |
| `redteam_campaign_status` | Show host state, counts, and recent transitions. |
| `redteam_l2_isolate` | Bounded, operator-mapped ARP isolation of one lab target from its gateway; auto-restores. |
| `redteam_l2_restore` | Stop an active L2 isolation session and restore the target's gateway ARP mapping. |
| `redteam_capabilities` | List the structured capability catalog (available tools and known missing capabilities). |
| `redteam_request_capability` | Check one capability and record an auditable gap request when it is missing. |
| `redteam_record_capability` | **Legacy bridge compatibility hint only.** Records a `claimed` host capability with a mandatory structured evidence reference; it is not an upstream grant, proof, finding or scope. For new flows use the platform's `record_fact` / `report_finding` `grants` instead. |
| `redteam_attack_state` | **Legacy bridge hint only.** Returns per-host held capabilities and `unlocked_chains` computed from operator-confirmed `host_capability` rows; it is not the upstream capability ledger, grants or scope. |

Always pass the returned opaque `scan_id` to the next tool. Do not invent IDs, paths, targets, command-line flags, or risk-tier overrides; those are not accepted by the bridge.

## Autonomous loop

1. **Recon.** Call `redteam_nmap_scan` for the authorized target from the task, with `profile: "service"`. Start with a bounded numeric `ports` list if the task gives a port set; otherwise omit it for the service baseline. The bridge fixes safe, off-broadcast NSE scripts, disables OS detection, and enforces scope. Do not scan unrelated hosts. If `status` is `host_unreachable` or `no_open_ports`, record that observation and do not repeatedly rescan the same target; unreachable is not "safe".
2. **Correlate.** Call `redteam_match_assets` with the `scan_id`. Read:
   - `priority_candidates`: CVE candidates with confidence, stage, Nuclei templates, and EDB IDs;
   - `unmatched_services`: open services that NVD matching did not cover (for example unversioned or range-version products). These are not "safe"; keep them as manual leads.
3. **Plan.** Call `redteam_plan_nuclei`. The bridge uses the operator's configured tiers. If the result has no eligible templates, do not broaden to a huge template set; move to manual review of candidates/unmatched services and report the coverage gap.
4. **Run.** Call `redteam_run_nuclei`. Inspect `hits`, `batch_failures`, and `status`. A Nuclei hit is **`observed_unverified`**, not a confirmed vulnerability and never proof of exploitation. If `status` is `skipped_no_templates` or `run_id` is null, do **not** call `redteam_get_evidence`; refresh campaign state so the coverage gap is recorded.
5. **Inspect evidence.** Only call `redteam_get_evidence` when a `run_id` exists. If it returns `status: "no_run"`, do not retry it; record the coverage gap and review manual leads instead. Use returned template id, matcher, extracted results, request/response excerpts, SHA-256 hashes, and `evidence_ref` (format `nuclei:<run_id>:<batch_id>:<line_number>`). Decide what the output actually proves. If a template only returns a version string or a generic header, that may be insufficient; collect an in-scope check that answers the vulnerability question. For non-HTTP evidence (raw TCP transcript, command output, finding reference), call `redteam_register_evidence` with `scan_id`, `host`, `protocol`, `kind`, `summary`, and `transcript` (or `transcript_base64`); cite the returned `evidence_ref` in bridge compatibility records, never paste credentials into `summary` or `transcript`. When the same observation proves an access or power, prefer reporting it through the platform's `record_fact` / `report_finding` with `grants` so the upstream proof chain owns the capability ledger.
6. **Refresh state.** Call `redteam_campaign_sync`, then `redteam_campaign_status` if you need the compact state. State advances only through `discovered -> fingerprinted -> candidate_found -> nuclei_observed` from facts; `unreachable` and `coverage_gaps` are separate honest states. Never claim `verified`, `exploited`, or `controlled` without independent proof.
7. **Verify and report.** When a hit is independently confirmed inside the authorized scope, record the finding with the platform's normal finding tool (include template/CVE, evidence hash, and concise reasoning). If actual access or another power was demonstrated, declare it in the `grants` of the platform `report_finding` / `record_fact` using upstream verbs (`execute_command`, `know_credential`, `act_as_admin`, `reach_scoped_service`, `access_scoped_service`, `read_file`, `write_file`, `read_source`, `read_database`, `request_internal`, etc.); the server decides from its proof chain whether the grant is held. The bridge `redteam_record_capability` entry is only a legacy compatibility hint and its `confirm_capability.py` confirmation does not equal upstream verification. If not confirmed, record an observed/unverified lead or coverage gap instead. Only plan a next hop after the capability is held in the upstream ledger.

## Old / legacy business systems (uses the same tools, no new module)

`redteam_match_assets` also returns `legacy_services` — normalized Nmap services fingerprinted as applications (old middleware/frameworks, domestic/legacy OA/ERP business apps, databases, DevOps/monitoring, remote access) sorted by `legacy_score`. Read it together with `priority_candidates`.

Fields per entry: `app_guess`, `app_category`, `app_confidence`, `version_guess`, `eol_status` (`eol` / `supported` / `unknown`), `eol_date`, `legacy_score`, `legacy_reasons`, `cve_candidates`, `nuclei_templates`.

1. Use `legacy_services` to choose the old systems to look at first: `legacy_score` = EOL +3, high-severity CVE candidate +3, login surface +2, sensitive category (finance_erp/OA/HR/CRM/file share) +2, legacy component +1, admin interface +1.
2. `redteam_plan_nuclei` includes each service's rule-linked `nuclei_templates` through the same tier gate (`forbidden-auto` never, `needs-approval`/`exploit-approved` only when the operator enabled them) and the same HTTP/direct lanes. There is no separate old-system plan or runner.
3. Run `redteam_run_nuclei` and inspect evidence exactly as in the main loop.
4. `app_guess`, `version_guess`, `eol_status`, `eol_date`, `legacy_score` are **heuristics from Nmap product/version/CPE and NSE title/header/banner** — not findings. The EOL catalog is an offline snapshot (endoflife.date, 2027-01-01); version-to-cycle mapping can be approximate. Confirm with Nuclei/evidence before reporting; never report `eol_status` alone as a vulnerability.

## Decision rules

- **Stop when the goal is met.** Do not run every template or repeatedly scan after the answer is established.
- **Empty results are not safety.** `status: "skipped_no_templates"`, `status: "no_run"`, `status: "no_evidence"`, campaign `unreachable`, and `coverage_gaps` mean observation is missing. Record them as coverage gaps; do not retry the same call or write a clean finding.
- **AD read-only.** Only call `redteam_ad_readonly` for an in-scope host already present in the scan campaign; use `mode` fixed values and cite the returned `evidence_ref` if it informs a capability/finding. It never performs password spraying, Kerberos ticket requests, writes or exploitation; its output is unverified context until reviewed.
- **AD analysis reuse.** When the upstream `ad-network-audit` skill is available, use its audit checklist and boundaries for AD/network-hardening work. For BloodHound, certipy, ldapdomaindump, Nmap signing or NetExec exports, use upstream `ingest_ad_surface` / `ad_attack_paths` instead of building a separate AD graph or path engine. `redteam_ad_readonly` remains the live, read-only collector and evidence producer; use `mode=ldapdomaindump` to obtain standard export files and pass each `files` entry as `content` to `ingest_ad_surface` (use `target_host` when only an IP is in scope).
- **SMB/ACL read-only.** `redteam_smb_readonly` selects operator-provided per-host local credentials before fallbacks. Use `mode=acl` only for share-root owner/group/DACL observations; per-share `access_denied` is a negative observation, not an error to retry blindly. Do not describe object ACLs as share-level ACLs or effective permissions. `redteam_smb_security` uses a fixed Nmap NSE probe and no credentials.
- **Nmap is coverage, not just CPE.** A service name such as `Metasploitable root shell` on port 1524 is a strong manual lead even when no CPE exists. Check it in scope and report it; do not silently drop it because `unmatched_services` has no Nuclei template.
- **Template risk tiers.** `safe-auto` is the default. `needs-approval` requires the operator to enable it on the bridge (appropriate only for an isolated lab or explicitly approved test). Never use `forbidden-auto` templates; the bridge never selects built-in `dos` templates. Never try to re-enable a template by calling the CLI around the bridge.
- **Legacy/EOL is context, not proof.** `app_guess` / `eol_status` / `legacy_score` are fingerprint hypotheses from the existing Nmap fields; a title-only match is low confidence. Verify before reporting a finding; EOL comes from an offline snapshot.
- **Explicitly authorized lab availability/disruption tests.** If the operator's task explicitly authorizes taking a named, isolated lab service offline, a bounded and reversible resource-exhaustion test (for example Slowloris, slow POST, or concurrent HTTP request load through the task's approved egress) is allowed on that in-scope target only. Establish a baseline, keep the test window short (typically 60-180 seconds), verify unavailability with a fresh probe while the load is active, record connection counts/latencies/errors, then release the load and confirm recovery. Do not use disk wipers, persistent corruption, or host-wide flooding that affects unrelated hosts.
- **Gateway isolation for lab network blackholing.** If the goal is to stop one lab VM from reaching the internet, use `redteam_l2_isolate` only when the bridge exposes it and the target is explicitly operator-mapped. Supply only the target IP and a bounded duration; never guess the gateway, interface, or MAC. The tool changes only the target's gateway ARP mapping and auto-restores. Verify from the target VM while active; call `redteam_l2_restore` to stop early.
- **Capability gaps.** Before choosing a specialized method, or when a required method seems unavailable, call `redteam_capabilities` (filter by keyword/category/status). If a capability is missing, call `redteam_request_capability` with the capability id, target (if in scope), and a concise reason; report the resulting `operator_action_required` request. Never pretend a missing tool exists, never download/install arbitrary third-party code yourself, and do not substitute an unrelated capability without saying so.
- **Capability ledger and next steps.** Use the upstream v0.7.3 capability ledger as the authority: declare capabilities actually proven in the `grants` of platform `report_finding` / `record_fact`, with upstream verbs (`execute_command`, `know_credential`, `act_as_admin`, `act_as_user`, `reach_scoped_service`, `access_scoped_service`, `request_internal`, `run_script_in_browser`, `read_file`, `write_file`, `read_source`, `read_database`, `write_database`, `read_other_user_data`, `know_signing_key`) and an `object` naming the host/URL/location — never a password, token or key itself. The server's proof chain determines whether a grant is held and the planner unlocks next steps (`unlocked_chains` / capability hops) only from held grants; never self-promote a claim to verified. Legacy bridge verbs map as: `uid0_shell` / `execute_command` -> `execute_command`, `valid_credentials` -> `know_credential`, `http_endpoint` -> `access_scoped_service` (or `reach_scoped_service`), `domain_network_access` -> `reach_scoped_service`. `redteam_record_capability` / `redteam_attack_state` / `confirm_capability.py` remain only as bridge compatibility hints over `host_capability`; they do not produce upstream findings, grants or scope. Non-HTTP collector observations continue to be cited via bridge `evidence:<id>`; Finding proof, traffic binding, POC bundles and clean-room retest stay upstream. Only pursue a next step within task scope and approval policy.
- **Use of raw evidence.** Prefer read-back proof or a harmless unique output over trusting a template name. Note that `CVE-2011-2523` actually triggers the vsftpd backdoor on port 6200; it is lab-only unless explicitly approved, and the target may need a snapshot reset.
- **Scope denials are stop signs.** If a tool returns `scope_denied`, `policy_denied`, or `not_found`, report it and ask for an operator change only if the task truly needs it. Do not retry with another target, path, shell command, or tool route.
- **Secrets.** Do not put credentials or tokens in prompts, facts, or reports. Evidence excerpts can contain target responses; summarize them rather than dumping secrets.
- **Other agents' work.** Use this loop for the target under your task, not for unrelated sandbox tasks. Hand off verified facts in your final write-back.

## Campaign state meaning

`discovered`: host responded to discovery. `fingerprinted`: at least one service observed. `candidate_found`: VulnKB correlates at least one CVE. `nuclei_observed`: at least one Nuclei evidence row exists. `verified`, `exploited`, and `controlled` require separate evidence-backed review and must not be inferred from a template match.

## Artifact references (for operators and reports)

- VulnKB: `redteam/vulnkb/data/vulnkb.sqlite`
- Scan output: `redteam/scans/<scan_id>/service.normalized.json`
- Candidates: `redteam/vulnkb/data/<scan_id>-candidates.json`
- Nuclei plan/run: `redteam/nuclei/runs/<scan_id>-plan.json`, `redteam/nuclei/runs/<run_id>/`
- Evidence rows: `nuclei_evidence` table, status `observed_unverified`

## Operator fallback (only when MCP is unavailable)

If you are operating on the host and the MCP server is intentionally not used, run the same sequence:

```powershell
$py = 'redteam\.venv\Scripts\python.exe'

& $py redteam\scan-node\nmap_runner.py --targets TARGET_IP --scope TARGET_SUBNET `
  --profile service --ports 21,22,23,80,139,445,3306,5432,8180 --scripts banner,http-title,http-headers `
  --max-rate 200 --no-os --out-dir redteam\scans\lab-msf2 --name msf2
& $py redteam\vulnkb\match_assets.py --assets redteam\scans\lab-msf2\msf2.normalized.json `
  --out redteam\vulnkb\data\msf2-candidates.json --scan-id msf2-lab
& $py redteam\nuclei\plan_nuclei.py --candidates-json redteam\vulnkb\data\msf2-candidates.json `
  --out redteam\nuclei\runs\msf2-plan.json
& $py redteam\nuclei\run_nuclei.py --plan redteam\nuclei\runs\msf2-plan.json `
  --run-dir redteam\nuclei\runs\msf2-run
& $py redteam\campaign\campaign.py init --campaign-id msf2-lab `
  --assets redteam\scans\lab-msf2\msf2.normalized.json `
  --candidates redteam\vulnkb\data\msf2-candidates.json
```

This fallback is for the operator host only. A worker must use the MCP tools when the server is configured.
