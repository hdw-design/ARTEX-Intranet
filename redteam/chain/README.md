# M7 Capability Ledger / Attack-State Hints

`attack_chain.py` implements the thin-fork version of the upstream developer's "capability ledger + unlocked chains" idea without rewriting ARTEX's Go graph:

- `host_capability` rows store `campaign_id`, `host`, `verb`, `object`, `evidence_ref`, `status`, `note`, `created_at`, plus operator-confirmation provenance (`verified_by`, `verified_at`, `evidence_kind`, `evidence_id`, `evidence_sha256`).
- The Agent-facing path can only write `claimed` rows. A row becomes `verified` only through operator confirmation, and only verified rows with a stored evidence hash count toward next-step planning. `claimed` rows are visible but do not unlock chains.
- Structured evidence references: `nuclei:<run_id>:<batch_id>:<line_number>` (validated against `nuclei_evidence` and its `nuclei_run`), or `evidence:<evidence_id>` (validated against the bridge `evidence` table). Agent writes cannot cite `finding:` directly; an operator may attest a finding id plus 64-hex transcript hash through the confirmation CLI.
- `attack_rules.json` is an operator-editable deterministic rule table. Each rule lists required verbs and a suggested next capability; rules never create findings, evidence, grants or scope.
- `compute_chains()` returns per-host `held_capabilities`, `claimed_capabilities`, services and `unlocked_chains`.

## MCP tools

- `redteam_record_capability(scan_id, host, verb, evidence_ref, object?, status="claimed", note?)` — the Agent schema only accepts status `claimed`; passing `verified` is rejected.
- `redteam_attack_state(scan_id)`

The campaign is keyed by the `scan_id` returned from `redteam_nmap_scan`; initialize it with
`redteam_campaign_sync` first. Typical verbs: `uid0_shell`, `valid_credentials`,
`execute_command`, `http_endpoint`, `domain_network_access`.

## Operator CLI

```powershell
$py = 'redteam\.venv\Scripts\python.exe'
& $py redteam\chain\attack_chain.py rules-check
& $py redteam\chain\attack_chain.py record --campaign-id <scan_id> --host TARGET_IP `
  --verb uid0_shell --evidence-ref nuclei:<run_id>:<batch_id>:<line_number> --note "observed; awaiting operator confirmation"
& $py redteam\chain\attack_chain.py state --campaign-id <scan_id>

# Operator-only promotion after reviewing the evidence (preview without --confirm):
& $py redteam\chain\confirm_capability.py --scan-id <scan_id> --capability-id <id> `
  --evidence-id "nuclei:<run_id>:<batch_id>:<line_number>" --verified-by <operator> `
  --note "reviewed transcript" --confirm
```

For a platform finding reference, the operator can attest `--evidence-id finding:<finding_id>` together with `--transcript-sha256 <64-hex>`; the bridge has no local findings table, so this is recorded as an explicit operator attestation (`verified_by`/`verified_at`). Existing pre-P0-1 `verified` rows are downgraded to `claimed` by the idempotent migration and must be reconfirmed.

Default rules: shell → pivot/credential access, valid credentials → SMB lateral, HTTP endpoint →
content discovery, domain network access → AD Kerberos, execute_command → privilege escalation.
Edit `attack_rules.json` to match capabilities your operator has actually provisioned.

## v0.7.3 兼容与收敛（Phase 3）

v0.7.3 上游已经内置能力账本（`capabilityKinds` / `capabilityHops`）、
`report_finding` / `record_fact` 的 `grants`、服务端证明链和 clean-room retest。
本目录的 `host_capability`、`attack_rules.json`、`redteam_record_capability`、
`redteam_attack_state` 与 `confirm_capability.py` **仅保留为 bridge 侧兼容提示**：

- 不参与上游能力账本，不产生 Finding、proof、grant 或 scope；
- bridge 的 `verified` 只是 `confirm_capability.py` 的人工确认，不等于上游服务端验证过的
  证明型能力；`unlocked_chains` 只用于旧流程提示，不能当作上游 `grants` / `attack_state`；
- 新流程的下一步判断走上游：worker 在 `report_finding` / `record_fact` 里传 `grants`
  （动词使用上游词表，如 `execute_command`、`know_credential`、`act_as_admin`、
  `reach_scoped_service`、`access_scoped_service`、`read_file`、`write_file`、
  `read_source`、`read_database`、`write_database`、`request_internal`、
  `run_script_in_browser`、`read_other_user_data`、`know_signing_key`、`act_as_user`），
  由上游服务端按证明判定是否入账；planner 只依据上游账本解锁下一步；
- 旧 bridge 动词到上游 `grants` 的对照：`uid0_shell` / `execute_command` →
  `execute_command`，`valid_credentials` → `know_credential`，`http_endpoint` →
  `access_scoped_service`（必要时 `reach_scoped_service`），`domain_network_access` →
  `reach_scoped_service`；对象写清 host/URL，不放密码、token 或 key；
- 非 HTTP 采集结果（Nmap/SMB/LDAP）继续用 `evidence_registry` / `redteam_register_evidence`
  登记并由 `redteam_record_capability` 引用为 `evidence:<id>`；Finding 的 traffic binding、
  proof、POC bundle、clean-room retest 全部使用上游；
- 端口级 task scope、target gate、egress policy 以上游为准；bridge 的
  `REDTEAM_ALLOWED_SCOPES` / tiers / targets 只作为第二道防线；
- 现有 `host_capability` 记录不自动迁移进上游账本，也不与上游 grants 重复计数；旧入口先保留
  兼容，不再扩展为新的路径引擎。完整对照与剩余项见
  `docs/REDTEAM-PHASE3-CONVERGENCE-20261231.md`。
