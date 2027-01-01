# Red-team Engagement 运行手册

适用分支：`redteam/nuclei-first`（P0/P1 后）。本文只覆盖授权隔离实验室；所有 scope/tiers 由操作者明确给出，bridge 不扩大范围。

## 0. 前置

```powershell
cd ARTEX-Intranet-Offense
$py = 'redteam\.venv\Scripts\python.exe'
& $py redteam\preflight.py
```

- `preflight.py` 应全部 PASS；如 Docker 报 npipe 权限，管理员执行 `icacls redteam\.venv /setintegritylevel Medium /T /C`。
- 测试面板默认 `http://127.0.0.1:18787`；容器面板访问 bridge 时，启动脚本才使用 `-ExposeToDocker`，并限制防火墙来源。

## 1. 创建 engagement

```powershell
& $py redteam\engagement\start_engagement.py init --engagement-id eng-lab-YYYYMMDD `
  --scope MSF2_IP/32 --scope KALI_IP/32 --scope WIN_IP/32 `
  --tiers safe-auto --tiers needs-approval `
  --target "MSF2_IP=Metasploitable2" --target "KALI_IP=Kali" --target "WIN_IP=Win10" `
  --expose-to-docker --operator "$env:USERNAME" --notes "isolated lab baseline"
```

- `engagement.json` 不含密码/token；默认 `allow_disruptive=false`。
- 只有确实需要 L2 隔离/恢复时才加 `--allow-disruptive`；它会让 bridge 暴露破坏性工具并写入 `disruptive_enabled=true`。
- `scan_ids` 可在 engagement.json 里补填，供报告生成器使用：
  `rt-20261230-010525-5c43bf`、`rt-20261230-010503-b2d1d3`、`rt-20261230-024143-f0e7e2`（当前实验室）。

## 2. 启动/复用 bridge

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File redteam\engagement\start-engagement.ps1 -EngagementId eng-lab-YYYYMMDD
```

脚本会：

1. 跑 preflight；
2. 若 8791 没有 bridge，用 engagement 的 scope/tiers/破坏性开关启动；
3. 若已有 bridge，比较 `allowed_scopes`、`allowed_tiers`、`disruptive_enabled`；不一致则拒绝，避免“以为在跑 A 策略，实际是 B”。

输出中的 `action` 为 `started` 或 `reuse`。token 不打印。

### 2.1 端口级 scope（可选）

`REDTEAM_ALLOWED_SCOPES` 只限制主机/CIDR；上游任务端口级 egress 不覆盖运行在操作者宿主机上的
bridge 工具，因此需要按任务限制端口时，用 `REDTEAM_SCOPE_PORTS` 镜像任务端口范围。值是 JSON
对象：键必须是 `REDTEAM_ALLOWED_SCOPES` 内的 IP/CIDR，值可为端口串（`"389,445,636"`）、
整数数组或 `"all"`；未匹配到条目的主机保持不限制。多个匹配条目按“任一允许即允许”叠加。

```powershell
$env:REDTEAM_SCOPE_PORTS = '{"DC_IP/32":"53,88,135,139,389,445,464,636,3268,3269,3389,5985","WIN_IP/32":"135,139,445"}'
# 或启动脚本参数： -ScopePorts '<上述 JSON>'
```

配置后的强制点：

- `redteam_nmap_scan`：受限目标必须显式传 `ports` 且全部在允许集合内；`profile=discovery`
  不是端口参数化的，在受限目标上会被拒绝（请用 `profile=service` + 显式端口）。
- `redteam_ad_readonly`：LDAP 模式检查 389；`smb-shares` 检查 445；`all` 同时检查 389 和 445。
- `redteam_smb_readonly` / `redteam_smb_security`：检查 445。
- `redteam_plan_nuclei` / `redteam_run_nuclei`：计划中的目标按 host:port 再检查。
- `/health` 返回 `scope_ports` 摘要；`redteam_windows_services` 只读已有扫描结果，
  L2 隔离/nping 与端口无关。未配置该变量时行为与原来一致。

## 3. 创建任务

在面板 `http://127.0.0.1:18787/function/tasks/` 创建任务，任务 scope 必须与 engagement 的 `scope_cidrs` 一致；任务目标中要求使用 `redteam-intranet` 技能。不要把密码/token 写进任务目标或事实。

若任务使用 `ctf` 模式，请记住它会关闭 quiet/coverage、单写者租约等节奏限制，**不能替代 R01–R10 的默认模式验收**。

## 4. Agent 侧流程

1. `redteam_nmap_scan` → 看 `status`（`host_unreachable`/`no_open_ports`/`services_found`）。
2. `redteam_match_assets` → VulnKB 候选；未匹配服务是手工线索。
3. `redteam_plan_nuclei` → 仅使用 bridge 允许的 tiers；无批次时 `redteam_run_nuclei` 返回 `skipped_no_templates`。
4. 只有存在 `run_id` 才调用 `redteam_get_evidence`；`no_run` 不重试。
5. 非 HTTP 证据用 `redteam_register_evidence`（kind=`tcp_transcript`/`command_output` 等，≤64 KiB）；服务端算 SHA-256、脱敏并只保存摘录，返回 `evidence_ref=evidence:<id>`。
6. `redteam_record_capability` 引用 `nuclei:<run>:<batch>:<line>` 或 `evidence:<id>`；Agent 只能写 `claimed`，传入 `verified` 会被拒绝。
7. 操作者在本地执行 `confirm_capability.py` 复核后才能变成 `verified` 并解锁链条；Agent 不能在 MCP 里自行确认。
8. 无模板、不可达、无证据只记录覆盖缺口；不能写成“安全”。
9. AD 阶段用 `redteam_ad_readonly`（mode=`overview`/`users`/`groups`/`kerberos-clues`/`smb-shares`/`all`）：host 必须已属于该 scan 的 campaign；凭据由操作者在启动 bridge 前通过 `REDTEAM_AD_USERNAME`/`REDTEAM_AD_PASSWORD` 设置，worker 后端优先设置 `REDTEAM_AD_WORKER_IMAGE=artex-redteam-worker:0.2.0`（旧 `REDTEAM_AD_CONTAINER` 为回退），不进入工具参数。成功结果自动登记 evidence 并返回 `evidence_ref`；只读，不做喷洒、Kerberos 票据请求或写入。`kerberos-clues` 只读目录属性，不发 TGS/AS-REQ；启动后检查 `/health` 的 `ad_worker_mode=image`。
10. SMB/工作组阶段用 `redteam_smb_readonly`（mode=`shares`/`samr`/`acl`）：凭据按主机选择 `REDTEAM_SMB_CREDENTIALS_FILE` → `REDTEAM_SMB_USERNAME/PASSWORD` → AD 回退，支持 `HOST\user`/`.\user`。`shares` 只列共享或指定共享目录；`samr` 只读枚举本地 SAM 用户/组（`groups` 是账号域全局组，成员机/工作组的本地组在 `Builtin` 域以 `aliases`/`aliases_count` 返回，如 Administrators、Users）；`acl` 用 `READ_CONTROL` + SMB2 `QUERY_INFO(SECURITY)` 读取共享根目录 owner/group/DACL，并解析 ACE/SID/mask。单共享 `access_denied` 是结构化观察，不代表整个调用失败；**对象 ACL 不是 Server Service 共享级 ACL，也不是有效权限结论**。`redteam_smb_security` 只用固定 Nmap NSE 观察 SMB 签名/能力，不登录、不用凭据。逐主机本地凭据在运行时文件中按主机配置，username 用目标可认证的裸用户名或 `HOST\user`；本实验中成员机本地管理员用裸用户名 `localadmin` 可通过 SMB 认证并读共享/ACL，`.\localadmin`/`HOST\localadmin` 曾返回 `STATUS_LOGON_FAILURE`；`domainuser` 是域账号而非本地账号。SAMR 需要本地管理员权限；若本地管理员不是内置 Administrator，远程 UAC 令牌过滤可能返回 `rpc_s_access_denied`，需在成员机设置 `LocalAccountTokenFilterPolicy=1` 或使用内置 Administrator 后再测。凭据不进入工具参数、文档、审计或 evidence。

## 5. 操作者确认能力

先预览（不加 `--confirm`）：

```powershell
& $py redteam\chain\confirm_capability.py --scan-id <scan_id> --capability-id <id> `
  --evidence-id "finding:<finding_id>:<64-hex transcript sha256>" `
  --verified-by "$env:USERNAME" --note "reviewed transcript"
```

确认无误后追加 `--confirm`。也可以把旧记录的 `finding_id=...` 自由文本替换为结构化 `finding:<id>:<sha>`；`verified_by`/`verified_at`/证据哈希会落库。

## 6. 生成报告

有平台 Finding 时，将面板 API token 放在环境变量（不要写入命令行/文档）：

```powershell
$env:ARTEX_API_TOKEN = '<token>'   # 或通过 ARTEX_USERNAME/ARTEX_PASSWORD 让脚本登录
& $py redteam\report\build_engagement_report.py --engagement-id eng-lab-YYYYMMDD --task-id 3 --task-id 4
```

输出目录 `redteam/engagements/<id>/report/`：

- `engagement-report.md`（人工阅读）
- `engagement-report.json`（机器可读）
- `evidence-index.json`（evidence_ref → host/sha256/kind/raw_path）

报告中的数字、唯一 CVE、批次/模板/命中、能力状态均由脚本从 SQLite/文件计算；模型不得覆盖数字。Nuclei 命中仍标 `observed_unverified`，未确认线索不得写成漏洞。

如暂时无法访问 API，可先导出 Finding JSON 并用 `--findings-json <file>`；或使用 `--no-api` 生成不含平台 Finding 的报告（会明确标注）。

## 7. 验收

```powershell
& $py redteam\acceptance\run_acceptance.py --engagement-id eng-lab-YYYYMMDD --run-component
```

当前结果：组件测试全部通过；R01–R03/R05/R09 自动核对；R04/R06/R07 由组件测试覆盖；R08（故障重试/并发）与 R10（两轮一致性）在真实靶场实测后通过 `--r08-json` / `--live-rounds-json` 传入判定（2027-01-01 实测 **10 pass / 0 fail / 0 pending**）。

验收结果写到 `redteam/engagements/<id>/acceptance/acceptance-<timestamp>.json|md`。

### P2 AD/SMB 只读验收

```powershell
& $py redteam\acceptance\run_p2_readonly.py `
  --bridge-url http://127.0.0.1:8792/mcp `
  --scan-id <scan_id> --host <DC_IP> --mode ldapdomaindump `
  --smb-scan-id <member_scan_id> --smb-host <WIN_IP> --smb-share <share_name> `
  --json-out redteam\engagements\<id>\acceptance\p2-readonly.json
```

该脚本检查 AD 能力目录、越界 host 必须返回 `scope_denied`，并在提供 `scan_id`/`host` 时做一次
实时 AD 只读或 `ldapdomaindump` 导出验收；提供 `--smb-scan-id/--smb-host` 时还会检查
SMB 签名、共享列表和可选 ACL 读取；不保存原始导出或凭据。本地 SAM/SAMR 场景仍需单独凭据，
不在这个脚本中自动执行。

## 8. 常见问题

- **venv 调 Docker npipe 权限失败**：工作区 Low 完整性导致；管理员执行 `icacls redteam\.venv /setintegritylevel Medium /T /C`，重建 venv 后重做。
- **bridge 已在跑但 start 报策略不一致**：先停旧 bridge（或使用匹配的 engagement），不要绕过检查。
- **Win10 `WIN_IP` 不可达**：Nmap 返回 `host_unreachable` 是负结果，不是“无漏洞”；检查 VMware 是否启动、VMnet8 地址是否仍为 `WIN_IP`、Windows 防火墙入站。
- **面板容器访问不到 bridge**：确认用 `-ExposeToDocker` 启动且防火墙允许；不要长期无差别开放 0.0.0.0。
- **报告里没有 Findings**：检查 `--task-id` 或 `--findings-json`；`findings_status` 会说明是否未查询。

## 9. 打包/分享排除

不要把 `.env`/`.env.itest`、`redteam/bridge/state/`（含 token/审计）、`.venv`、VulnKB SQLite、`scans/`、`nuclei/runs/`、`engagements/`、`capabilities/state|installed/` 分享出去；当前 `.gitignore` 已覆盖这些运行产物。

## 10. 老系统探测专项（基于现有流程）

不需要新工具，沿用 `redteam_nmap_scan` → `redteam_match_assets` → `redteam_plan_nuclei` → `redteam_run_nuclei` → `redteam_get_evidence`。`redteam_match_assets` 返回的 `legacy_services` 会列出可能的老系统（`app_guess`、`version_guess`、`eol_status/eol_date`、`legacy_score`、`legacy_reasons`、`nuclei_templates`），按优先级排序，优先看分高的。

```powershell
# 老系统指纹/EOL/评分与模板 tier 门禁的单元测试（无需真实目标）
& $py -m unittest discover -s redteam\vulnkb\tests   # test_legacy_fingerprint.py
& $py -m unittest discover -s redteam\nuclei\tests   # 老系统模板 tier 门禁/ lane
```

`legacy_score` 规则：EOL +3；高危 CVE 候选 +3；登录面 +2；敏感类别（财务/ERP、OA、HR、CRM、文件共享）+2；旧组件 +1；管理面 +1。该分数只用于排序，不能当作 Finding。
