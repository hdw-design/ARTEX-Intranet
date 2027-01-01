# ARTEX Red Team — Nuclei-first 内网二开工作区

这是内网红队模块的扩展目录（当前基于 v0.7.3 的 `redteam/v073-integration` 分支；旧
`redteam/nuclei-first` 分支保留作 v0.7.2 回滚基线）。原则：**薄二开**，官方 ARTEX
v0.7.3 的 `server/`、`agent/`、`sandbox/` 等核心代码尽量少改，新逻辑优先放
在这个目录，作为可独立测试的 VulnKB / 扫描编排 / 模板库 / Campaign 工具。

**出发点**：看到企业财务、ERP 等系统被入侵的新闻后，意识到很多内网服务器缺少与外网同等强度的
加固；本项目尝试把 ARTEX 扩展成可控的内网红队模拟模块。**二开基线**是
[BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) v0.7.3（AGPL-3.0，保留上游 LICENSE 与版权）；
详细动机、借鉴来源和希望社区讨论的问题见
[`docs/REDTEAM-COMMUNITY-DISCUSSION-20270101.md`](../docs/REDTEAM-COMMUNITY-DISCUSSION-20270101.md)。

## 老系统探测专项（基于现有模块，不新增独立模块）

- `vulnkb/fingerprint_rules.json`：应用指纹规则（旧中间件与框架、国产 OA/ERP 业务系统、数据库、DevOps/监控、远程接入等；技术识别用的产品标识/标题关键词见规则文件）。
- `vulnkb/eol_catalog.json`：离线 EOL/停更目录（endoflife.date 快照，19 个产品，快照日期 2027-01-01）。
- `vulnkb/legacy.py` + `match_assets.py`：在现有候选 JSON 里增加 `services[]`（每个应用的 `app_guess`、`version_guess`、`eol_status`、`eol_date`、`legacy_score`、`legacy_reasons`、`nuclei_templates`、`cve_candidates`），CVE 候选额外带 `legacy` 信息。
- `bridge` 的 `redteam_match_assets` 返回 `legacy_services`（按 `legacy_score` 排序）与 `legacy_services_total/eol`；`priority_candidates` 预览带 `app_guess`、`eol_status`、`legacy_score`。
- `nuclei/plan_nuclei.py` 把 `services[].nuclei_templates` 纳入现有 tier 门禁与 lane 选择，不需要新工具、新计划格式。
- 用法不变：`redteam_nmap_scan` → `redteam_match_assets` → `redteam_plan_nuclei` → `redteam_run_nuclei` → `redteam_get_evidence`。
- 注意：`app_guess`/`eol_status`/`legacy_score` 是启发式候选排序，不是 Finding；EOL 目录是离线快照，版本映射可能近似。

## 目录约定

```
redteam/
  UPSTREAM.md                 上游基线 tag / commit / 今日改动说明
  PROGRESS.md                 实施进度
  vulnkb/                     离线漏洞知识库与 Nuclei 模板元数据索引
    import_nuclei_templates.py
    schema.sql
    template_policy.json      人工维护的风险分级/利用模板白名单
    requirements.txt
    tests/
    data/                    生成物（.sqlite / report.json，git 忽略）
  nuclei/                     模板选择/执行/结果解析（M3 已实现）
  scan-node/                  完整 Nmap 外部扫描节点（M1 已实现）
  campaign/                   红队攻击链状态（M4 CLI 状态层已实现）
  bridge/                     自主胶水层：带鉴权/scope 策略的 MCP bridge（M5）
    server.py                 7 个 redteam_* MCP 工具
    start-bridge.ps1          操作者启动脚本（生成/复用 token）
    register-mcp.ps1          注册到 ARTEX 并绑定 planner/worker 与技能
    tests/                    MCP 协议与策略测试
  capabilities/               结构化能力目录 + 能力缺口申请（M6）
    catalog.json              available / missing 能力、风险层级、依赖与建议工具
    README.md
  chain/                      主机能力账本 + attack_rules + unlocked_chains（M7）
    attack_chain.py
    attack_rules.json
  nuclei-templates/           后续：内部自定义/签名模板
```

## 开发/运行环境

Python 3.14 虚拟环境在 `redteam/.venv`（已安装 PyYAML、pytest；目录被 git 忽略）。

```powershell
cd C:\AITEST\ARTEX-Intranet-Offense
redteam\.venv\Scripts\python.exe redteam\vulnkb\import_nuclei_templates.py --help
```

## 当前已实现（M0–M5 自主桥 + M6 能力目录/同步 + M7 能力账本/攻击链）

- M0：Git baseline commit 已建立，当前分支 `redteam/nuclei-first`。
- M2-1：`redteam/vulnkb/import_nuclei_templates.py` 从派生 worker 镜像
`artex-worker-intranet:0.7.3` 的 `/opt/nuclei-templates` 提取并解析模板元数据，
  生成可查询的 SQLite 索引（模板 id、名称、严重度、协议、标签、CVE、签名状态、
  风险分级、文件 hash、源文件路径）。
- M2-2/3/4：`import_nvd.py`、`import_exploitdb.py`、`match_assets.py`，
  实际导入 NVD 2002–2026 与 ExploitDB，并完成资产指纹→CVE→Nuclei 模板/EDB 候选匹配。
- M1：`scan-node/nmap_runner.py` + `scan-node/nmap_normalize.py`，带 scope 校验与
  Nmap XML 归一化。
- M3：`nuclei/plan_nuclei.py`、`nuclei/run_nuclei.py`、`nuclei/parse_results.py`：
  按候选 CVE 选模板、默认仅 safe-auto、Docker 内置 Nuclei v3.11.1 执行、JSONL 解析、
  request/response 哈希证据落库（`observed_unverified`）。
- M4：`campaign/campaign.py` 状态机 + skill `skills/redteam-intranet/SKILL.md`；
  未改上游 Go/前端，ARTEX report/capability 自动写回留待后续接入。
- M5：`bridge/server.py` 将 M1–M4 封装为 MCP Streamable HTTP 工具；Worker/Planner
  可直接调用 `redteam_nmap_scan`、`redteam_match_assets`、`redteam_plan_nuclei`、
  `redteam_run_nuclei`、`redteam_get_evidence`、`redteam_campaign_sync/status`，
  桥服务端强制 token、scope、风险层级和固定参数；`register-mcp.ps1` 自动注册并
  绑定 agent。技能 front matter 已加 `mcps: redteam-intranet`。
- M6（第一版）：`capabilities/catalog.json` 把红队能力结构化为 `available`（映射到桥工具）
  与 `missing`（需要操作者补齐的工具/数据/节点）；桥新增 `redteam_capabilities` 与
  `redteam_request_capability`，Agent 可查询能力目录并提交带理由/目标的能力缺口请求，
  请求写入 `capabilities/state/requests.jsonl`。桥不会由模型请求直接下载或安装代码。
- M6（第二阶段）：`capabilities/sync_capabilities.py` 受控同步器；只接受操作者
  `artifacts.json` allowlist，支持 HTTPS/本地 file 源、SHA-256 校验、安全 zip/tar.gz/file 解包、
  版本化安装、状态记录和 rollback；`plan` 把 Agent 的能力请求映射到所需 artifact。
  真正工具适配器仍需操作者注册到桥/worker，模型只使用结构化工具。
- M7：`chain/attack_chain.py` 主机能力账本（`host_capability`）与确定性 next-step 提示；
  桥新增 `redteam_record_capability`、`redteam_attack_state`。Agent 只能写 `claimed` 且必须带
  结构化证据引用；只有操作者用 `confirm_capability.py` 复核后变成 `verified`（含 `verified_by`/
  `verified_at`/证据哈希）的能力会解锁 `unlocked_chains`，claimed 不计入；规则是操作者可编辑的
  `attack_rules.json`。

模板提取缓存（不入库/不提交）：
`C:\AITEST\ARTEX312\redteam-cache\nuclei-templates`。

## 快速使用（明天测试）

所有命令在 `C:\AITEST\ARTEX-Intranet-Offense` 下执行，Python 用
`redteam\.venv\Scripts\python.exe`。

### 1) 重建/导入（通常已完成，无需重跑）

```powershell
$py = 'redteam\.venv\Scripts\python.exe'
# Nuclei 模板索引（14k，约54秒）
& $py redteam\vulnkb\import_nuclei_templates.py --templates-dir 'C:\AITEST\ARTEX312\redteam-cache\nuclei-templates' --source-version 'artex-worker-intranet-0.7.3'
# NVD 2002-2026（约56秒；会先替换 nvd 源）
& $py redteam\vulnkb\import_nvd.py --input 'C:\AITEST\ARTEX312\redteam-cache\nvd' --source-label 'NVD-CVE-2.0-feeds-2002-2026'
# ExploitDB CSV
& $py redteam\vulnkb\import_exploitdb.py --input 'C:\AITEST\ARTEX312\redteam-cache\exploitdb\files_exploits.csv'
```

### 2) 用合成样本快速验证 VulnKB

```powershell
& $py redteam\vulnkb\match_assets.py --assets redteam\examples\sample-normalized-assets.json --out redteam\vulnkb\data\sample-candidates.json
```

实际样本结果：67 个候选（vsftpd 2.3.4 + Samba 3.0.20-Debian），包含
`CVE-2011-2523`（带 Nuclei 模板 CVE-2011-2523 + 2 个 EDB）与 `CVE-2007-2447`（EDB 16320，无 Nuclei 模板）。

### 3) 真实 Nmap 扫描 → 归一化 → 匹配（需要已授权目标，先在靶场）

```powershell
& $py redteam\scan-node\nmap_runner.py --targets TARGET_IP --scope TARGET_SUBNET `
  --profile service --ports 21,22,23,80,139,445,3306,5432,8180 --max-rate 200 `
  --out-dir redteam\scans\lab-msf2 --name msf2
# 若 Nmap 没有管理员/raw 权限，可加 --no-os 并改用 --profile discovery/service 的可用参数
& $py redteam\vulnkb\match_assets.py --assets redteam\scans\lab-msf2\msf2.normalized.json --out redteam\vulnkb\data\msf2-candidates.json --scan-id msf2-lab
```

输出文件：`msf2.xml`、`msf2.normalized.json`、`msf2.command.json`、
`msf2.stdout.log`、`msf2.stderr.log`。扫描参数由 runner 的 profile 生成，不接受任意额外
Nmap/shell 参数；targets 必须落在 `--scope` 内；`vuln/auth/brute/dos` NSE 分类要显式 `--allow-risk-scripts`。

> 重要：service profile 默认 NSE 选择式是 `safe and not broadcast,discovery and not broadcast`。
> 不要用 Nmap `default` 类做默认基线——`default` 会带上 `broadcast` 预扫描脚本，可能对局域网/接口做
> 超出 `--scope` 的嗅探/探测，并在 Windows 上因 raw-socket 问题崩溃。需要更快的靶机定位时可显式传
> `--scripts banner,http-title,http-headers` 这类轻量脚本。

### 4) 查询 VulnKB / 候选

```powershell
& $py -c "import sqlite3; db=sqlite3.connect(r'redteam\vulnkb\data\vulnkb.sqlite'); print(db.execute('select stage,count(*) from asset_candidate group by 1').fetchall()); print(db.execute(\"select template_id,severity,auto_tier from template_cve join template_entry using(template_id) where cve_id='CVE-2011-2523'\").fetchall())"
```

### 5) 单元测试

```powershell
& $py -m unittest discover -s redteam\vulnkb\tests -v
& $py -m unittest discover -s redteam\scan-node\tests -v
& $py -m unittest discover -s redteam\bridge\tests -v
```

### 6) Nuclei 安全模板闭环（M3，可先自测）

```powershell
# 用内置 Docker 镜像 artex-worker-intranet:0.7.3 跑官方 safe-auto 模板（本机自测需先启动监听 0.0.0.0:18080 的 HTTP 服务，
# 示例目标用 Docker Desktop 宿主网关 DOCKER_HOST_GATEWAY；按实际 Docker 网络调整）
& $py redteam\nuclei\plan_nuclei.py --candidates-json redteam\examples\self-test-candidates.json `
  --out redteam\nuclei\runs\selftest-plan.json

& $py redteam\nuclei\run_nuclei.py --plan redteam\nuclei\runs\selftest-plan.json `
  --run-dir redteam\nuclei\runs\selftest-run --lane worker-http-proxy `
  --rate-limit 5 --concurrency 2 --bulk-size 1 --batch-timeout 90

# 输出：run.json / b0001/nuclei.jsonl / results.normalized.json / command.json / stdout.log / stderr.log
# DB：nuclei_run、nuclei_evidence（status=observed_unverified；原始 request/response 在 nuclei.jsonl）
```

对真实靶场候选：

```powershell
# 默认仅 safe-auto；明确授权的靶场可用 --include-needs-approval（forbidden-auto 永不入选）
& $py redteam\nuclei\plan_nuclei.py --candidates-json redteam\vulnkb\data\msf2-candidates.json `
  --include-needs-approval --out redteam\nuclei\runs\msf2-plan.json
& $py redteam\nuclei\run_nuclei.py --plan redteam\nuclei\runs\msf2-plan.json `
  --run-dir redteam\nuclei\runs\msf2-run --rate-limit 10 --concurrency 5 --bulk-size 3
```

说明：`run_nuclei.py` 执行的模板已由 plan 固定为 `-id` 列表 + `-dut` 签名校验 +
`-duc -ni`；原始 JSONL 和命令参数/metadata 都落盘。命中只标记 `observed_unverified`，
不会自动写成 confirmed finding / exploited。

### 7) 红队 Campaign 状态（M4 CLI 层）

```powershell
& $py redteam\campaign\campaign.py init --campaign-id msf2-lab `
  --assets redteam\scans\lab-msf2\msf2.normalized.json `
  --candidates redteam\vulnkb\data\msf2-candidates.json
& $py redteam\campaign\campaign.py sync --campaign-id msf2-lab
& $py redteam\campaign\campaign.py show --campaign-id msf2-lab
```

`run_nuclei.py` 命中并写库后若 campaign 绑定同 scan_id 会自动 `sync`（状态最多到
`nuclei_observed`；`verified/exploited/controlled` 仍需独立复核/人工证据后由后续阶段推进）。

### 8) 自主 Agent 工具桥（M5，推荐方式）

桥在操作者主机上运行；模型只能调用固定 MCP 工具，不能传任意命令/路径/模板层级。

```powershell
# 终端 A：启动桥（只允许一个授权目标；隔离靶场可显式启用 needs-approval）
pwsh -NoProfile -ExecutionPolicy Bypass -File redteam\bridge\start-bridge.ps1 `
  -Scopes "TARGET_IP/32" -AllowedTiers "safe-auto,needs-approval" `
  -BindAddress 127.0.0.1 -Port 8791

# 终端 B：注册 MCP 并绑定 planner/worker 与 redteam-intranet 技能
$env:ARTEX_PASSWORD = "你的ARTEX密码"
pwsh -NoProfile -ExecutionPolicy Bypass -File redteam\bridge\register-mcp.ps1 `
  -ArtexUrl "http://127.0.0.1:8787" -McpUrl "http://127.0.0.1:8791/mcp" `
  -BridgeTokenFile "redteam\bridge\state\bridge-token.txt" -Agents planner,worker
```

之后正常在 ARTEX 创建任务即可：Worker 会自己加载 `redteam-intranet` 技能并调用
`mcp__redteam-intranet__redteam_*` 工具；Planner 根据写回的事实/发现继续判定。
完整工具说明、策略变量、Docker 面板注册注意事项和实测记录见
[`bridge/README.md`](bridge/README.md)。

> 原生 Windows ARTEX 访问本机 loopback bridge 时，ARTEX 进程需设置
> `ARTEX_MCP_ALLOW_LOCAL=1`；Docker 面板经 `host.docker.internal` 等 RFC1918 地址访问
> 通常不需要。`docker-compose.intranet-offense.yml` 和 `Dockerfile.worker.intranet`
> 已把 `redteam-intranet` 技能打进派生 worker/seed 流程。

### 9) 能力目录与缺口请求（M6）

Agent 可以先用 `redteam_capabilities` 查询能力目录（例如按 `ad`、`credentials`、`kerberos` 过滤）。
如果返回 `missing`，调用 `redteam_request_capability` 记录能力缺口；返回的
`operator_action_required` 表示需要操作者用受控供应链补齐工具/数据，而不是让模型自行下载安装。

```json
{
  "capability_id": "credential.password_spray",
  "target": "TARGET_IP",
  "reason": "Need an approved credential-validation workflow for the authorized task"
}
```

当前目录包含 11 个已可用桥工具能力，以及 7 个 AD/Kerberos/弱口令/横向/代理隧道/字典爆破/报告映射等
缺口中计划；详情见 [`capabilities/README.md`](capabilities/README.md)。

同步器由操作者运行：

```powershell
$py = 'redteam\.venv\Scripts\python.exe'
Copy-Item redteam\capabilities\artifacts.example.json redteam\capabilities\artifacts.json
& $py redteam\capabilities\sync_capabilities.py status
& $py redteam\capabilities\sync_capabilities.py plan
& $py redteam\capabilities\sync_capabilities.py fetch demo-pack --dry-run
& $py redteam\capabilities\sync_capabilities.py fetch demo-pack
& $py redteam\capabilities\sync_capabilities.py rollback demo-pack
```

`artifacts.example.json` 只含本地 `demo-pack` 烟雾测试包；真实工具/数据源需要操作者填版本、
可信 HTTPS/file 源和 64 位 SHA-256，然后在桥/worker 中注册适配器并把能力目录状态更新为 available。

### 10) 能力账本与攻击链提示（M7）

> **v0.7.3 Phase 3 收敛提示**：以下 M7 流程（`host_capability`、`redteam_record_capability`、
> `redteam_attack_state`、`confirm_capability.py`）仅保留为 **bridge 兼容提示**，不产生上游
> 能力账本中的 grant、Finding、proof 或 scope。新流程请使用上游 v0.7.3 平台的
> `record_fact` / `report_finding` 的 `grants`（动词如 `execute_command`、`know_credential`、
> `act_as_admin`、`reach_scoped_service`、`access_scoped_service` 等），由服务端证明链判定
> 是否入账；旧 bridge 动词对照与剩余项见
> [`docs/REDTEAM-PHASE3-CONVERGENCE-20261231.md`](../docs/REDTEAM-PHASE3-CONVERGENCE-20261231.md)
> 和 [`chain/README.md`](chain/README.md)。

独立复核拿到主机能力后，Agent 调用 `redteam_record_capability`（必须带结构化 `evidence_ref`：
`nuclei:<run_id>:<batch_id>:<line_number>` 或 `evidence:<evidence_id>`），记录结果只能是
`claimed`；操作者再用 `chain/confirm_capability.py` 复核并确认后才变成 `verified`。然后调用
`redteam_attack_state` 读取已证明能力与 `unlocked_chains` 下一步提示：

```text
uid0_shell + evidence_ref → unlock: post.pivot.from-shell / credential.access.from-shell
valid_credentials + evidence_ref → unlock: lateral.smb.from-credentials
http_endpoint + evidence_ref → unlock: recon.fuzz.from-http
```

`claimed` 能力只展示不计入链条；Agent 传入 `status="verified"` 会被拒绝；自由文本证据引用也会被拒绝。规则不能创建 finding、授予能力或扩大 scope。规则表在
[`chain/attack_rules.json`](chain/attack_rules.json)，CLI 用法见 [`chain/README.md`](chain/README.md)。

### 11) Engagement 与通用证据（P1）

```powershell
$py = 'redteam\.venv\Scripts\python.exe'
& $py redteam\engagement\start_engagement.py init --engagement-id eng-lab-20261231 `
  --scope MSF2_IP/32 --tiers safe-auto --tiers needs-approval `
  --target "MSF2_IP=Metasploitable2" --expose-to-docker
& $py redteam\engagement\start_engagement.py start --engagement-id eng-lab-20261231
```

`start` 先跑 `preflight.py`，再按 engagement 的 scope/tiers 启动或复用 bridge；已有 bridge 策略不一致会拒绝。当前实验室 engagement 为 `eng-lab-20261231`（三台靶机、`allow_disruptive=false`、`expose_to_docker=true`）。

非 HTTP 证据用 `redteam_register_evidence`（`kind=tcp_transcript/command_output/...`）登记：输入 transcript 或 base64，服务端算 SHA-256、脱敏后只保存有界摘录，返回 `evidence_ref=evidence:<id>`。`redteam_get_evidence` 可按 `evidence_id` 读取；`redteam_record_capability` 引用该 ref 后仍为 claimed，须操作者确认。

报告与验收：

```powershell
& $py redteam\report\build_engagement_report.py --engagement-id eng-lab-20261231 --task-id 3 --task-id 4
& $py redteam\acceptance\run_acceptance.py --engagement-id eng-lab-20261231 --run-component
```

完整流程和故障排查见 [`ENGAGEMENTS.md`](ENGAGEMENTS.md)。报告输出在 `redteam/engagements/<id>/report/`，验收结果在 `.../acceptance/`；两者均在 `.gitignore` 的 `engagements/` 下。

### 12) AD 只读框架（P2 起步）

```powershell
$env:REDTEAM_AD_USERNAME = "test@example.test"
$env:REDTEAM_AD_PASSWORD = "<lab password>"   # 不要把密码写进文档/命令历史
& $py redteam\ad\run_ad_readonly.py --mode overview
& $py redteam\ad\run_ad_readonly.py --mode smb-shares --smb-target WIN_IP --share "测试"
```

`redteam/ad/` 同时提供操作者 CLI 和 bridge MCP 工具 `redteam_ad_readonly`：宿主机把请求经
stdin 送入带 `ldap3`/`impacket` 的面板容器执行，支持只读 overview/users/groups/smb-shares。
凭据只从 bridge/CLI 进程环境变量读取，不落文件、不进报告；工具要求 host 已属于 campaign
且在 scope 内，成功结果自动登记为 evidence 并返回 `evidence_ref`。当前优先使用专用只读 worker
镜像 `artex-redteam-worker:0.2.0`（`REDTEAM_AD_WORKER_IMAGE`，构建与运行说明见
[`ad/README.md`](ad/README.md)）；旧 `REDTEAM_AD_CONTAINER` 路径保留为回退。
另外 `redteam_windows_services` 仅从已有 Nmap 结果映射 WinRM/RDP/MSSQL/SMB/LDAP/Kerberos
暴露，不新增探测、不需要凭据，可用于域模式和工作组主机。
`redteam_smb_readonly` 是通用 SMB 只读工具：优先用操作者 `REDTEAM_SMB_CREDENTIALS_FILE`
的逐主机本地账号（支持 `HOST\user`/`.\user`），再回退单账号或 AD 账号；适合工作组主机共享枚举，
成功结果同样登记 evidence。其 `mode=samr` 只读枚举本地 SAM 用户/组，`mode=acl` 用 SMB2
`QUERY_INFO(SECURITY)` 读取共享根目录 owner/group/DACL（是对象 ACL，不是 Server Service
共享级 ACL 或有效权限结论）。`redteam_smb_security` 用固定 Nmap NSE 观察 SMB2 签名/能力，
不登录、不用凭据。P2 逐项状态与限制见
`docs/REDTEAM-P2-EXECUTION-PLAN-20261231.md`。

## 安全约定

- 不把 API Key / 真实凭据 / `.env` / `keys/` 放进仓库或提示词。
- `.env.itest` 已加入根 `.gitignore`；打包/分享前另查不得包含 `.env*`（除 `.env.example`）、`bridge/state/*`、`.venv`、VulnKB SQLite、`scans/`、`nuclei/runs/`、`capabilities/state|installed/`。
- 开工前用 venv Python 运行 `redteam\preflight.py`；它会检查 venv/PyYAML、Docker、worker 镜像、Nmap、VulnKB/manifest、bridge token/health、面板健康，并给出失败项的修复命令。
- Bridge 默认只监听 loopback、只暴露工具清单中的非破坏性工具；容器面板访问需显式 `-ExposeToDocker`，L2 隔离/恢复需显式 `-AllowDisruptive`（`REDTEAM_ALLOW_DISRUPTIVE=1`）。
- `redteam/vulnkb/data` 是生成物目录，不入 Git；模板快照/数据库如需版本化另行处理。
- `auto_tier` 只是根据模板元数据做的保守初筛，不是"绝对安全"的证明；
  `safe-auto` 需在 M3 执行层再结合 HTTP 方法、模板 hash、靶场验证做门控。
- MCP bridge 的 token 只保存在 git 忽略的 `redteam/bridge/state/`；不要写进任务目标、
  提示词或报告。scope 与层级策略只由操作者通过启动参数/环境变量设置。
- 能力请求只写入 `capabilities/state/requests.jsonl`（git 忽略）；桥不直接下载/安装，
  操作者用 `sync_capabilities.py` 的 allowlist、SHA-256、安全解包、staging 和 rollback 流程补齐；
  下载的 artifact 装入 `capabilities/installed/`（git 忽略）。
