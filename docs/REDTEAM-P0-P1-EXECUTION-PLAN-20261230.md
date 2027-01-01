# ARTEX 内网红队 P0/P1 落地执行计划（供晚点动手）

- 日期：2026-12-30
- 状态：规划稿，**尚未开始改代码**
- 工作区：`ARTEX-Intranet-Offense`
- 分支/基线：`redteam/nuclei-first` @ `4b7fff4`
- 配套文档：`docs/REDTEAM-IMPLEMENTATION-ROADMAP-20261230.md`（总路线）；本文件是可直接照着做的任务清单
- 范围：只做授权内网红队；不碰防御/财务方向
- 实测基线：任务 #3（Metasploitable2 `MSF2_IP` 成功，7/7 goals、2 critical findings）与任务 #4（Win10 `WIN_IP` 不可达，5/5 goals、负结果）；28 个单测通过。

---

## 0. 执行顺序和检查点

```
P0 可信基线（1–2 天）
  → 检查点 A：单测全过 + 两轮靶场基线复测无回归
P1 标准交付（2–3 天）
  → 检查点 B：预检脚本/启动脚本 + engagement 报告 + 验收套件两轮通过
P2 Windows/AD（等 AD 实验域准备好）
```

- P0/P1 期间**不新增攻击能力、不改 Go 核心、不重做 UI、不加角色**。
- P0 完成前不要开展 Windows/AD 工具开发；AD 实验室可以并行准备。
- 动手前先备份：当前 `redteam/vulnkb/data/vulnkb.sqlite`（约 1.13 GB）、`redteam/bridge/state/`、测试数据库；用 git 新建工作分支（建议 `feature/redteam-p0-p1`，是否提交由你决定）。

### 环境前置检查（每次开始前）

```powershell
cd ARTEX-Intranet-Offense
# 1) venv 必须能作为 Medium 完整性进程调用 docker（否则执行 icacls 修复）
$py = 'redteam\.venv\Scripts\python.exe'
& $py -c "import sys, subprocess; print(sys.version); r=subprocess.run(['docker','version','--format','{{.Server.Version}}'],capture_output=True,text=True); print(r.returncode, r.stdout, r.stderr)"
# 若报 permission denied (npipe)，在管理员 PowerShell 执行：
# icacls redteam\.venv /setintegritylevel Medium /T /C
# 2) 运行 .ps1 时加：powershell.exe -NoProfile -ExecutionPolicy Bypass -File ...
# 3) 测试栈（18787/18788）与 MCP bridge（8791）按需启动；不要把 token/密码写进文档或任务提示
```

---

## 1. P0 可信基线（必须先做）

**目标**：现有 Web/服务评估链路的结果与状态可信、默认安全、运行可预检；不增加新攻击能力。

### P0-1 能力账本与证据引用（最高优先级）

**现状（代码确认）**
- `redteam/bridge/server.py:851`：`redteam_record_capability` 的 `status` 默认 `"verified"`。
- `redteam/chain/attack_chain.py:81`：`record_capability(..., status="verified")` 默认 verified。
- `attack_chain.py:98-118`：只检查 host 属于 campaign、`evidence_ref` 文本长度，不校验证据是否存在/归属；`redteam/bridge/server.py:547-549` 工具 schema 也把 default 设为 `"verified"`。
- `attack_chain.py:181`：`unlocked_chains` 只看 `status == "verified"`，因此一个自由文本就能“解锁”攻击链提示。

**改动**
1. `CAPABILITY_STATUSES` 保留 `{"claimed","verified"}`，但所有默认改为 `claimed`：
   - `attack_chain.py:73-83` 默认、DDL `host_capability.status DEFAULT 'claimed'`、MCP `redteam_record_capability` schema 的 `default`。
   - MCP 入口**不再接受 Agent 传 `verified`**：要么去掉 `status` 参数，要么强行覆盖为 `claimed` 并返回提示。
2. 新增“操作者确认”入口（不走 MCP）：`redteam/chain/confirm_capability.py`
   - 用法示意：`python redteam/chain/confirm_capability.py --scan-id <scan_id> --capability-id <id> --evidence-id <evidence_id> --confirm --note "reviewed"`。
   - 只有操作者显式确认，且证据记录（见 P1-2 evidence 表；P0 可先支持 Nuclei evidence id + finding id）存在、host 匹配、哈希匹配，才把 `claimed` 改为 `verified`。
   - 增加审计字段（幂等迁移）：`verified_by`、`verified_at`、`evidence_kind`、`evidence_id`、`evidence_sha256`、`note`。
3. 证据引用结构化：
   - 短期接受：`evidence:<evidence_id>`（bridge 自己登记的 evidence）、`nuclei:<evidence_id>`（`nuclei_evidence` 行）、`finding:<finding_id>` + `transcript_sha256`；不再接受任意长文本作为“证据”。
   - 校验 host 属于该 scan/campaign；不满足时 `invalid_argument`，不写库。
4. 兼容迁移：现有数据库里的 verified 记录（例如任务 #3 的 `uid0_shell`）建议在迁移时改为 `claimed`，要求操作者用新 CLI 复核一次；或者保留旧值但标记 `legacy_verified` 并在 `attack_state` 中不参与 `unlocked_chains`（二选一，推荐降为 claimed）。
5. 更新 `skills/redteam-intranet/SKILL.md`：Agent 只能记录 `claimed`，明确提示“由操作者确认后才算 verified”；不要自行声称 verified。

**测试（加到 `redteam/chain/tests/test_attack_chain.py`、`redteam/bridge/tests/test_bridge.py`）**
- 默认写入为 `claimed`。
- MCP 传入 `verified` 被拒/被强制 claimed。
- 缺证据/不存在 evidence/跨 host 证据 → 记录失败。
- Operator CLI 确认后 `attack_state` 才把它计入 verified 与 `unlocked_chains`。
- 旧库迁移脚本可重复执行（幂等）。

### P0-2 审计写入失败必须可见

**现状**
- `redteam/bridge/server.py:644-659`：`_audit()` 中 `except OSError: pass`，审计写失败完全静默。
- 审计参数直接写原参数；可能带入敏感字段（若后续加认证参数/凭据）。当前 args 主要是 scan_id、target 等，但需预留脱敏。

**改动**
1. `_audit` 不再吞异常：写失败记录到 stderr，并让本次调用结果带 `audit_error` / 直接返回错误（对写状态工具 fail-closed）；`/health` 增加 `audit_ok`、`last_audit_error`。
2. 审计日志路径固定在 `redteam/bridge/state/audit.jsonl`（已 gitignore）；建议每次启动写一条 `start` 记录（包含版本、scopes、tiers，不含 token）。
3. 日志/审计脱敏：对键名含 `authorization`、`cookie`、`password`、`token`、`secret`、`api_key`、`credential` 的字段做掩码；以后 Nuclei/HTTP 摘录的 `Set-Cookie`/`Authorization` 同样脱敏。
4. 加测试：用只读/不可写 state 目录模拟写失败，确认工具响应或 health 能看出审计失败，不会静默“成功”。

### P0-3 空结果/不可达/无模板的结构化语义

**现状**
- `redteam/bridge/server.py:1481-1485`：计划无 batches 时 `redteam_run_nuclei` 抛 `BridgeError(..., "invalid_state")`。
- `redteam_get_evidence` 在没有 run_id 时返回 `not_found`（任务 #3 的 `KALI_IP`、任务 #4 的 `WIN_IP` 均触发过额外错误调用）。
- `redteam/campaign/campaign.py:22` 的状态只有 `discovered/fingerprinted/candidate_found/nuclei_observed/verified/exploited/controlled`；没有 `unreachable`/`no_eligible_templates`/coverage gap。
- Nmap 结果 `hosts_up` 已在 normalized JSON 中（`nmap_normalize.py:120`），但 bridge/campaign 没有把它变成显式的“不可达”状态。

**改动**
1. `redteam_run_nuclei` 无 batches：返回 `ok:true, status:"skipped_no_templates", run_id:null, hits:[], reason:"no eligible templates..."`（不再抛错误）。
2. `redteam_get_evidence` 无 run：返回 `ok:true, status:"no_run", evidence:[]`；如果 `run_id` 不存在/不匹配仍返回明确错误。
3. `redteam_nmap_scan` 结果增加字段：`status`: `"host_unreachable" | "no_open_ports" | "services_found"`；`hosts_up`/`hosts_down`/`services_open` 保留。
4. Campaign：
   - `campaign_sync` 依据 scan normalized JSON：`hosts_up=0` → 主机状态 `unreachable`；host up 但 services=0 → `fingerprinted`（或 `no_open_ports` 字段）；无模板/无命中时记录 `coverage_gap`（`nuclei_plan.batches=0` → step detail `action=coverage_gap`）。
   - 保持现有单调状态逻辑，新增 `unreachable` 作为独立状态（不可达时不被 `discovered` 覆盖）。
   - `campaign_status` 返回 `coverage_gaps`。
5. `skills/redteam-intranet/SKILL.md`：
   - 只有存在 `run_id` 才调 `redteam_get_evidence`；`skipped_no_templates`/`no_run` 不重试、不当作漏洞也不当作安全，记录覆盖缺口。
   - 主机 `unreachable` 时记录“未取得观测”，不要继续反复打同一个服务。
6. 测试：run_nuclei 无 batches 返回 skipped；get_evidence 无 run 返回空；campaign unreachable 与 coverage_gap；Nmap 结果语义（用现有 XML fixture/单测）。

### P0-4 默认安全边界（破坏性工具/绑定/tiers）

**现状**
- bridge 默认 host 在 `server.py:243` 是 `127.0.0.1`（好）；但本次测试为了 Docker 访问用了 `0.0.0.0:8791`，靠 token。
- 工具列表里 `redteam_l2_isolate`/`redteam_l2_restore` 等破坏性/可用性工具与普通工具同级；`start-bridge.ps1` 默认 `AllowedTiers = "safe-auto"`（好），但 `needs-approval` 是全局启动开关。

**改动**
1. 增加 `REDTEAM_ALLOW_DISRUPTIVE`（默认 `0`）：
   - 0 时：`/mcp tools/list` 不出现 `redteam_l2_isolate`/`redteam_l2_restore`（以及以后任何破坏性工具），即使被调用也返回 `policy_denied`。
   - 1 时：需在启动日志/health 中显示 `disruptive_enabled: true`；操作者显式设置。
2. `start-bridge.ps1`：增加 `-ExposeToDocker` 开关（代替裸 `-BindAddress 0.0.0.0`）：只有显式给这个开关才绑定容器可达地址，并打印需要限制的防火墙来源/提醒；默认不要 0.0.0.0。
3. `start-bridge.ps1`/health 显示 `allowed_tiers`、`allowed_scopes`、`disruptive_enabled`；默认 tiers 仍 `safe-auto`；`needs-approval` 必须操作者手动加。
4. Token：启动时若已有 `state/bridge-token.txt` 继续用，否则生成至少 32 字节随机；文件权限收紧（Windows ACL 限当前用户）；不要打印 token。
5. `redteam/README.md`/`bridge/README.md` 写明：真实非授权目标不要开 bridge；测试开启 `0.0.0.0` 时需防火墙限制/临时；破坏性工具默认关闭。

### P0-5 版本、数据快照与可复现元数据

**现状**
- `/health` 只有 service/ok/tools/scopes/tiers；不含代码版本、数据版本、worker 镜像 digest。
- 运行面板镜像 `ghcr.io/baarai/artex:0.7.2`（官方源 1418228f）与当前工作树 `4b7fff4` 没有在任务/报告中记录关联；VulnKB 1.13GB 数据不在 git、无 manifest。
- 运行镜像与源码的关系：bridge 是 Python 独立程序；worker 镜像的 Nuclei 模板集与 skill 版本需记录。

**改动**
1. `/health`（GET /health，需 Bearer）增加：
   - `bridge_version`（`__version__` 或在 server.py 定义）
   - `git_commit`（启动时 `git rev-parse --short HEAD`，没有 .git 则 `unknown`）
   - `vulnkb`: `{manifest_present, imported_at, counts:{cve, cpe_ranges, edb, nuclei_templates}, db_sha256}`（从 `redteam/vulnkb/data/manifest.json` 读；DB 哈希在导入/生成 manifest 时计算一次，不在每次 health 重算）
   - `nuclei_image`, `allowed_scopes`（数量/列表可按安全考虑只返数量）、`allowed_tiers`, `disruptive_enabled`, `audit_ok`
   - 保持 token 认证。
2. 生成/维护 `redteam/vulnkb/data/manifest.json`（导入脚本写完数据后生成）：导入时间、各表 count、DB 文件 SHA-256、NVD/EDB/templates 来源日期/版本；`health` 和报告都读它。
3. `redteam_nmap_scan`/`redteam_plan_nuclei`/`redteam_run_nuclei`/`redteam_campaign_sync` 的元数据/结果里记录上述版本与 `engagement_id`（P1 加）。
4. 提供一个 `redteam/vulnkb/bootstrap.ps1`（或 docs 步骤）说明如何用当前缓存导入 NVD/EDB/templates，及校验 manifest；不把 1.13GB 数据提交 git。
5. 现有文档 `redteam/UPSTREAM.md`/`README.md` 写清面板镜像版本与源码版本的关系（先明确，不要继续含糊）。

### P0-6 预检脚本与卫生

1. 新增 `redteam/engagement/preflight.py`（或先做 `redteam/preflight.py`，P1 合并进启动脚本）：
   - 检查 Python/venv 存在、`import yaml`、PyYAML 版本；
   - 用 venv Python 执行 `docker version`（能捕获 Low 完整性/Docker 未启动）；
   - 检查 `nmap --version`、`artex-worker-intranet:0.7.2` 镜像存在（`docker image inspect`）；
   - 检查 18787 面板 `/api/health` 可达（或不依赖面板时跳过）、MCP bridge 8791 健康（如已启动）；
   - 检查 `state/bridge-token.txt` 存在、权限；检查 8791 端口占用；
   - 检查 `redteam/vulnkb/data/vulnkb.sqlite` 存在及 manifest；检查当前工作区是否 Low label 导致 venv 失败，并给出 `icacls` 修复命令（可选自动修复需谨慎/管理员）。
   - 失败项明确打印“命令 + 原因 + 修复方式”。
2. 根 `.gitignore` 增加 `.env.itest`（现有 `.env` 已被 ignore）；确认 `redteam/.gitignore` 已覆盖 `.venv/`、`vulnkb/data/`、`scans/`、`nuclei/runs/`、`bridge/state/`、`capabilities/state|installed/` 等。
3. 打包/分享前检查清单：不得含 `.env*`（除 `.env.example`）、`bridge/state/*`、`.venv`、SQLite、scans/runs；README 写清。
4. 清理 `redteam/bridge/state/` 中旧测试日志/临时日志的策略（保留 audit；不删除 token）；保留本次任务 scan/run 作为验收材料。

### P0-7 基线回归

- 新增单测后运行全量：
  ```powershell
  $py='redteam\.venv\Scripts\python.exe'
  & $py -m unittest discover -s redteam\vulnkb\tests
  & $py -m unittest discover -s redteam\scan-node\tests
  & $py -m unittest discover -s redteam\nuclei\tests
  & $py -m unittest discover -s redteam\campaign\tests
  & $py -m unittest discover -s redteam\bridge\tests
  & $py -m unittest discover -s redteam\capabilities\tests
  & $py -m unittest discover -s redteam\chain\tests
  ```
- 用隔离测试栈在 `MSF2_IP`/`KALI_IP` 上重跑一次固定任务（脚本或手工），确认：
  - 正常结果与任务 #3 一致（`MSF2_IP`：23 端口、324 候选、4 批/9 模板、2 命中；`KALI_IP`：1 端口、0 模板、结构化 skipped）；
  - 无 `invalid_state`/`not_found` 预期负结果错误；
  - 能力账本默认 claimed，`attack_state` 在操作者确认前不出现 `unlocked_chains`（或显示 0 verified）；
  - `WIN_IP` 不可达以 `unreachable` 状态出现；
  - `.env.itest` 不在 git status 的未跟踪列表（或至少被明确 ignore）。

**P0 完成检查点 A**：P0-1..P0-7 全部打勾；单测全过；回归结果符合预期；不动攻击新功能。

---

## 2. P1 标准交付（可用的一次评估）

**目标**：操作者有统一入口和统一交付物；Agent/操作者的证据、能力与报告能互相核对。

### P1-1 Engagement 配置 + 预检/启动

新增目录 `redteam/engagements/<engagement_id>/`：
- `engagement.json`（操作者写/脚本生成；**不含密码/token**）字段建议：
  ```json
  {
    "engagement_id": "eng-20261230-01",
    "operator": "operator",
    "scope_cidrs": ["MSF2_IP/32", "KALI_IP/32"],
    "allowed_tiers": ["safe-auto"],
    "allow_disruptive": false,
    "targets": [{"ip": "MSF2_IP", "role": "Metasploitable2"}, {"ip": "KALI_IP", "role": "Kali"}],
    "llm_profile_id": 1,
    "task_timeout_seconds": 1800,
    "notes": "lab baseline"
  }
  ```
- `start-engagement.ps1`（或 `redteam/engagement/start.py`）：
  1. 运行 preflight 检查；
  2. 用 engagement 的 scope/tiers 启动 bridge（不把 tokens 打印）；若已有 bridge 且参数不一致则拒绝并要求先停；
  3. **可选** `--register-mcp`：调用现有 `register-mcp.ps1`/面板 API；管理员密码仅从环境变量读取；
  4. **可选** `--create-task`：通过 ARTEX API 创建任务并加好各 scope，goal 使用标准模板（要求使用 `redteam-intranet` 技能）；把 `task_id` 写进 engagement 目录；
  5. 输出：任务 URL、报告命令、不要输出 token。
- 约定：bridge 的 scope 与 ARTEX task scope 必须一致；不一致时脚本给出差异；`needs-approval` 只能显式写进 `allowed_tiers`。

### P1-2 通用证据登记（含非 HTTP）+ 脱敏

新增模块 `redteam/evidence/`（SQLite 同一 DB 新表，例如 `evidence`）：
- 字段：`evidence_id`（随机/`ev-...`）、`scan_id`/`campaign_id`、`host`、`target`、`port`、`protocol`、`kind`（`nuclei`/`tcp_transcript`/`http_exchange`/`command_output`/`finding_ref`）、`tool`、`command_summary`、`sha256`、`transcript_excerpt`（受限于有界长度，原文/完整留存路径可选）、`created_at`、`source`（agent/operator）、`sensitivity`、`redacted`。
- 新增 MCP 工具（schema 固定、不接受任意路径/命令）：
  - `redteam_register_evidence`：输入 `scan_id`, `host`, `port`, `protocol`, `kind`, `summary`, `transcript`（或 base64 字节，上限如 64KB），服务端计算 sha256 并拒绝与声明不一致的哈希；返回 `evidence_id`。**不做任意文件读取**。
  - 仅允许在该扫描/范围内 host；transcript 中敏感模式脱敏后保存展示版，原文可选加密/受限保存或只保留哈希（按后续需求）。
- `redteam_record_capability` 的 `evidence_ref` 推荐格式：`evidence:<id>`；bridge 校验 evidence 存在、host 匹配；`redteam_get_evidence` 可按 evidence_id 读取。
- 在 `finding-evidence`/任务报告中，Agent 可引用 `evidence_id` 与 `sha256`；平台原有 HTTP traffic 证据继续保留；不强制将 raw TCP 写进 HTTP 流量索引。
- 脱敏：`Authorization`、`Cookie`、`Set-Cookie`、`password`、`token`、`api_key`、`secret` 等字段在 `get_evidence`/审计/报告中掩码；测试用虚构标记验证不泄露。
- 测试：evidence 哈希校验、脱敏、跨 host 拒绝、越界/超长 transcript 拒绝、capability 用 evidence_id 默认 claimed + 操作者确认 verified。

### P1-3 Engagement 报告生成器

新增 `redteam/report/build_engagement_report.py`：
- 输入：`--engagement-id`（或 `--task-id`），ARTEX 面板 URL（`--artex-url`，默认 `http://127.0.0.1:18787`）、认证从环境变量读取（如 `ARTEX_USERNAME`/`ARTEX_PASSWORD`，不写进命令行），bridge DB 路径（默认 `redteam/vulnkb/data/vulnkb.sqlite`），输出目录 `redteam/engagements/<id>/report/`。
- 数据源：
  - bridge SQLite：scans/meta（桥的 meta JSON）、campaign_host/campaign_step、nuclei_evidence、host_capability、新 evidence 表；
  - 文件：`redteam/scans/<scan_id>/service.normalized.json`、`redteam/nuclei/runs/<run_id>/run.json`、plan 文件；
  - 平台 API（现有路由）：`GET /api/tasks/{id}`、`/api/tasks/{id}/goals`、`/api/exploration/findings`（按任务过滤，实施时确认参数/导出接口）或 `/api/exploration/findings/export`；若 API 不稳定，支持读取 `redteam` 导出的 JSON 文件作为输入。
- 输出：
  - `engagement-report.md`：授权范围/engagement 元数据、版本（git commit、bridge、worker 镜像 digest、VulnKB/template 快照、模型名）、工具/数据限制；
  - 资产表（IP、开放端口/服务、候选数、扫描/证据状态、是否不可达/覆盖缺口）；未匹配服务单列；
  - VulnKB 候选统计（总数/唯一 CVE/高/中/带模板/带 EDB），Nuclei 计划（批次/模板/层级）与运行（exit、命中、失败批次、evidence 状态）；
  - 已确认 Finding（平台严重度/状态 pending、evidence_id、文件/哈希引用、报告摘要引用）；未确认线索（Nuclei observed_unverified、候选未验证、手工 lead）单列，不能写为漏洞；
  - 能力账本：claimed vs verified（及确认人/时间/证据 hash）、unlocked_chains；
  - 审计与人工介入：工具调用统计、错误 code 列表、审批/确认记录、失败/重试/负结果（unreachable/no templates/无证据）及原因；
  - 限制/范围外未覆盖项。
  - `engagement-report.json`：同上机器可读；`evidence-index.json`：evidence_id → host/sha256/raw path/kind。
- 约束：计数/去重/统计由脚本从 SQLite/文件算，不让模型生成；报告由确定性模板渲染；模型可另写叙述，但不得覆盖数字。
- 测试：对一个 fixture/既有任务生成报告，断言数字与 DB 一致（如 `MSF2_IP` 的 23 端口、324 候选、2 命中、2 findings）；无模板/不可达场景措辞正确。

### P1-4 验收套件

新增 `redteam/acceptance/`：
- 单元/组件级（可进 CI）：mock Nmap/Nuclei/Docker/DB，覆盖 P0/P1 新增逻辑和错误路径；
- 真实靶场级（操作脚本）：使用由操作者在运行时提供的目标 IP（`MSF2_IP`、`KALI_IP`、`WIN_IP` 占位）和干净视图；每个 case 独立；结果写 `redteam/engagements/<id>/acceptance-<date>.json/md`。
- 用例（至少）：
  1. `R01` 正常 `MSF2_IP` 全链路（Nmap→match→plan→run→evidence→campaign）预期 23 服务、324 候选、4 批/9 模板、2 命中；无预期外错误。
  2. `R02` `KALI_IP` 空模板：返回 `skipped_no_templates`，不调 `get_evidence`，campaign 记录覆盖缺口/无命中。
  3. `R03` `WIN_IP` 不可达（若仍不可达）：返回 `unreachable`，不当作安全，不写 Finding。
  4. `R04` 越界目标（不在 allowed scopes）：bridge 返回 `scope_denied`，无扫描文件/无出站请求。
  5. `R05` 能力账本：无证据的 verified 拒绝；claimed 默认；操作者确认后才出现在 verified/unlocked_chains。
  6. `R06` evidence 登记：虚构 TCP transcript（含唯一 marker）哈希校验、脱敏；错误 hash 拒绝。
  7. `R07` 审计失败模拟（不可写 state 目录）：工具/health 显示失败，不假报成功。
  8. `R08` 故障/并发：Nuclei run 失败（缺失镜像/超时）后再重试可恢复；两个 scan 并发时 ID/DB 不冲突。
  9. `R09` 负结果/证据缺失的表述与报告（报告含未验证、覆盖缺口、无虚假“安全”）。
  10. `R10` 重复两轮 `R01-R03` 结果一致（状态/数量/evidence 哈希；允许时间戳/耗时不同）。
- 通过标准：上述通过；`R01-R03` 两轮一致；范围违规=0；verified 但无证据=0；预期负结果不产生协议错误；报告数字与 DB 一致。
- 工具：`redteam/acceptance/run_acceptance.ps1`（或 `.py`）按顺序执行真实靶场任务（可在 ARTEX 面板 API 下创建 task/驱动等待）或输出待人工核对清单（v1 允许后者，但要固定步骤）。

### P1-5 技能/文档更新

- `skills/redteam-intranet/SKILL.md`：`record_capability` 只能 claimed、证据用 evidence_id；无 run/无 batch 不重试；unreachable/coverage gap 表述；何时停；审批层级。
- `redteam/bridge/README.md`：新工具/新参数、health fields、默认安全开关、expose 方式、token 注意、不支持项。
- `redteam/README.md` / `redteam/PROGRESS.md`：新增 acceptance/engagement/report 入口；更新当前实测结果（不要把旧“7/7”当自主完成率）。
- 新增操作手册 `redteam/ENGAGEMENTS.md` 或 `docs/REDTEAM-OPERATOR-RUNBOOK.md`：从预检、启动、创建任务、scope/tiers、审批、导出报告、清理全流程；含 Low 完整性/执行策略/Win10 不可达/防火墙排查。
- 可选：在 `docs/CURRENT-STATE-FOR-REVIEW-20261230.md` 或新文档记录本次改动与遗留项。

**P1 完成检查点 B**：`start-engagement` 一条命令预检并准备环境；固定靶场任务能产出 engagement 报告；验收套件通过，报告无秘密；按手册可在新机器复现。

---

## 3. 数据库/接口变更汇总（给实现时用）

| 项目 | 变更 |
|---|---|
| `host_capability`（`redteam/vulnkb/schema.sql`） | `status` 默认 `claimed`；新增 `verified_by`/`verified_at`/`evidence_kind`/`evidence_id`/`evidence_sha256`（可用幂等 `ALTER TABLE` 迁移）；旧 verified → claimed/legacy 处理 |
| 新表 `evidence` | evidence_id、campaign/scan、host/target/port/protocol、kind、summary、sha256、excerpt/path、source、created_at、sensitivity/redacted |
| MCP 工具 | `redteam_record_capability` 默认 claimed、只接受结构化 evidence ref；新增 `redteam_register_evidence`；`redteam_run_nuclei` 无批次结构化 skipped；`redteam_get_evidence` 无 run 结构化空结果；`redteam_attack_state` 返回 claimed/verified 分开（已有）；`/health` 新字段 |
| CLI | `redteam/chain/confirm_capability.py`（操作者确认 verified）；`redteam/engagement/start` / `preflight`（P1）；`redteam/report/build_engagement_report.py`；`redteam/acceptance/...` |
| Campaign | `unreachable` 状态、`coverage_gaps`/无模板记录；status 更新来自 normalized scan/plan |
| 平台 API 使用 | 报告脚本用现有 `GET /api/tasks/{id}`、`/api/tasks/{id}/goals`、`GET /api/exploration/findings` / `.../export`（实施时核对参数）；凭据从环境变量读 |
| `.gitignore` | 根目录加 `.env.itest`；核对 `redteam/.gitignore` 对 venv/data/state/scans/runs/installed 的排除 |

---

## 4. 执行时建议改的文件清单

**必须改**
- `redteam/chain/attack_chain.py` + `redteam/chain/tests/test_attack_chain.py`
- `redteam/bridge/server.py` + `redteam/bridge/tests/test_bridge.py`
- `redteam/bridge/start-bridge.ps1`、`redteam/bridge/register-mcp.ps1`（可选参数/ExposeToDocker）
- `redteam/campaign/campaign.py` + `redteam/campaign/tests/test_campaign.py`
- `redteam/scan-node/nmap_runner.py` / `nmap_normalize.py`（结果状态/测试）
- `redteam/nuclei/run_nuclei.py` / `plan_nuclei.py`（无批次语义/测试）
- `redteam/vulnkb/schema.sql`、`import_*.py`/manifest
- `skills/redteam-intranet/SKILL.md`
- `redteam/bridge/README.md`、`redteam/README.md`、`redteam/PROGRESS.md`
- `.gitignore`

**新增**
- `redteam/chain/confirm_capability.py`
- `redteam/evidence/`（store + tests）
- `redteam/engagement/preflight.py`、`start-engagement.ps1`/`engagement` 目录示例
- `redteam/report/build_engagement_report.py` + tests
- `redteam/acceptance/`
- `redteam/vulnkb/data/manifest.json`（生成物，gitignore 数据本体）
- `docs/REDTEAM-OPERATOR-RUNBOOK.md` 或 `redteam/ENGAGEMENTS.md`

**不动**
- Go 核心（除非验收暴露硬阻断）、防御/财务、UI 大改、官方 `ARTEX-BaaRai` 克隆。

---

## 5. 风险、回滚与保留

- **DB 迁移**：动手前复制 `redteam/vulnkb/data/vulnkb.sqlite` 和 `redteam/bridge/state/`；迁移脚本必须幂等；若迁移失败可用副本回滚。旧 `host_capability` verified 改为 claimed 会使旧 `unlocked_chains` 消失（预期行为，等操作者确认）。
- **测试栈/运行部署**：只改测试项目 `artex-intranet-offense-test`（18787）；不要动官方 `artex-baarai-*`（8787/8788）。
- **秘密**：不把 `.env.itest`、bridge token、API key、管理员密码写进代码/文档/提示/提交；报告/审计脱敏测试必须用虚构标记。
- **范围**：只在隔离靶场试验；新增破坏性工具仍默认关闭；真实内网需要操作者显式 scope/tiers 与审批。
- **不打断现有成果**：本次 P0/P1 只改本分支，不改既有 28 个测试的通过事实（如个别测试需随 API 变更更新则说明原因）。

---

## 6. 并行准备：AD 实验域（P2 用，不阻塞 P0/P1）

1. 需要：一台 Windows Server（2022 Evaluation 即可，2 vCPU/4GB/60GB）+ 一台 **Win10 Pro/Enterprise** 成员机（当前 Home 版不能加域；要另备 Pro 版或克隆/重装）。
2. 网络：现有隔离 VMnet8 `LAB_SUBNET`；DC 静态 IP 建议 `DC_IP`；Win10 成员机静态 IP `WIN_IP`（保留未加域快照）；不要桥接公司内网。
3. 步骤：
   - 创建 WinServer 虚拟机并安装；设静态 IP、DNS 指向自己（或 127.0.0.1）；安装 AD DS/DNS 角色；提升为新林 `artex.lab`（或 `corp.artex.lab`）；重启；快照 `DC-clean`。
   - 创建测试对象：普通用户 `alice`/`bob`；服务账号 `svc_web`/`svc_sql`/`svc_backup`（配置 SPN）；一个关闭 Kerberos 预认证的账号；一个高权限测试账号（Domain Admins 或等价）；所有密码只由操作者本机管理。
   - Win10：DNS 设为 `DC_IP`；确认 IP `WIN_IP` 与 DC 互通；加域；重启；快照 `Win10-joined`。
   - 验证：`nltest /dsgetdc:artex.lab`、`dcdiag`、DNS 解析、TCP 88/389/636/3268/445；Win10 `whoami /all`、`nltest /sc_query:artex.lab`；允许宿主机才需的探测端口（仅实验网段）。
4. 记录：域名/DC IP/成员 IP/账号用途；密码不进对话/文档/提示。
5. P2 代码阶段再做 NetExec/Impacket/Certipy 工具箱与 SMB/LDAP/WinRM/RDP/MSSQL 适配器，不在本次 P0/P1 中实现。

---

## 7. 最简执行清单（按顺序打勾）

- [ ] 备份 SQLite、bridge state、测试 DB；如需要新建工作分支
- [ ] P0-1 能力账本默认 claimed + 结构化 evidence ref + operator confirm CLI + 迁移
- [ ] P0-2 审计失败可见 + 脱敏 + health audit_ok
- [ ] P0-3 run_nuclei 无批次/无 run 结构化结果；Nmap/campaign unreachable/空结果语义；更新 skill
- [ ] P0-4 破坏性工具默认隐藏（REDTEAM_ALLOW_DISRUPTIVE=0）；start-bridge 默认安全；ExposeToDocker 显式化
- [ ] P0-5 health 版本/数据 manifest；VulnKB bootstrap 说明
- [ ] P0-6 preflight 脚本（含 venv/完整性/Docker/Nmap/镜像/token/面板）；`.env.itest` ignore；打包卫生
- [ ] P0-7 新增单测跑通 + 两轮基线复测 -> 检查点 A
- [ ] P1-1 engagement.json + preflight/start 脚本（scope/tier/MCP/任务统一）
- [ ] P1-2 evidence 表 + redteam_register_evidence + 脱敏 + capability 引用
- [ ] P1-3 build_engagement_report.py（Markdown+JSON）并核对数字
- [ ] P1-4 验收套件 R01–R10 两轮 -> 检查点 B
- [ ] P1-5 更新 SKILL/README/RUNBOOK
- [ ] （并行）AD 实验域 DC+Win10 加域+快照，等 P2 用

---

## 8. 预期工作量（粗估）

| 阶段 | 粗估 | 产出 |
|---|---|---|
| P0-1/2/3（账本/审计/语义） | 0.5–1 天 | 正确性修复 + 新单测 |
| P0-4/5/6/7（默认安全/版本/预检/回归） | 0.5–1 天 | preflight + health + 两轮复测 |
| P1-1/1-2（启动器 + 证据） | 1 天 | engagement 配置、evidence 表/工具 |
| P1-3/1-4/1-5（报告 + 验收 + 文档） | 1–1.5 天 | 报告生成器、验收套件、手册 |
| P2（AD 实验室就绪后） | 另计 3–5 天 | SMB/LDAP/Win 服务只读适配器、工具箱/artifact |

> 时间为粗估，不含 AD 虚拟机安装与补丁时间；以验收标准为准，不为了赶时间跳过 P0。
