# ARTEX Red-team MCP Bridge (自主胶水层)

`redteam/bridge/server.py` 把 M1–M4 的扫描、VulnKB 匹配、Nuclei 风险分级执行、证据读取和 Campaign 状态封装成 **MCP Streamable HTTP** 工具，供 ARTEX 的 Planner/Worker 在自主循环中直接调用。

桥运行在操作者主机（与 Nmap、Docker CLI、离线 VulnKB 同机），是单独的 sidecar 进程；它不修改 ARTEX 的 Go 核心，也不接受模型传来的任意命令、路径、可执行文件、Docker 镜像或 Nmap/Nuclei 参数。

## 工具

MCP server 名称：`redteam-intranet`。ARTEX 中实际工具名为 `mcp__redteam-intranet__<name>`。

| 工具 | 输入 | 作用 |
|---|---|---|
| `redteam_nmap_scan` | `targets[]`, `profile?`, `ports?` | scope 校验后的 Nmap；service 模式固定轻量 NSE `banner,http-title,http-headers`、`--no-os`，不出站广播；返回 `scan_id` |
| `redteam_match_assets` | `scan_id`, `max_results?` | 离线 VulnKB 关联；返回候选统计、优先候选、未匹配服务线索 |
| `redteam_plan_nuclei` | `scan_id` | 仅使用桥配置中启用的风险层级；`forbidden-auto` 永不入选 |
| `redteam_run_nuclei` | `scan_id` | Docker 内置 Nuclei 执行；证据状态为 `observed_unverified`；计划执行前再次检查风险层级 |
| `redteam_get_evidence` | `scan_id`, `run_id?`, `include_excerpts?`, `max_items?` | 返回命中、哈希和有界的 request/response 摘录，用于独立复核 |
| `redteam_register_evidence` | `scan_id`, `host`, `port?`, `protocol`, `kind`, `summary`, `transcript` 或 `transcript_base64`, `declared_sha256?`, `tool?` | 登记非 HTTP/通用证据（上限 64 KiB）；服务端算 SHA-256、脱敏后只存摘录，不存原始 transcript；返回 `evidence_ref=evidence:<id>` |
| `redteam_ad_readonly` | `scan_id`, `host`, `mode`, `domain?`, `base_dn?`, `share?`, `limit?`, `store_evidence?` | 只读 AD LDAP/SMB 枚举（overview/users/groups/kerberos-clues/ldapdomaindump/smb-shares/all）；`ldapdomaindump` 输出标准 JSON，可交给上游 `ingest_ad_surface`/`ad_attack_paths` 做离线 AD 图分析；凭据由操作者通过 bridge 进程环境变量提供，不接受工具参数；结果自动登记 evidence，仍须人工复核 |
| `redteam_smb_readonly` | `scan_id`, `host`, `mode?`（shares/samr/acl）, `share?`, `limit?`, `store_evidence?` | 通用只读 SMB：`shares` 列共享/可选目录；`samr` 枚举本地 SAM 用户/组；`acl` 读取共享根目录 owner/group/DACL 安全描述符；凭据按主机从 `REDTEAM_SMB_CREDENTIALS_FILE` 或单账号回退选择，支持工作组本地账号格式（`HOST\user`/`.\user`）；成功结果自动登记 evidence。`acl` 是共享根目录对象 ACL，不等于 Server Service 共享级 ACL 或有效权限结论 |
| `redteam_smb_security` | `scan_id`, `host`, `store_evidence?` | 固定 Nmap NSE `smb2-security-mode,smb2-capabilities` 只读探测 445/tcp，返回 `signing`（required/not_required/unknown）、原始脚本输出与 evidence_ref；不登录、不需要凭据 |
| `redteam_windows_services` | `scan_id` | 基于已有 Nmap 结果映射 WinRM(5985/5986)/RDP(3389)/MSSQL(1433)/SMB/LDAP/Kerberos 暴露；不新增探测、不需要凭据，暴露清单不是 Finding |
| `redteam_campaign_sync` | `scan_id` | 首次初始化或刷新 Campaign 状态 |
| `redteam_campaign_status` | `scan_id` | 返回主机状态、候选/证据计数、最近状态流转 |
| `redteam_l2_isolate` / `redteam_l2_restore` | `target`, `duration_seconds?` / `target` | 仅对操作者映射的单目标做限时网关 ARP 隔离，自动恢复；不碰网关与其他主机 |
| `redteam_capabilities` | `query?`, `category?`, `status?` | 查询结构化能力目录：可用工具与已识别缺口 |
| `redteam_request_capability` | `capability_id`, `reason`, `target?` | 检查能力并记录带目标/理由的缺口请求；不会下载或安装任何东西 |
| `redteam_record_capability` | `scan_id`, `host`, `verb`, `evidence_ref`, ... | 记录 **claimed** 能力；只接受结构化证据引用，不能由 Agent 写 verified |
| `redteam_attack_state` | `scan_id` | 返回主机能力账本与确定性 `unlocked_chains`（仅操作者确认的 verified 参与计算） |

所有工具只返回结构化、面向模型的结果；`scan_id` 为不透明标识。候选 CVEs 是线索，Nuclei 命中是 `observed_unverified`，不等于 confirmed/exploited。

## 启动（操作者主机）

前提：`redteam/.venv` 已安装，Nmap 可用（或通过 `-NmapExe` 指定），Docker Desktop 已启动并已加载 `artex-worker-intranet:0.7.3`。

```powershell
cd C:\AITEST\ARTEX-Intranet-Offense

# 默认只允许 safe-auto；隔离靶场/明确批准时可显式加入 needs-approval
pwsh -NoProfile -ExecutionPolicy Bypass -File redteam\bridge\start-bridge.ps1 `
  -Scopes "TARGET_IP/32" -AllowedTiers "safe-auto,needs-approval" `
  -Port 8791

# 只有面板在容器中、确实需要容器访问时才显式绑定容器可达地址：
pwsh -NoProfile -ExecutionPolicy Bypass -File redteam\bridge\start-bridge.ps1 `
  -Scopes "TARGET_IP/32" -AllowedTiers "safe-auto,needs-approval" `
  -ExposeToDocker -Port 8791
```

首次启动会在 `redteam/bridge/state/bridge-token.txt` 生成随机 Bearer token（git 忽略）；不要把 token 值写入模型提示词、任务目标或日志。默认监听 `127.0.0.1`；脚本拒绝在未加 `-ExposeToDocker` 时绑定非回环地址。只有 ARTEX 面板在 Docker 容器中时才加 `-ExposeToDocker`，并配置防火墙只允许 Docker/面板来源访问 8791，然后在 ARTEX 中注册 `http://host.docker.internal:8791/mcp`（或 sidecar 宿主机可达地址）。L2 隔离/恢复等破坏性工具默认隐藏并拒绝调用；只有显式加 `-AllowDisruptive`（等价于 `REDTEAM_ALLOW_DISRUPTIVE=1`）才暴露。

常用策略环境变量（均由操作者设置，模型无法覆盖）：

| 变量 | 默认 | 说明 |
|---|---|---|
| `REDTEAM_ALLOWED_SCOPES` | 必填 | 允许的 IP/CIDR 列表，以逗号分隔 |
| `REDTEAM_SCOPE_PORTS` | 空 | 可选，JSON 对象：IP/CIDR → 端口串/整数数组/`all`；按目标限制 `redteam_nmap_scan`、nuclei 计划和固定端口 AD/SMB 工具；键必须落在 `REDTEAM_ALLOWED_SCOPES` 内；未配置时仅受主机/CIDR scope 约束（详见 `ENGAGEMENTS.md` “端口级 scope”） |
| `REDTEAM_ALLOWED_TIERS` | `safe-auto` | 只能是 `safe-auto` 必含，加 `needs-approval` / `exploit-approved` 需显式设置 |
| `REDTEAM_MAX_TARGETS` | `64` | 单次扫描目标地址总数上限 |
| `REDTEAM_MAX_PORTS` | `2048` | 端口规格展开后的上限 |
| `REDTEAM_NMAP_RATE` / `REDTEAM_NUCLEI_RATE_LIMIT` / `REDTEAM_NUCLEI_CONCURRENCY` | `200/10/5` | 速率/并发限制 |
| `REDTEAM_NUCLEI_BATCH_TIMEOUT` / `REDTEAM_NUCLEI_TIMEOUT` | `120/480` 秒 | 单批/整轮超时 |
| `REDTEAM_NMAP_EXE` | 自动发现 | Windows/Linux Nmap 路径 |
| `REDTEAM_NUCLEI_IMAGE` | `artex-worker-intranet:0.7.3` | Nuclei 运行时镜像 |
| `REDTEAM_ALLOW_DISRUPTIVE` | `0` | `1` 才暴露并允许 `redteam_l2_isolate`/`redteam_l2_restore`；默认隐藏且调用返回 `policy_denied` |
| `REDTEAM_AD_USERNAME` / `REDTEAM_AD_PASSWORD` | 空 | 操作者实验室测试账号；仅在启动 bridge 前设置，不写进 prompt、任务、审计或报告 |
| `REDTEAM_AD_WORKER_IMAGE` | 空 | 专用只读 worker 镜像（推荐，例如 `artex-redteam-worker:0.2.0`）；设置后优先于 `REDTEAM_AD_CONTAINER`，通过一次性 `docker run` 执行，不 `docker cp` |
| `REDTEAM_AD_CONTAINER` | `artex-intranet-offense-test-artex-1`（CLI 默认；bridge 需显式设置） | 旧执行容器/显式回退路径；带 `ldap3`/`impacket`，兼容已有面板容器部署。与 worker 镜像同时配置时镜像优先 |
| `REDTEAM_AD_DOMAIN` | 空 | AD 域名，例如 `example.test`；LDAP 模式可用显式 `domain` 参数覆盖 |
| `REDTEAM_SMB_CREDENTIALS_FILE` | 空 | 操作者本地 JSON 文件：`{"host": {"username": "HOST\\user", "password": "..."}}`；逐主机本地账号，文件不要进仓库 |
| `REDTEAM_SMB_USERNAME` / `REDTEAM_SMB_PASSWORD` | 空 | 未配置逐主机 map 时的单账号回退；最后才回退到 AD 账号 |

## 注册到 ARTEX 并绑定 Agent

### 自动注册（推荐）

ARTEX 必须已启动，且 `redteam-intranet` 技能已进入其技能目录。脚本会登录 ARTEX、创建/更新 MCP、刷新工具缓存，并把 MCP 与技能绑定到 `planner`、`worker`：

```powershell
$env:ARTEX_PASSWORD = "你的ARTEX密码"
pwsh -NoProfile -ExecutionPolicy Bypass -File redteam\bridge\register-mcp.ps1 `
  -ArtexUrl "http://127.0.0.1:8787" `
  -McpUrl "http://127.0.0.1:8791/mcp" `
  -BridgeTokenFile "redteam\bridge\state\bridge-token.txt" `
  -Agents planner,worker
```

脚本不打印密码和 bridge token。若 ARTEX 和 bridge 在同一台 Windows 主机且 ARTEX 为原生实例，启动 ARTEX 前需要 `ARTEX_MCP_ALLOW_LOCAL=1`（允许 MCP 客户端拨号到 loopback）；Docker 面板经 `host.docker.internal`/RFC1918 地址访问时通常不需要该变量。

### 手动注册（UI/API）

UI 中进入 MCP 管理页，新建 HTTP MCP：Name=`redteam-intranet`，URL=`http://<host>:8791/mcp`，Header `Authorization: Bearer <bridge-token>`，Enabled，Timeout 建议 600 秒。保存后刷新工具列表；工具数以 `/health` 的 `tools` 为准（默认 16 个，启用破坏性工具后 18 个）。然后在 Planner 和 Worker 的可见性设置中绑定该 MCP 与 `redteam-intranet` 技能。

## 技能与自主循环

`skills/redteam-intranet/SKILL.md` 的 front matter 含 `mcps: redteam-intranet`，因此绑定技能后会在技能加载时解锁/允许该 MCP 工具；即使直接绑定 MCP，Planner/Worker 也应按技能中的阶段机执行：

`redteam_nmap_scan → redteam_match_assets → redteam_plan_nuclei → redteam_run_nuclei → redteam_get_evidence → 独立验证 → report_finding / 记录事实 → redteam_campaign_sync/status`

桥的 scope 和层级校验发生在服务端；Worker 的独立验证仍受其任务 scope/egress 策略约束。在 `ARTEX_SANDBOX=off` 的原生开发实例中，Bash 在本机运行，独立 socket 复核可用；在 `ARTEX_SANDBOX=required` 的 Docker 任务中，需要为任务批准相应 scope/egress，或仅基于桥返回的证据摘录判断证明强度。

## 已实测的自主闭环（2026-12-29）

用原生 ARTEX（复用已有 DeepSeek profile、`ARTEX_SANDBOX=off` 开发模式）创建任务 #4，目标是让 Worker 自主调用新工具链，而非人工执行 CLI。结果：

- Worker 自主调用 `Skill(redteam-intranet)` → `SearchExtraTools` → 7 个 MCP 工具；实际调用顺序为 `redteam_nmap_scan`（32.1s）→ `redteam_match_assets` → `redteam_plan_nuclei` → `redteam_run_nuclei`（29.5s）→ `redteam_get_evidence` → `redteam_campaign_sync` → `redteam_campaign_status`，全部成功（桥审计日志 7 条）。
- scan_id：`rt-20261229-124726-c6f94c`；run_id：`rt-20261229-124726-c6f94c-run-20261229-124804-928f`。
- Nmap 发现 1 台主机、**23 个开放端口**；VulnKB 匹配 **324 条候选 / 323 个唯一 CVE**（high 300 / medium 24；带 Nuclei 模板 10 条、带 EDB 线索 43 条；未匹配服务线索 15 个）。
- Nuclei 计划 4 个批次、**9 个模板**（`safe-auto` 2 + `needs-approval` 7，`forbidden-auto` 0），4 个批次全部 exit 0，**2 条命中**：`CVE-2015-1419`（medium，仅版本线索）和 `CVE-2011-2523`（critical，vsftpd 后门）；两条证据均为 `observed_unverified`，request/response/raw line SHA-256 已入库。
- Worker 随后在授权主机内独立复核：1524/tcp 未认证 root bind shell（`id` 返回 `uid=0(root)`）；通过 21/tcp 触发 vsftpd 后门后在 6200/tcp 获得 root shell，并回显唯一 token。两条结论以 `report_finding` 记录为 critical findings（`pending`）；`CVE-2015-1419` 未被当作已确认漏洞。
- Campaign 状态：host `nuclei_observed`，23 开放端口、324 候选、2 条证据；Planner 判定 3/3 个目标完成，任务 4 状态 `done`，实际耗时约 284s、21 次工具调用。

对应产物（git 忽略）：`redteam/scans/rt-20261229-124726-c6f94c/`、`redteam/vulnkb/data/rt-20261229-124726-c6f94c-candidates.json`、`redteam/nuclei/runs/rt-20261229-124726-c6f94c-run-20261229-124804-928f/`、`redteam/bridge/state/audit.jsonl`。

## 安全与实现约束

- 所有 HTTP 请求（包括 `/health`）必须带正确 Bearer token；token 至少 24 字符；常量时间比较。
- 启动时写一条 `bridge.start` 审计记录；每次调用写 `result` 记录，写状态工具额外写 `begin` 记录。审计写入失败时，写状态工具在调用前 `policy_denied`/`audit_error` 拒绝执行；只读工具在结果中返回 `audit_ok:false`/`audit_error`，`/health` 返回 `audit_ok`、`last_audit_error`。审计参数按键名脱敏（authorization/cookie/password/token/secret/api_key/credential）。
- `/health` 返回 `bridge_version`、`git_commit`、`nuclei_image`、`vulnkb`（manifest 计数/数据库 SHA-256/导入时间）、`allowed_scopes`、`scope_ports`、`allowed_tiers`、`disruptive_enabled`、`audit_ok`；不会返回 token。
- Nmap 结果 `status` 为 `host_unreachable`/`no_open_ports`/`services_found`；无模板的 Nuclei 计划返回 `skipped_no_templates`；无 run 时 `redteam_get_evidence` 返回 `status:"no_run"` 和空 `evidence`。这些是观测缺口，不是“安全”。
- `redteam_get_evidence` 带 `evidence_id` 时读取 `evidence` 表的通用记录（脱敏摘录、哈希、来源）；`redteam_register_evidence` 只接受已属于 campaign 的 host，拒绝任意路径/命令参数，原始 transcript 不入库。
- `redteam_ad_readonly` 需要 host 已属于 campaign 且在 scope 内；bridge 的 `REDTEAM_AD_*` 配置缺失时返回 `config_error`。它只做只读 LDAP 查询和 SMB 共享/目录列表，不做口令喷洒、Kerberos 票据请求、写入或利用；成功结果会写入 `evidence` 表并返回 `evidence_ref`，输出本身仍标为未验证上下文。
- `redteam_ad_readonly` / `redteam_smb_readonly` 的 worker 后端按 `REDTEAM_AD_WORKER_IMAGE`（优先）→ `REDTEAM_AD_CONTAINER` 选择。镜像后端使用一次性 `docker run --rm -i --read-only --cap-drop ALL --security-opt no-new-privileges`，只经 stdin 传 JSON；`/health` 返回 `ad_worker_mode` 和 `ad_worker_image`，结果/evidence 含 `worker_backend`/`worker_target`。镜像构建见 `redteam/ad/README.md`。
- `redteam_smb_readonly` 使用逐主机凭据映射（优先）→ `REDTEAM_SMB_USERNAME/PASSWORD` → AD 凭据回退；支持工作组本地账号，不连接 admin shares 内容（只列共享/可选指定共享目录），不写文件。`mode=acl` 仅用 `READ_CONTROL` + SMB2 `QUERY_INFO(SECURITY)` 读取共享根目录安全描述符，解析 owner/group/DACL/ACE；单个共享的 `access_denied` 记录在该共享的结果里，不把整个调用误报为远程执行失败；不读取 Server Service 共享级 ACL，不计算有效权限。
- sidecar 只接受 IP/CIDR targets，校验其落在 `REDTEAM_ALLOWED_SCOPES` 内，并限制地址总数；不接受主机名。
- 不暴露任意 `--scripts`、`--nuclei`、`--nmap`、输出目录、Docker 镜像或路径参数；Nuclei plan 生成后和真正执行前都会校验模板层级。
- 状态、扫描输出、JSONL 与审计全部限制在 workspace/固定目录内；`scan_id`/`run_id` 严格正则校验。
- 桥不是替代 ARTEX 的审批/报告系统：Nuclei 命中不会自动升级为 finding/capability，必须由 Agent 证据复核后走平台工具写回。

## 测试

```powershell
$py = 'redteam\.venv\Scripts\python.exe'
& $py -m unittest discover -s redteam\bridge\tests -v
```

桥测试覆盖 MCP initialize/auth/tools/list、工具全链路（fake executor，不启动扫描器）、scope 越界拒绝、路径穿越、额外参数拒绝、计划层级复检；真实 DOM/HTTP 协议与真实目标执行由上面的自主任务验证。

## 已知边界

- sidecar 需操作者主机具备 Nmap 和可用的 Docker/Nuclei 镜像；Docker 面板访问宿主机时注意监听地址、防火墙、`host.docker.internal` 解析和 `ARTEX_MCP_ALLOW_LOCAL`。
- 原生 Windows ARTEX 的最终验证使用旧线已有模型密钥与 DeepSeek profile，`ARTEX_SANDBOX=off` 仅用于当时的一次开发实测；原生启动会显示隔离降级横幅，这是 Windows 平台限制，不是生产部署方式。随后已用 Docker Compose 启动干净的 `ARTEX_SANDBOX=required` 栈（官方 panel `ghcr.io/baarai/artex:0.7.2` + 重建的 `artex-worker-intranet:0.7.2` + `artex-runner-intranet:0.7.2`），从旧库迁移 DeepSeek profile，并通过 `host.docker.internal:8791` 注册桥。该栈 `/api/health` 返回 `isolation.mode=isolated`，`/api/target-gate/posture` 三个未完成任务计数均为 0；任务 #1 自主跑通 MCP 链并判定 2/2 目标完成。
- Docker 任务实测中，Worker 的独立 Bash socket 复核第一次被缺失的 `ghcr.io/baarai/artex-egress-proxy:0.7.2` 镜像阻塞；加载离线包内的 egress-proxy tar 并恢复任务后，Agent 只基于证据摘录完成复核写回，因此该次 Docker 任务的 findings 为 0（不同于原生任务 #4 的 2 条独立验证 findings）。要在 required sandbox 中让 Worker 做独立网络复核，必须先加载 egress-proxy 镜像，并确保任务 scope/egress 允许后由 Agent 重新尝试。
- 随后在同一隔离栈补跑任务 #2（`target_gate=true`、`turbo=false`）：加载 egress-proxy 后，Worker 的沙箱 Bash 通过 `artex-egress-2` 的 SOCKS5 出口成功连接目标，独立确认 1524/tcp 未认证 root shell（`uid=0(root)`）以及 6200/tcp vsftpd 后门（21/tcp `USER anonymous:)` 触发后返回 root/唯一 token），写入 2 条 critical findings（pending）；Planner 判定 3/3 目标完成、任务 `done`。因此“缺镜像”是历史状态，当前 Docker 栈已补齐并验证沙箱网络复核可用。
- 独立验证目前由 Agent 使用平台自带的 Bash/任务工具或证据摘录完成；尚没有新增“桥内只读探针”工具，也尚未把 `report_finding`/`record_capability` 直接封装进桥。
