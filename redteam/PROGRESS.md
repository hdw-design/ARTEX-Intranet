# 实施进度

对应计划：`docs/REDTEAM-FORK-PLAN-20261229.md`（v2，Nuclei-first）

| 里程碑 | 状态 | 说明 |
|---|---|---|
| M0 基线 | ✅ 完成 | Git baseline `739f3bf`，分支 `redteam/nuclei-first` |
| M2-1 Nuclei 模板元数据索引 | ✅ 完成（见 `vulnkb/import_nuclei_templates.py`） | 从 `artex-worker-intranet:0.7.2` 的 `/opt/nuclei-templates` 提取 13,897 个模板，生成 SQLite + 报告 |
| M2-2 NVD CVE/CPE 导入器 | ✅ 完成 | 实际导入 NVD 2.0 feeds 2002–2026：**455,214** 条 CVE、**2,718,624** 条 CPE range（331,538 条 CVE 带 vulnerable CPE） |
| M2-3 ExploitDB CSV 导入器 | ✅ 完成 | 实际导入：CSV 47,182 行 → DB **46,710** 个唯一 EDB 条目、**33,565** 条 CVE↔EDB 映射、28,160 个唯一 CVE |
| M2-4 资产→候选匹配器 | ✅ 完成 | `vulnkb/match_assets.py`；真实 VulnKB 对合成样本 vsftpd 2.3.4 + Samba 3.0.20 得到 67 候选（全部 high），含 CVE-2011-2523、CVE-2007-2447，并附 Nuclei 模板/EDB 线索；写入 `asset_candidate` |
| M1 Nmap Scanner Node | ✅ 完成 | `scan-node/nmap_runner.py` + `nmap_normalize.py`；scope 校验/固定 profile/XML→归一化 JSON；单元测试含真实本机 Nmap 扫描通过 |
| M3 Nuclei 模板选择/执行闭环 | ✅ 完成（CLI/独立运行层） | `plan_nuclei.py` 按候选 CVE 精确选模板并分级，`forbidden-auto` 永不入选；`run_nuclei.py` 默认用本地 Docker 镜像 `artex-worker-intranet:0.7.2`（Nuclei v3.11.1）或 `--nuclei` 原生可执行文件，输出原始 JSONL/命令/stdout/stderr/results.normalized.json，并写入 `nuclei_run`/`nuclei_evidence`（status=`observed_unverified`）；`parse_results.py` 解析 JSONL、保留 request/response hash；`-dut` 禁用未签名模板 |
| M3 实测自测 | ✅ | 本机 Docker Desktop 启临时 HTTP 服务，对 host gateway `DOCKER_HOST_GATEWAY:18080` 跑计划内 `tech-detect` + `http-missing-security-headers`（safe-auto）：exit0，**12 条结果**（tech-detect nginx/python 2条；missing-security-headers 10条），12 条 evidence 全部入库、`has_request=1/has_response=1`、status=`observed_unverified`；原始 JSONL 12 行 |
| M4 Redteam Campaign/Planner（状态层） | ✅ 完成（CLI + skill） | `campaign/campaign.py`：host 状态 discovered→fingerprinted→candidate_found→nuclei_observed，`campaign_host`/`campaign_step`/`campaign_scan`；`run_nuclei.py` 命中后自动同步绑定 campaign；真实 DB 对合成 Metasploitable2 样本：host candidate_found、67候选；新增 `skills/redteam-intranet/SKILL.md` 红队 playbook |
| M4 后续接入 | ✅ M5 已完成（桥接自主循环） | 通过 MCP 工具桥接入 Planner/Worker；Agent 自主调用扫描/匹配/计划/执行/证据/Campaign 工具，并可使用平台自带 `report_finding` 写回。候选/命中不会自动变成 verified/exploited；仍不改 Go TaskMode/前端创建任务界面 |
| M5 自主 MCP 工具桥 | ✅ 完成并实测 | `redteam/bridge/server.py`（Bearer token、scope 强校验、风险层级复核、固定参数、审计）；`start-bridge.ps1` / `register-mcp.ps1`；`skills/redteam-intranet` 加 `mcps: redteam-intranet` 并改为 MCP-first；worker 镜像与 compose seed 加入该技能 |
| M5 端到端验收（任务 #4） | ✅ 完成 | 原生 ARTEX（模型密钥沿用旧开发库、`ARTEX_SANDBOX=off`）中，Worker 自主加载技能并调用 7 个 MCP 工具：Nmap 23 端口；VulnKB 324 候选/323 唯一 CVE；Nuclei 9 模板/4 批全 exit0，2 命中；独立验证 1524 bindshell 与 CVE-2011-2523 vsftpd 后门均为 root；2 条 critical findings 写入；Campaign `nuclei_observed`；Planner 判定 3/3 目标完成，任务 `done`（约 284s，21 工具调用） |

当前本地 VulnKB：`redteam/vulnkb/data/vulnkb.sqlite`（约 1.13 GB，git 忽略）。
报告：`redteam/vulnkb/data/{nuclei_templates, nvd_import, exploitdb_import}_report.json`。
模板源缓存：`C:\AITEST\ARTEX312\redteam-cache\nuclei-templates`；
NVD feeds：`C:\AITEST\ARTEX312\redteam-cache\nvd\`；
ExploitDB CSV：`C:\AITEST\ARTEX312\redteam-cache\exploitdb\files_exploits.csv`。

测试：VulnKB 6 + scan-node 3（含真实本机 Nmap）+ nuclei pipeline 3 + campaign 1 = **13 个 unittest 全部 PASS**。  
M3/M4 新增代码：`redteam/nuclei/plan_nuclei.py`、`run_nuclei.py`、`parse_results.py`；`redteam/campaign/campaign.py`；`skills/redteam-intranet/SKILL.md`；`redteam/examples/self-test-candidates.json`。

### 2026-12-29 20:27 真实靶机 `LAB_TARGET_IP_OLD` 实测与两处修正

- M1 Nmap（service，14 个开放端口）识别 Metasploitable2：21 vsftpd 2.3.4、22 OpenSSH 4.7p1、23 telnetd、
  25 Postfix、53 BIND 9.4.2、80 Apache httpd 2.2.8、111 rpcbind、139/445 Samba 3.X-4.X、1524 root bind shell、
  3306 MySQL 5.0.51a、5432 PostgreSQL 8.3.x、8009 ajp13、8180 Tomcat/Coyote 1.1。
- 修正 A（scope）：Nmap `default` NSE 类含 broadcast 预扫描脚本，第一轮在 Windows 上触发局域网嗅探/探测并最终
  access violation；runner 默认脚本改为 `safe and not broadcast,discovery and not broadcast`，并对 `--host-timeout`
  过短导致“host up 但 Skipping host due host timeout / ports=0”给出诊断（改用轻量脚本 `banner,http-title,http-headers` 成功）。
  历史日志保留在旧靶场扫描目录，不提交 Git。
- 修正 B（误报）：matcher 之前把 Nmap 服务附带的操作系统 CPE（`o:linux:linux_kernel`）用 OpenSSH 的版本去匹配，
  误报 5015 个 Linux CVE；且 Nmap 的版本范围字符串（如 `3.X - 4.X`）被当具体版本。已改为服务只匹配
  `part in ('a','h')`；范围猜测跳过；无界 wildcard CPE 命中降为 medium。重新匹配得到 **295 个候选、295 个唯一 CVE
  （high 275 / medium 20），295 条候选已写入 asset_candidate**；其中 5 个 CVE 有 Nuclei 模板、40 条候选带 EDB 线索。
- M3 Nuclei（Docker 内置 worker v3.11.1）：计划 3 个 batch（5 个模板）全部 exit0，命中 **2 条**：
  `CVE-2011-2523` VSFTPD 2.3.4 Backdoor Command Execution（critical，matched `LAB_TARGET_IP_OLD:6200`，request/response 有）
  和 `CVE-2015-1419` vsftpd <=3.0.2 Access Restriction Bypass（medium，`LAB_TARGET_IP_OLD:21`，request/response 有）；
  CVE-2023-48795、CVE-2016-4975、CVE-2021-40438 未命中。2 条 evidence 入库 status=`observed_unverified`，
  asset_candidate 2 条变 `nuclei_observed`、其余293为 candidate。
- M4 campaign `LAB_TARGET_IP_OLD`：host status=`nuclei_observed`，295候选、2证据。
- 备注：Nmap 关于 1524 的服务名“Metasploitable root shell”是强红队线索，但无 CPE 所以不被 NVD 匹配器列入候选；
  需要后续人工/Nuclei 模板覆盖。Nmap post-scan `creds-summary` 曾报 `8180/http tomcat:tomcat Valid credentials`（仅日志线索，需独立复核）。

### 2026-12-29 20:52 M5 自主闭环实测结果

- 桥启动策略：scope `LAB_TARGET_IP_OLD/32`，allowed tiers `safe-auto,needs-approval`（操作者显式设置）；
  服务端再次强制 scope/层级，模型没有传模板层级、路径或任意命令的能力。
- ARTEX 侧注册 MCP 名称 `redteam-intranet`，自动发现 7 个工具；绑定到 planner 与 worker，Worker
  通过 `Skill(redteam-intranet)` 加载 playbook 后由 `SearchExtraTools/ExecuteExtraTool` 调用 MCP。
- 任务 #4 的 7 次 MCP 调用全部成功（桥审计）：nmap 32.1s → match 0.8s → plan 0.1s → run 29.5s →
  evidence 0.006s → campaign_sync 0.12s → campaign_status 0.10s；没有跳过/回退到手工 CLI 链。
- `scan_id=rt-20261229-124726-c6f94c`，`run_id=rt-20261229-124726-c6f94c-run-20261229-124804-928f`。
  Nmap top-1000 service 扫描：23 开放端口（含 1524、2121 ProFTPD 1.3.1、6667 UnrealIRCd 等）。
  VulnKB：324 候选 / 323 唯一 CVE，high 300 / medium 24；带 Nuclei 模板 10、带 EDB 线索 43；
  未匹配服务 15 个。Nuclei 计划 4 批 9 模板（safe-auto 2 + needs-approval 7），全部 exit 0：
  命中 CVE-2015-1419（medium）与 CVE-2011-2523（critical）；均以 `observed_unverified` 入库，
  request/response/raw line SHA-256 留存。详见 `redteam/bridge/README.md`。
- Worker 自主做独立复核（在授权主机内用 Python socket，非模板替代）：1524 未认证 root bind shell
  返回 `uid=0(root)`；通过 21 的 FTP 触发后 6200 得到 root shell 并回显唯一 token。随后把二者写成
  2 条 critical findings（平台状态 pending）；CVE-2015-1419 只列为未验证版本线索。
- Planner 将 3 个目标全部判 met，任务 4 状态 `done`；assets、facts、findings 均写回 ARTEX。
  这次验证使用旧原生 ARTEX 已有模型配置，`ARTEX_SANDBOX=off` 便于 Worker 直接 socket 复核。

新增测试：`redteam/bridge/tests/test_bridge.py` 6 个测试（MCP 初始化/鉴权/工具列表、完整 fake 工具链、
scope 拒绝、路径穿越、额外参数拒绝、计划层级复检）。全部 unittest：VulnKB 6 + scan-node 3 +
nuclei 3 + campaign 1 + bridge 6 = **19 个全部 PASS**。

### 2026-12-29 21:31 Docker required-sandbox 回归与告警清理

- 原生 Windows 实例的红色“Agent 隔离已降级”来自 `ARTEX_ALLOW_UNISOLATED=1`/`ARTEX_SANDBOX=off` 开发启动，不是 MCP 桥；黄色横幅来自旧库遗留未完成任务。原生 Windows 无法提供 Linux `-exec-uid` 隔离，不应作为最终部署方式。
- 加载离线 `artex-panel-0.7.2.tar`，重建 `artex-worker-intranet:0.7.2`（含新技能），用 `docker compose -p artex-intranet-offense -f docker-compose.ghcr.yml -f docker-compose.desktop.yml -f docker-compose.intranet-offense.yml up -d --no-build` 启动干净栈；runner 与 panel 成功连接。`/api/health`：`isolation.mode=isolated`；`/api/target-gate/posture`：`ungated_unfinished_tasks=0, explicit_opt_out_tasks=0, turbo_unfinished_tasks=0`。
- 新建 Docker 栈管理员并用旧库 `secret.key` 在内存中解密、迁移 DeepSeek profile 到新库；`api_key_hint=…0dd5` 保持一致，未输出明文。重新注册 MCP（`http://host.docker.internal:8791/mcp`，bridge 监听 `0.0.0.0`）并绑定 planner/worker 与新技能，7 个工具发现成功。
- 新建任务 #1（`target_gate=true`、`turbo=false`、`seed_first_intent=true`），Worker 自主加载技能并通过 bridge 完成 nmap/match/plan/run/evidence/campaign（scan_id `rt-20261229-132823-537467`，run_id `rt-20261229-132823-537467-run-20261229-132900-4e5d`，23 端口、324 候选、4 批 9 模板、2 条 observed_unverified 命中）。首次 Worker socket 复核因缺少 `ghcr.io/baarai/artex-egress-proxy:0.7.2` 暂停；加载离线 egress-proxy tar 并 resume 后，Agent 完成闭环写回，Planner 判定 2/2 目标完成、任务 `done`。该次未重试独立 socket 复核，findings=0；完整隔离验证需提前加载 egress-proxy，并让 Worker 重试复核。
- 补跑隔离任务 #2（`隔离沙箱独立复核 1524 与 6200`，`target_gate=true`、`turbo=false`）：Worker 的 Bash 沙箱可用，经 `artex-egress-2:1080` SOCKS5 出口独立复核，1524/tcp 返回 `uid=0(root)` 与 root token；6200/tcp 触发前被拒，21/tcp banner 为 `220 (vsFTPd 2.3.4)`，发送 `USER anonymous:)`/`PASS x` 触发后 6200 返回 root token 与 `/etc/passwd`。写入 2 条 critical findings（finding 1/2，pending），Planner 判定 3/3 目标完成，任务 `done`。这确认“缺 egress-proxy 镜像”已解决，required-sandbox 的独立网络复核可用。

### 2026-12-29 22:26 授权可用性（DoS）测试

- 操作者明确指定 `LAB_WEB_IP_OLD`（Kali，80/tcp Apache httpd 2.4.69）并要求用 ARTEX 打到暂时无法访问。
  `skills/redteam-intranet/SKILL.md` 增加“Explicitly authorized lab availability/disruption tests”条款（仅限操作者明确授权、已限定的隔离靶场目标；
  允许有界、可恢复的应用层资源耗尽测试；禁止 wiper/持久化破坏/波及无关主机）；bridge scope 增加 `LAB_WEB_IP_OLD/32`。
- Docker 隔离栈任务 #3（`target_gate=true`、`turbo=false`、scope 仅 `LAB_WEB_IP_OLD`）由 Worker 自主编写 `dos_test2.py`，经 `artex-egress-3` 的 SOCKS5 出口
  对 80/tcp 执行 90 秒 Slowloris 慢请求头+慢 POST（480 条连接）。基线约 4.8ms；攻击期间新访问约 44–48 秒不可用（独立 curl 6 秒超时），
  停止加压后恢复正常（finding 记录 0.01s 恢复；任务后复查 HTTP 200）。写入 1 条 medium finding（finding 3，pending），
  Planner 判定 3/3 目标完成，任务 `done`。结论：ARTEX 能自主完成有界可用性打击；这是临时 DoS，不是永久停机或 RCE。

### 2026-12-29 23:15 M6 第一版：结构化能力目录与缺口申请

- 新增 `redteam/capabilities/catalog.json`：9 个 `available` 能力（Nmap、VulnKB、Nuclei plan/run、
  evidence、campaign sync/status、L2 isolate/restore）与 7 个 `missing` 能力（字典爆破、AD LDAP/Kerberos、
  口令喷洒、SMB 横向、代理隧道、ATT&CK 报告映射等），每个条目带用途、协议、风险层级、依赖与建议工具。
- bridge 新增 MCP 工具 `redteam_capabilities`（按 query/category/status 过滤）与
  `redteam_request_capability`（校验 capability id/目标 scope/理由，写入 `capabilities/state/requests.jsonl`）。
  缺失能力返回 `operator_action_required`；可用能力返回对应桥工具。**桥不会因模型请求下载/安装代码**，
  后续由受控同步器按 allowlist、hash/签名与 staging 流程补齐。
- 测试：bridge 8 个 unittest（新增 capability 目录/缺口请求/scope 拒绝用例）全部通过；
  skill 已加入“先查能力目录、缺能力提交请求”的规则。
- 实测任务 #5（同隔离栈）：Worker 自主加载技能，调用 `redteam_capabilities` 得到 `ad.kerberos_enum=missing`，
  再调用 `redteam_request_capability` 提交目标 `LAB_TARGET_IP_OLD_2` 的缺口请求，返回
  `operator_action_required`（request_id `capreq-20261229-150553-a3a4d2`）；任务 1/1 目标完成，未下载/安装任何东西。

### 2026-12-29 23:35 M6 第二阶段：受控能力供应链骨架

- 新增 `redteam/capabilities/sync_capabilities.py`：操作者 CLI；只允许 `artifacts.json` 清单内的 artifact，
  支持 `url`(仅 HTTPS) 与 `file` 源，强制 SHA-256，校验后安全解包 zip/tar.gz/single file（拒绝路径穿越、
  符号链接、设备文件，限制大小），安装到版本化 `capabilities/installed/<id>/<version>/`，写入 active/history
  状态并支持 rollback。`plan` 将 `requests.jsonl` 里的能力请求映射到所需 artifacts。
- 新增 `artifacts.example.json` + `fixtures/demo-artifact.txt`（本地 demo-pack 烟雾测试；真实清单由操作者填
  allowlist URL/版本/SHA-256）；`capabilities/state/`、`capabilities/installed/`、`capabilities/artifacts.json`
  均被 git 忽略。
- 测试：新增 `capabilities/tests/test_sync_capabilities.py` 4 个用例（安装/校验/升级 rollback、校验和不匹配拒绝、
  zip 路径穿越拒绝、能力请求→artifact 计划映射）全部通过；全量 25 个 unittest PASS。demo-pack 已完成
  `list/status/plan/fetch --dry-run/fetch` 实测（本地 fixture，SHA-256 校验通过并安装到版本化目录）。
  桥 Tools 仍为 11 个；同步器不暴露给模型，
  保持“AI 申请能力，操作者控制供应链”的边界。

### 2026-12-29 23:55 M7 能力账本与攻击链提示

- 新增 `redteam/chain/attack_chain.py`、`attack_rules.json`：`host_capability` 表存
  campaign/host/verb/object/evidence_ref/status/note；只有 `verified` 且 evidence_ref 非空的
  能力参与 `unlocked_chains` 计算，`claimed` 仅展示。6 条可操作者编辑的确定性规则覆盖
  shell→pivot/credential、valid_credentials→SMB lateral、http_endpoint→content discovery、
  domain_network_access→AD Kerberos、execute_command→privilege escalation。
- 桥新增 `redteam_record_capability`（强制 evidence_ref、host 必须属于 campaign）与
  `redteam_attack_state`；工具总数 13。规则提示不创建 finding、不授予能力、不扩大 scope。
- 测试：新增 `chain/tests/test_attack_chain.py` 2 个用例 + bridge 新增链路用例；全量
  **28 个 unittest PASS**。skill 已加入“先 record capability 再读 attack_state/unlocked_chains”的规则。

### 2026-12-31 P0-1 能力账本与证据引用

- Agent 路径只能写 `claimed`：`attack_chain.record_capability()` 默认 `claimed` 且拒绝
  `status=verified`；MCP `redteam_record_capability` 只接受 `claimed`，传入 `verified` 返回
  `invalid_argument`。`host_capability.status` 新库默认 `claimed`。
- 结构化证据引用：`nuclei:<run_id>:<batch_id>:<line_number>` 校验
  `nuclei_evidence`/`nuclei_run` 的 scan_id、host 和哈希；`evidence:<evidence_id>` 校验 bridge
  `evidence` 表；自由文本/不存在的证据/跨 host/跨 scan 证据一律拒绝。新增最小 `evidence` 表
  作为 P1-2 的基础。
- 操作者确认入口：`redteam/chain/confirm_capability.py`（支持 preview / `--confirm`），并新增
  `host_capability` 字段 `verified_by`、`verified_at`、`evidence_kind`、`evidence_id`、
  `evidence_sha256`。只有操作者确认（`verified_at` 与证据哈希齐全）的能力才参与
  `unlocked_chains`；操作者可用 `finding:<id>` + 64 位十六进制 transcript 哈希做显式确认。
- 兼容迁移：打开旧库时幂等补齐新列，并把没有 `verified_at` 的旧 `verified` 记录降为 `claimed`
  （现有 `uid0_shell` 记录会降级，需操作者重新确认）。`redteam_get_evidence` 现在在每个
  Nuclei evidence 上回显 `evidence_id` / `evidence_ref`。
- 测试：chain 7 个（含迁移幂等、nuclei evidence、跨 host、CLI 确认）、bridge 9 个；redteam
  全量 **33 个 unittest PASS**。

### 2026-12-31 P0-2 至 P0-6 可信基线与预检

- **P0-2 审计**：`_audit()` 不再吞 `OSError`；写状态工具调用前写 `begin` 审计，写失败直接
  `audit_error` 拒绝执行；只读工具返回 `audit_ok:false`/`audit_error`；`/health` 暴露
  `audit_ok`/`last_audit_error`；启动写 `bridge.start`；审计参数按键名脱敏
  （authorization/cookie/password/token/secret/api_key/credential）。
- **P0-3 语义**：Nmap 结果新增 `status`（`host_unreachable`/`no_open_ports`/`services_found`）；
  Nuclei 无模板返回 `ok:true,status:"skipped_no_templates",run_id:null`；无 run 的
  `redteam_get_evidence` 返回 `status:"no_run",evidence:[]`；Campaign 新增 `unreachable` 状态、
  `coverage_gaps`（`no_eligible_templates`/`no_nuclei_hits`）及幂等 step 记录；bridge
  `campaign_sync` 把 plan/targets 传给 campaign CLI。
- **P0-4 默认安全**：新增 `REDTEAM_ALLOW_DISRUPTIVE`（默认 0）；默认隐藏并拒绝 L2
  isolate/restore（`policy_denied`）；`start-bridge.ps1` 新增 `-ExposeToDocker`（未显式给该
  开关时拒绝非 loopback 绑定）和 `-AllowDisruptive`，token 文件 ACL 限当前用户，
  `/health` 暴露 `disruptive_enabled`/`allowed_scopes`。
- **P0-5 版本/数据快照**：`/health` 新增 `bridge_version`、`git_commit`、`nuclei_image`、
  `vulnkb`（manifest 计数/DB SHA-256/导入时间/sources）；Nmap/plan/run/campaign 结果带
  compact `versions`；新增 `redteam/vulnkb/build_manifest.py` 并在三个导入脚本收尾自动重建；
  manifest 已对真实 1.1GB DB 生成（cve 455214、cpe_ranges 2718624、edb 46710、
  nuclei_templates 13897，db_sha256 `85931c90e286...`）。
- **P0-6 预检/卫生**：新增 `redteam/preflight.py`（venv/PyYAML、Docker、worker 镜像、Nmap、
  VulnKB/manifest、token、bridge health、面板 `/api/health`，失败项带修复命令）；根
  `.gitignore` 增加 `.env.itest`；README 补充打包排除清单。
- 实测：`preflight.py` 10 项 PASS；bridge 重启后默认工具 11 个、
  `disruptive_enabled=false`、`audit_ok=true`、manifest 存在；当前真实库旧
  `uid0_shell` 已由操作者（2026-12-31T01:58:37Z，Administrator）用
  `finding:11:231a4d45...` 复核确认：`verified_capabilities=1`、`claimed=0`，
  解锁 `post.pivot.from-shell` 与 `credential.access.from-shell`。
- 测试：redteam 全量 **42 个 unittest PASS**（bridge 16、campaign 3、capabilities 4、
  chain 7、nuclei 3、scan-node 3、vulnkb 6）。

### 2026-12-31 P1-1/P1-2 Engagement 与通用证据登记

- **P1-1**：新增 `redteam/engagement/start_engagement.py` 与 `start-engagement.ps1`：
  `init` 生成 `redteam/engagements/<id>/engagement.json`（scope/tiers/targets/operator/
  allow_disruptive/expose_to_docker；不含密码/token）；`start` 先跑 preflight，再用
  engagement 的 scope/tiers/破坏性开关启动 bridge；若已有 bridge 策略不一致则拒绝并提示先停，
  一致则复用；`status` 返回策略比对结果。`engagements/` 已加入 `redteam/.gitignore`。
- 当前已为隔离实验室创建 `eng-lab-20261231`：scope `KALI_IP/WIN_IP/MSF2_IP`、tiers
  `safe-auto,needs-approval`、`allow_disruptive=false`、`expose_to_docker=true`；
  `start-engagement.ps1` 实测 preflight 10/10 PASS 后 `action:"reuse"`（bridge 策略匹配，工具数 12）。
- **P1-2**：新增 `redteam/evidence/evidence_registry.py`；MCP 新增
  `redteam_register_evidence`（仅 host 属于 campaign 时允许；transcript 文本或 base64；
  上限 64KiB；服务端计算并校验 SHA-256；敏感字段脱敏后只存有界摘录，不落原始 transcript）；
  `evidence` 表记录 kind/protocol/port/tool/summary/hash/excerpt/source/redacted。
  `redteam_get_evidence` 新增 `evidence_id` 读取路径；`redteam_record_capability` 可直接使用
  `evidence:<evidence_id>`，仍为 claimed，需操作者确认才 verified。
- 测试：新增 `evidence` 3 个、`engagement` 3 个、bridge 新增通用证据闭环测试；redteam 全量
  **49 个 unittest PASS**（bridge 17、campaign 3、capabilities 4、chain 7、engagement 3、
  evidence 3、nuclei 3、scan-node 3、vulnkb 6）。

### 2026-12-31 P1-3 至 P1-5 报告、验收与手册

- **P1-3**：新增 `redteam/report/build_engagement_report.py`。读取 engagement、bridge
  SQLite（campaign/host/step、nuclei_run/evidence、capability、evidence）和 scan/candidate/
  plan/run 文件；可选平台 Finding API（`ARTEX_API_TOKEN` 或 `ARTEX_USERNAME`/`ARTEX_PASSWORD`，
  或 `--findings-json`）。输出 `engagement-report.md/json` 与 `evidence-index.json`；所有
  计数由脚本计算。已为 `eng-lab-20261231` 生成真实报告：`MSF2_IP` 23 端口/324 候选/4 批 9 模板/
  2 命中，`KALI_IP` 1 端口/11 候选/0 批并 `no_eligible_templates`，`WIN_IP` `host_unreachable`，
  平台 Findings 2 条 critical pending，能力账本 verified=1、unlocked_chains=2。
- **P1-4 v1**：新增 `redteam/acceptance/run_acceptance.py`、`lab-expectations.json`；运行
  `--run-component` 会跑全部测试套件，并对报告数据核对 R01/R02/R03/R05/R09；R04/R06/R07
  由组件测试覆盖；R08（故障重试/并发）与 R10（两轮一致性）输出 pending+manual 步骤。
  实测汇总：**8 pass / 0 fail / 2 pending**；组件测试 10/10 套件通过（50 个 unittest）。
- **P1-5**：新增 `redteam/ENGAGEMENTS.md` 运行手册（预检→engagement init/start→任务→
  Agent 证据/能力→确认→报告→验收→故障排查→打包排除）；README/skill 已补充新入口与默认安全边界。

### 2026-12-31 P1 真实两轮复跑（环境异常，未通过预期）

- 新增 `redteam/acceptance/live_two_rounds.py`，对 `MSF2_IP/KALI_IP/WIN_IP` 顺序跑两轮
  Nmap→match→plan→Nuclei→campaign（`MSF2_IP` 若有批次/命中则记录 Nuclei 证据哈希）。
- 最新观测（两轮相同）：`MSF2_IP`、`KALI_IP` 都返回 `host_unreachable`、0 端口/0 候选；
  `WIN_IP` 返回 `services_found`，仅 `135/tcp msrpc`，0 候选、0 命中。结果与旧基线
  （`MSF2_IP` 23 端口/324 候选/4 批 9 模板/2 命中；`KALI_IP` 1 端口/11 候选；
  `WIN_IP` 不可达）不一致，不能算 R01–R03/R10 通过。
- 结果文件：`redteam/engagements/eng-lab-20261231/acceptance/live-two-rounds-20261231-021254.json`；
  两轮彼此一致，但 `comparison.consistent=false`（脚本已要求同时满足预期值，不再只看两轮相同）。
- 需要先确认 VMware 虚拟机是否启动、VMnet8 网络和 Windows 防火墙；历史报告验收结果
  （8 pass / 0 fail / 2 pending）仍对应旧存量扫描，不代表当前实时状态。
- 操作者恢复靶机后：`MSF2_IP` 已恢复 23 个端口；`WIN_IP` 开放 135/139/445（SMB share 可用），
  旧 R03 `host_unreachable` 不再适用；`lab-expectations.json` 的 R03 已改为
  `WIN_IP` `services_found`/3 端口/0 候选的正例基线。`KALI_IP` Kali 可 ping 但无 22/80/443，
  R02 仍等待 Kali 启动 80 端口 Web 服务。
- 操作者启动 Kali 的 Apache 后，重新执行两轮真实 R01–R03（`
  live-two-rounds-20261231-024643.json`）：两轮均满足新基线，`MSF2_IP` 23 端口/324 候选/
  4 批 9 模板/2 命中；`KALI_IP` 1 端口/11 候选/0 批/`no_eligible_templates`；`WIN_IP` 3 端口
  （135/139/445）/0 候选/`no_eligible_templates`；`comparison.consistent=true`，R01/R02/R03
  以及 R10 自动判定通过。最终报告改为 round2 + DC 扫描，旧报告保留在
  `report-historical-20261231-0204`；第一轮报告在 `report-round1`。
- 更新验收脚本后实测 **9 pass / 0 fail / 1 pending**（仅 R08 故障/并发待人工执行），
  组件测试 10/10 套件通过（50 个 unittest）；验收结果见
  `acceptance-20261231-024748.json/md`。

### 2026-12-31 P2 第一步：AD 只读框架

- 新增 `redteam/ad/ad_readonly.py`（在带 `ldap3`/`impacket` 的面板容器内运行）与
  `redteam/ad/run_ad_readonly.py`（宿主机 CLI）：宿主机从 `REDTEAM_AD_USERNAME`/
  `REDTEAM_AD_PASSWORD` 读取凭据，经 stdin 传 JSON 请求，不写入工作区/报告/审计；
  支持 `overview`、`users`、`groups`、`smb-shares`（可选共享目录只读列表）、`all`。
- 实测 `overview`：7 个用户、48 个组；无普通用户 SPN、无关闭预认证账号；Domain/Enterprise/
  Schema Admins 均仅 Administrator，Administrators 3 个成员，RDP/Remote Management Users 为空。
- 实测 `smb-shares`（`WIN_IP`，`测试` 共享）：列出 `ADMIN$`/`C$`/`IPC$`/`测试` 及
  123.txt/345.rtf；JSON 输出正确（控制台中文显示受 Windows 编码影响，文件内容为 UTF-8）。
- 已封装为 bridge MCP 工具 `redteam_ad_readonly`（默认工具数 13）：要求 host 属于 campaign
  且在 scope 内，凭据只从 bridge 进程的 `REDTEAM_AD_USERNAME/PASSWORD/CONTAINER/DOMAIN`
  读取；成功结果自动写入 `evidence` 表并返回 `evidence_ref`，审计日志不含密码。
  实测 MCP：DC overview 7 用户/48 组/0 普通用户 SPN/0 关闭预认证，`WIN_IP` SMB 共享与
  `123.txt`/`345.rtf` 列表成功；两条结果均返回 evidence_ref，密码未出现在输出/审计/evidence
  中；health 显示 `ad_readonly_enabled=true`、`tools=13`。
- 下一步：补 Kerberos 只读线索（不做 TGS 请求）与 WinRM/RDP/MSSQL 服务发现；当前 AD 工具
  仍依赖带 ldap3/impacket 的面板容器，后续替换为专用 AD worker 镜像。
- 回归：bridge 18 个用例通过（含 AD 工具 scope/配置/evidence/审计脱敏），redteam 全量
  **51 个 unittest PASS**。
- 新增 `kerberos-clues` 模式（CLI + MCP）：只读 LDAP 属性，列出带 SPN 的机器/ krbtgt 账户与
  关闭预认证账户；不发 TGS/AS-REQ、不做 Kerberoasting/AS-REP 请求。实测当前域：
  普通用户 SPN 为空、关闭预认证为空，仅机器账户 `LABDC$`/`WIN_HOSTNAME$` 与 `krbtgt` 有 SPN；
  MCP 返回 evidence_ref `evidence:ev-20261231-031204-1bbff2`。
- 新增 `redteam_windows_services` MCP 工具（脚本 `scan-node/windows_services.py`）：从已有
  Nmap normalized 结果固定映射 WinRM 5985/5986、RDP 3389、MSSQL 1433、SMB/LDAP/Kerberos
  等暴露；不新增探测、不需要凭据，域/工作组通用；输出是暴露清单，不是 Finding。
- 实测 bridge（`tools=14`）：DC `DC_IP` 暴露 dns/kerberos/rpc/netbios/ldap/smb/kpasswd/ldaps/
  global-catalog/global-catalog-tls/winrm-http；`WIN_IP` 暴露 netbios/rpc/smb。`redteam_windows_services`
  返回 `status=exposures_found` 且不改变 Nmap 数据；bridge 19 个用例、scan-node 4 个用例通过，
  redteam 全量 **53 个 unittest PASS**。
- 新增通用 `redteam_smb_readonly`（默认工具数 15）：逐主机凭据文件
  `REDTEAM_SMB_CREDENTIALS_FILE` 优先，其次 `REDTEAM_SMB_USERNAME/PASSWORD`，最后回退 AD
  账号；支持 `HOST\user`/`.\user` 等工作组本地账号格式，只读共享/目录列表并自动登记 evidence。
  bridge 的配置 repr 已对 token/密码/凭据映射设置 `repr=False`，避免日志/调试输出泄露。
- 修复纯 SMB 请求在 worker 端被无条件要求 AD 域名的问题（仅 LDAP 模式要求 domain/base_dn）。
  实测 `redteam_smb_readonly` 对 DC `DC_IP` 成功：`credential_source=ad-fallback`，共享
  `ADMIN$`/`C$`/`IPC$`/`NETLOGON`/`SYSVOL`，返回 evidence_ref
  `evidence:ev-20261231-032603-a54003`；`WIN_IP` 当前 445 超时（此前可访问，需确认 VM/防火墙状态）。
  测试：bridge 21 个、scan-node 4 个通过，redteam 全量 **55 个 unittest PASS**。
- `redteam_smb_readonly` 新增 `mode=samr`（CLI/worker 的 `samr-enum`）：经 impacket SAMR 只读
  枚举本地/域 SAM 的用户与组；无写入、无改密。实测 MCP 对 DC `DC_IP` 返回 `LABDOMAIN` 5 个用户、
  15 个组，`Builtin` 空；evidence_ref `evidence:ev-20261231-032958-76ce50`，输出不含密码。
  `WIN_IP` 当前 445 仍不可达，工作组本地 SAM 的最终验证待其恢复。
- 新增 `redteam_smb_security`（默认工具数 16）：固定 Nmap NSE `smb2-security-mode,smb2-capabilities`
  探测 445/tcp，返回 `signing=required/not_required/unknown`、脚本输出与 evidence_ref；不登录、
  不用凭据。`windows_services.analyze_smb_security` 已有单测覆盖两种签名输出。
- SMB 签名实测：DC `DC_IP` 返回 `signing=required`（SMB 3.1.1，Message signing enabled and
  required），evidence_ref `evidence:ev-20261231-033639-5f8984`；修复了 Nmap 把 SMB2 脚本放在
  `host_scripts` 而解析器只看 port scripts 的问题，以及结果列表/循环变量同名导致的死循环。
  当前 bridge `tools=16`；bridge 22 个、scan-node 5 个用例通过，redteam 全量 57 个 unittest PASS。

### 2026-12-31 域控制器发现（只读）

- 操作者确认域控制器地址 `DC_IP`（Windows 10.0.17763）。已加入 engagement
  `eng-lab-20261231` 的 scope/targets，并重启 bridge（当前 scope 4 个：`DC_IP/KALI_IP/WIN_IP/MSF2_IP`）。
- 通过对 `DC_IP` 的 Nmap service 扫描（scan `rt-20261231-021840-5771e4`，只读）发现 11 个开放
  端口：53/DNS、88/Kerberos、135/RPC、139/NetBIOS、389/LDAP、445/SMB、464/kpasswd、
  636/LDAPS、3268/GC、3269/GC TLS、5985/WinRM；VulnKB 对这批服务 0 候选、0 个 Nuclei 模板。
- 在面板容器内用 ldap3 做匿名 RootDSE 查询（未提供凭据、未枚举用户/组、未修改对象）：域名
  `example.test`，DC FQDN `dc.example.test`，defaultNamingContext `DC=localadmin,DC=com`，域/林功能级别 7。
- 已把该 scan 同步为 campaign（host `DC_IP`，fingerprinted，11 个开放端口，
  coverage_gap `no_eligible_templates`），并重新生成包含 DC 的 engagement 报告。
- 修复 `start_engagement.py` 的后台启动：Windows 下 `DETACHED_PROCESS` 会让
  `powershell.exe` 立即退出，改为仅 `CREATE_NEW_PROCESS_GROUP`；用临时 engagement/8792
  实测 `action:"started"`、health 正常，随后清理测试实例。主 engagement 四 scope 下
  `start-engagement.ps1` 实测 `action:"reuse"`。
- 只读 AD 基线（无凭据）：DNS SRV 指向 `dc.example.test`（LDAP 389、Kerberos 88）；SMB
  2.0.2–3.1.1，SMB signing enabled and required；LDAP RootDSE 可见 domain/forest/DC
  functionality=7、命名上下文 `DC=localadmin,DC=com`、主机名 `localadmin`；匿名绑定可成立，但匿名搜索
  `DC=localadmin,DC=com` 域对象被拒（operationsError，要求成功 bind），未做用户/组/共享枚举；
  无凭据下未进行 Kerberos 票据请求、口令尝试或对象修改。
- 使用操作者提供的实验室测试账号 `test@example.test`（密码不写入本文件/报告）完成只读绑定：
  账号 UAC=66048（NORMAL_ACCOUNT + DONT_EXPIRE_PASSWORD），无 SPN、无 `dontRequirePreAuth`、
  不在任何特权组（`memberOf` 为空，仅主组 Domain Users）；域内 7 个用户、48 个组。
  Domain Admins/Enterprise Admins/Schema Admins 仅含 Administrator；Remote Desktop Users /
  Remote Management Users 为空。域密码策略：`minPwdLength=7`、`pwdHistoryLength=24`、
  `lockoutThreshold=0`、`ms-DS-MachineAccountQuota=10`。SMB 共享为标准
  `ADMIN$`/`C$`/`IPC$`/`NETLOGON`/`SYSVOL`，无额外共享；未进行口令喷洒、票据请求或对象修改。
- `WIN_IP` 已启用 SMB 445；`test@example.test` 可登录并列出共享 `ADMIN$`、`C$`、`IPC$`、`测试`，
  但访问用户共享 `测试` 返回 `STATUS_ACCESS_DENIED`，需要同时给 `localadmin\test` 共享权限和
  NTFS 读取权限后再做共享内容枚举。
- 操作者给共享授予 Everyone 后，`test@example.test` 已可列出 `WIN_IP` 的 `测试` 共享，但目录为空
  （仅 `.`/`..`）；SMB 2.0.2–3.1.1，**signing enabled but not required**（DC 为 required）。
- 操作者放入测试文件后，`test@example.test` 通过 SMB 只读读取成功：`123.txt` 为 0 字节，
  `345.rtf` 为 7 字节（`{\\rtf1}`，sha256 `0d6afb7e...`）；共享读取链路已闭合。

### 2026-12-31 P2 执行计划与共享根目录 ACL

- 新增 `docs/REDTEAM-P2-EXECUTION-PLAN-20261231.md`，把 P2-1 至 P2-10 的完成状态、
  剩余项、边界和验收写成执行清单，并同步更新 `REDTEAM-IMPLEMENTATION-ROADMAP-20261230.md`
  阶段 2（旧的“AD 实验域尚未搭建”描述已改为当前 `example.test` 基线）。
- `redteam_smb_readonly` 新增 `mode=acl`（worker/CLI 模式 `smb-acl`）：用 SMB2
  `QUERY_INFO(SECURITY)` 只读共享根目录 owner/group/DACL，解析安全描述符头、SID、ACE 类型/标志、
  原始 access mask、权限位标签和常见 well-known SID 标签；只请求 `READ_CONTROL`，不写 ACL、
  不改属主、不做权限变更。`limit` 同时限制检查的共享数和每个 DACL 的 ACE 输出。
- 实测（CLI + MCP）：
  - DC `DC_IP` `NETLOGON`：owner `BUILTIN\Administrators`、group `LOCAL SYSTEM`、DACL 9 条 ACE；
    evidence_ref `evidence:ev-20261231-034055-a079ac`。
  - DC `DC_IP` 全部共享：`IPC$`/`NETLOGON`/`SYSVOL` 可读，`ADMIN$`/`C$` 返回 `access_denied`，
    结果 `checked=5/observed=3/denied=2`；evidence_ref `evidence:ev-20261231-034058-16b405`。
  - `WIN_IP` 的 `测试` 共享：445 复测时已恢复，读到 4 条 ACE（含 `Everyone`、mask `0x001F01FF`）；
    evidence_ref `evidence:ev-20261231-034107-707526`。该结果 scope 为
    `ntfs_share_root_security_descriptor`，**不是共享级 ACL，也不是有效权限结论**。
  - `WIN_IP` 用域账号执行 `mode=samr` 返回 `rpc_s_access_denied`；SAMR/ACL 不互相替代，
    工作组本地 SAM 仍需本地管理员凭据后复测。
- 测试：新增 AD 安全描述符解析 5 个用例，bridge 新增 ACL 模式 1 个用例；当前全部
  **63 个 unittest PASS**（ad 5、bridge 23、campaign 3、capabilities 4、chain 7、engagement 3、
  evidence 3、nuclei 3、report 1、scan-node 5、vulnkb 6）。
- bridge 当前 `tools=16`、`ad_readonly_enabled=true`、`smb_readonly_enabled=true`、
  `audit_ok=true`；下一步按 P2 清单做专用 worker 镜像，再做工作组本地 SAM 凭据/SMB 差异实测。

### 2026-12-31 P2-8 专用 AD/SMB worker 镜像（第一版）

- 新增 `redteam/ad/Dockerfile.worker`、`redteam/ad/.dockerignore`、`redteam/ad/build-worker.ps1`。
  基于本地已加固的 `artex-worker-intranet:0.7.2`（Debian 12、Python 3.11.2），
  apt 固定 `python3-ldap3=2.9.1-2`、`python3-impacket=0.10.0-4`，把
  `/opt/redteam/ad_readonly.py` 内置镜像，运行用户 UID 10001。
- 已构建 `artex-redteam-worker:0.1.0`（构建输出 worker manifest ID
  `sha256:c84265d1de5666a6852dd2a3966e7c4076f58de66d1706e9d1d86445ebbb87dc`，
  base image ID `sha256:79a407733fb3b3e7b363403d7738514165f76385b59cc60b74c199f93859df86`）。
  当前基础镜像不是最小 Python slim，registry digest 固定因拉取网络受阻留待后续；
  未把登记凭据写入镜像/环境/命令行。
- 宿主机 runner 新增 image 路径：`docker run --rm -i --read-only --cap-drop ALL
  --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,size=16m <image>`，
  只通过 stdin 发送 JSON；`REDTEAM_AD_WORKER_IMAGE` 优先于 `REDTEAM_AD_CONTAINER`，
  旧面板容器路径保留为回退。`/health` 返回 `ad_worker_mode=image`、
  `ad_worker_image=artex-redteam-worker:0.1.0`；工具输出/evidence 记录 `worker_backend`。
- 影子实测（均为 image 后端）：
  - `overview`：7 用户、48 组；MCP evidence_ref `evidence:ev-20261231-035204-b3e7d2`。
  - `WIN_IP` `测试` 共享 ACL：4 条 ACE；evidence_ref `evidence:ev-20261231-035205-381f46`。
  - DC SAMR：`LABDOMAIN` 5 用户/15 组；evidence_ref `evidence:ev-20261231-035209-fe5d1c`。
  - `WIN_IP` 共享列表：`ADMIN$`/`C$`/`IPC$`/`测试`；evidence_ref `evidence:ev-20261231-035209-8f4c67`。
- 回归：ad 7 个、bridge 24 个；全量 11 个套件 **66 个 unittest PASS**。
  当前 bridge 运行 job 使用 image 后端、tools=16、audit_ok=true。

### 2026-12-31 上游 v0.7.3 升级评估（仅规划，未执行）

- 上游 `v0.7.3` tag 已存在于本地上游克隆（`13afe834`）；本地 `main` 仍是较旧的 `b4b54b59`。
  当前工作树仍基于 v0.7.2 快照，HEAD `72e42b1`，P2 改动尚未提交。
- 当前 bridge：`tools=16`、`ad_worker_mode=image`、worker 镜像
  `artex-redteam-worker:0.1.0`、`audit_ok=true`；本地官方镜像仍只有 0.7.2 系列。
- 核心移植面小：相对 `739f3bf` 只改了 `.gitignore`、`Dockerfile.worker.intranet`、
  `docker-compose.intranet-offense.yml` 和新增的 `skills/redteam-intranet/SKILL.md`，
  其余主要是 `redteam/` 目录和文档。
- 新增迁移计划 `docs/REDTEAM-UPSTREAM-V073-INTEGRATION-PLAN-20261231.md`：先建 v0.7.3 worktree，
  再移植薄二开、更新 0.7.2 版本耦合点、构建 v0.7.3 镜像、跑 Go/Python/MCP/数据库迁移回归；
  AD 实时采集保留，AD 图/路径、能力账本、证明链尽量改用上游。
- 主要待验证风险：Go 工具链（上游 `go.mod` 要求 1.26.12，本机为 1.26.4）、0.7.3 镜像获取/构建、
  数据库迁移备份、MCP 注册/API 兼容性和 0.7.2 硬编码清理。未开始修改当前运行栈。

### 2026-12-31 v0.7.3 基线迁移执行记录（进行中）

- 已从上游 `upstream-v0.7.3`（`13afe834`）建立独立 worktree
  `<REPO_ROOT>`，分支 `redteam/v073-integration`；
  原 `redteam/nuclei-first`、0.7.2 运行栈、旧镜像和升级前备份均未改动。
- 已移植 `redteam/` 薄二开、`skills/redteam-intranet`、Docker/compose 扩展和本轮文档；
  适配 v0.7.3 删除 `skills/intranet-assessment` 的变化，只保留我们的 `redteam-intranet`。
- 已拉取 `ghcr.io/baarai/artex:0.7.3`、`artex-worker:0.7.3`、`artex-runner:0.7.3`、
  `artex-egress-proxy:0.7.3`；构建 `artex-worker-intranet:0.7.3`（含 skills 与 Nuclei）
  和专用 `artex-redteam-worker:0.2.0`。compose 覆盖层改用官方 0.7.3 runner，避免本地重建 Go runner。
- Go：本机 1.26.4 通过 `goproxy.cn` 下载并切换 1.26.12；`adgraph` 测试和
  Dockerfile digest 固定测试通过。全量 `go test ./...` 在当前 Windows 环境有平台相关失败
  （agent / cmd/artex-runner / sandbox / server / sourceintel / traffic 等），不能记为全绿；
  需在 Linux CI/容器中复跑或逐项确认。
- Python：迁移 worktree 中 11 个套件 **66 个 unittest PASS**。
- 数据库迁移：隔离项目 `artex-intranet-offense-v073test` 先用全新库启动 v0.7.3；
  再恢复升级前 v0.7.2 PostgreSQL dump 后启动，`schema_migrations` 从 36 升到 54，
  加载 5 个旧任务，`/api/health` 正常。旧 0.7.2 栈仍保留在独立项目/端口。
- MCP：从 v0.7.3 worktree 启动 bridge（8792），向 v0.7.3 面板（28787）注册
  `redteam-intranet`，发现 16 个工具并绑定 planner/worker；`preflight.py` 10/10 通过。
- AD 实时采集：`redteam_ad_readonly` `overview` 经 `artex-redteam-worker:0.2.0` 成功，
  7 用户/48 组，evidence_ref `evidence:ev-20261231-082217-4799e1`。
  `WIN_IP` 的 445 当前超时/关闭，SMB/ACL 这轮未重测。
- P2-10 能力目录：`ad.ldap_enum` / `ad.kerberos_enum` 按实测更新为 `available`，
  指向 `redteam_ad_readonly`，并写明只读边界（无写入/喷洒/TGS/AS-REQ）；
  bridge 能力目录测试改用真实仍缺失的 `credential.password_spray`，24 个 bridge 用例通过。
- Phase 3 第一步：`redteam_ad_readonly` 新增 `mode=ldapdomaindump`（worker 使用镜像内的
  `ldapdomaindump 0.9.3` + ldap3），返回标准 `domain_users/groups/computers/policy/trusts.json`
  内容（单文件上限 900 KiB，移除 `unicodePwd`/`ms-Mcs-AdmPwd`/`userPassword` 类字段）。
  worker 内置 SID bytes/str 兼容修复，避免当前 ldap3 下库报错。
- 导出实测：CLI 与 MCP 均成功（5 用户、48 组、2 计算机、1 策略），
  MCP evidence_ref `evidence:ev-20261231-092528-9b840b`。
  把文件交给上游 v0.7.3 `adgraph` 解析器验证通过：56 条记录、62 个节点、38 条边、0 跳过；
  这验证了“实时采集 -> ldapdomaindump JSON -> 上游 ingest_ad_surface/ad_attack_paths”链路可走通。
- 新增 1 个 bridge 导出模式测试；当前全量 Python **67 个 unittest PASS**（bridge 25）。
- P2-10 报告汇总：`redteam/report/build_engagement_report.py` 增加 `readonly_evidence`
  与“AD/SMB 只读覆盖”Markdown 表，列出 scan/host/tool/port/evidence_ref/summary，
  并明确这些只读观察不等于 Finding 或 verified 能力。已在迁移 worktree 重新生成
  `eng-lab-20261231` 报告验证。
- P2-10 验收脚本：新增 `redteam/acceptance/run_p2_readonly.py`，对运行中的 bridge 检查
  AD 能力目录、越界拒绝（期望 `scope_denied`）和可选实时 AD 只读/`ldapdomaindump` 导出。
  迁移 worktree 实测 3 项通过（catalog_ad、scope_denied、ad_live），evidence_ref
  `evidence:ev-20261231-100429-7b955e`；脚本输出只保存计数/文件大小/evidence 引用，
  不保存原始 LDAP 导出或凭据。
- 成员机恢复后补齐 SMB 实测：445/135/139 可达；SMB 3.1.1 signing=not_required
  （evidence `evidence:ev-20261231-102054-774215`）；共享列表成功
  （evidence `evidence:ev-20261231-102055-c708b0`）；`测试` 共享根目录 ACL 读到 4 条 ACE
  （evidence `evidence:ev-20261231-102056-39f82a`）；域账号 SAMR 仍返回
  `rpc_s_access_denied`。验收脚本新增 SMB 签名/共享/ACL 场景后 **6 项全部通过**。
  本地 SAM 与逐主机本地凭据仍未验证，需要本地/更高权限凭据。
- 本地管理员 `localadmin` 实测（2026-12-31）：`localadmin` 是成员机本地账号、已启用且属于本地
  Administrators（操作者本机确认）；设置密码后，bridge 通过 `REDTEAM_SMB_CREDENTIALS_FILE`
  的逐主机凭据用裸用户名 `localadmin`（`credential_source=host-profile`）成功读取共享列表
  （evidence `evidence:ev-20261231-110835-82f9c0`）和 `测试` 共享根目录 ACL 4 条 ACE
  （evidence `evidence:ev-20261231-110836-5f7292`）。`.\domainuser`、`HOST\domainuser` 返回
  `STATUS_LOGON_FAILURE`，`domainuser` 是域账号而非本地账号；`localadmin` 执行 SAMR 与域账号一样返回
  `rpc_s_access_denied`，原因判断为 Windows 远程 UAC 对非内置管理员（RID 500）的令牌过滤。
  需成员机设置 `LocalAccountTokenFilterPolicy=1` 或改用内置 Administrator 后再测；操作者
  当前在家远程、VM 锁屏无法输入该命令，已按操作者要求跳过，本地 SAM 场景标为环境阻塞。
- Phase 3 收敛说明：新增 `docs/REDTEAM-PHASE3-CONVERGENCE-20261231.md` 并在
  `redteam/chain/README.md` 补充 v0.7.3 兼容/收敛章节；自定义 `host_capability` /
  `redteam_record_capability` / `redteam_attack_state` 仅作为 bridge 兼容提示，不再作为
  证明型能力账本；新流程使用上游 `record_fact` / `report_finding` 的 `grants`
  （`execute_command`、`know_credential`、`act_as_admin` 等），由上游证明链、clean-room
  retest 与端口级 scope 管理。
- Phase 3 同步：bridge 的 `redteam_record_capability` / `redteam_attack_state` 工具描述
  已标记为 legacy bridge compatibility hint（非上游 grant/proof/finding/scope）；
  `skills/redteam-intranet/SKILL.md` 已改为优先使用平台 `record_fact` / `report_finding`
  的 `grants`（上游动词）与服务端证明链，旧 bridge 动词给出对照。Python 回归 67 个用例通过。
- 报告口径：`build_engagement_report.py` 第 4 节改为“Bridge 兼容能力提示（host_capability）”，
  列名改为 `operator_confirmed` / `legacy_unlocked_chains`，并明确人工确认不等于上游
  grant/proof/finding/scope。
- `redteam/README.md` 第 10 节已加同一收敛提示并指向
  `docs/REDTEAM-PHASE3-CONVERGENCE-20261231.md` 与 `chain/README.md`。已用 `--no-api`
  重新生成 `eng-lab-20261231` 报告确认新口径（findings_status=`not_queried (--no-api)`，
  evidence_index_count=31）。当前运行中的 8792 bridge 仍为描述修改前的进程，重启后才会
  在 `/mcp tools/list` 返回新的 legacy hint 描述。
- 端口级 scope 对齐（Phase 3 剩余项 4）：bridge 新增可选 `REDTEAM_SCOPE_PORTS`（JSON：
  IP/CIDR → 端口串/整数数组/`all`），未配置时行为不变。`redteam_nmap_scan` 对受限目标要求
  显式 `ports` 且全部在允许集合，受限目标上 `profile=discovery` 被拒绝；`redteam_ad_readonly`
  检查 389/445、`redteam_smb_readonly`/`redteam_smb_security` 检查 445；
  `redteam_plan_nuclei`/`redteam_run_nuclei` 按 host:port 复核计划目标；`/health` 返回
  `scope_ports` 摘要；`start-bridge.ps1` 新增 `-ScopePorts`；ENGAGEMENTS、bridge/README.md 与 Phase 3 文档已说明
  限制（上游 task egress 不覆盖宿主机 bridge 工具，需操作者显式镜像）。bridge 单测 27 个通过
  （新增 2 个：`test_scope_ports_configuration`、`test_scope_ports_restrict_nmap_fixed_ports_and_plans`）。
  全量 Python 回归 **69 个 unittest PASS**。
- 尚未完成（2026-12-31 最新）：Phase 3 的 clean-room/流量证明级 Finding 验证未覆盖
  （`grants` → 能力账本 → planner 消费已 live 验证）；P2-9 的严格未加域工作组差异未覆盖
  （当前成员机为加域主机，本地 SAM/组别名已实测通过）；Phase 4 默认运行栈切换与迁移
  commit 决策未做（当前不自动提交）。
- Phase 3 上游证明链验证（部分）：Windows 上
  `go test ./agent -run 'Capability|Grant|Provenance' -count=1 -v` 28 个顶层用例全部 PASS
  （含 `TestReportFindingRecordsItsGrants`、`TestRecordFactGrantsFollowItsProvenance`、
  `TestChainAdvancesFromGrantToGrant`、`TestCapabilityPathInUnlockedChains` 等）；
  `go test ./db` 通过。`go test ./agent` 与 `go test ./server` 全量在 Windows 仍有平台相关
  失败（路径/符号链接/Python/Node 等）；已改用 Linux 容器复跑并全绿（见下方 Linux 回归记录）。
  面板侧 `grants` → 能力账本 → planner 消费的 live 验证见下条记录。
- Phase 3 能力账本 live 验证（任务 6，2026-12-31）：上游数据库 `exploration_nodes`
  有 6 个 `subtype=capability`、`status=held`、`verified=true` 节点：
  160/163 `know_credential`、232/282 `reach_scoped_service`、250 `access_scoped_service`、
  265 `read_file`，每个都有 `proving_ids` 指向产生它的 finding/fact 节点；另有
  156 `act_as_admin` 为 `required`/`verified=false`（precondition 指向有效域凭据）。
  planner activity 12829 的 `add_intent` 显示 `consumes: [250]`、`gains: [act_as_admin]`；
  planner activity 8516 的 thinking 显示开放目标 #151 因
  `capabilities_required #156 act_as_admin unverified` 未满足；worker activity 7544 记录了
  `reach_scoped_service` grant。说明 grants → 上游能力账本 → planner 消费已实际发生；
  但任务 6 的 8 条 finding 仍为 `unverified`（未绑定 proof traffic），clean-room/流量证明
  级验证未覆盖。以上只记录节点/活动 id，未复制凭据或真实目标地址。
- Linux Go 全量回归（2026-12-31）：使用 `ghcr.io/baarai/artex:0.7.3` 容器（Debian 12）、
  Linux Go 1.26.12（来自 goproxy.cn 的 `golang.org/toolchain@v0.0.1-go1.26.12.linux-amd64`）
  和 `git -c core.autocrlf=false archive HEAD` 的纯 LF 源码归档运行；合并结果
  **56 个有测试的包通过，FAIL 0 行**（`OTHERS_EXIT=0`、`AGENT_EXIT=0`、`SERVER_EXIT=0`）。
  初跑时两个环境性失败已修复复跑：① `agent` 的 `TestPyExecEnvNamesMatch` 因 Windows 工作树
  CRLF 让 embed 的 `py_exec.py` 出现 `\r`，换纯 LF 归档后通过（`go test ./agent` 40.0s ok）；
  ② `server` 的 6 个 root 隔离自测因 `go test` 生成的测试二进制在 root-only 的
  `/tmp/go-build...` 下、降权后的 uid 10001 无法执行，改为
  `go test -c -o /tmp/server.test ./server && chmod 755 /tmp/server.test` 运行后通过。
  测试日志里仍有若干断言内的 ERROR 日志（mock 场景），但退出码 0、无 FAIL。
- P2-9 负结果实测（2026-12-31，CLI，JSON 在
  `redteam/engagements/eng-lab-20261231/`）：`localadmin` 读取 `C$`、`ADMIN$` 的 ACL 与域账号
  `domainuser` 读取 `C$` 的 ACL 均返回结构化 `access_denied`（整体 `ok=true`、0 ACE）；`localadmin` 与
  `domainuser` 读取 `测试` 共享均为 `acl_observed`/4 ACE；`localadmin` 列 `C$` 目录返回
  `STATUS_ACCESS_DENIED`；不存在的共享返回 `STATUS_BAD_NETWORK_NAME`；`domainuser` 列 `测试`
  共享目录成功（2 项）。bridge 复测 `localadmin`
  host-profile 共享/ACL evidence `evidence:ev-20261231-113740-fc33e6` /
  `evidence:ev-20261231-113742-6ad094`。
- P2-9 SAMR 诊断：`localadmin` 裸用户名 `dce.connect()` 与 `bind(SAMR)` 成功，第一个
  `hSamrConnect` 返回 `rpc_s_access_denied`（`.\localadmin`/`HOST\localadmin` 为 `STATUS_LOGON_FAILURE`）；
  远程 winreg 管道 `STATUS_OBJECT_NAME_NOT_FOUND`（RemoteRegistry 未运行），SCM
  `SC_MANAGER_ALL_ACCESS` 返回 `rpc_s_access_denied`，无法远程开启服务或改策略。结论：
  P2-9 可测部分（签名/共享/ACL/逐主机凭据/负结果）已完成；本地 SAM 需成员机
  `LocalAccountTokenFilterPolicy=1` 或本地启用内置 Administrator，严格未加域工作组差异
  需另备工作组主机/快照，均未覆盖。
- P2-9 收尾（2026-12-31 后续，覆盖上方阻塞记录）：通过 VMware Workstation `vmrun`
  （`runProgramInGuest`/`copyFileFrom*ToGuest`）以本地管理员 `localadmin` 上下文在成员机设置了
  `LocalAccountTokenFilterPolicy=1`（探测时 Administrators 组为高完整性启用状态；`reg query`
  确认 `0x1`）。设置后 bridge `mode=samr` 成功（evidence `evidence:ev-20261231-114111-02e2bc`）：
  账号域 6 个本地用户、`Builtin` 域 19 个本地组别名（Administrators、Users 等）。同时发现并
  修复 worker 的 SAMR 本地组缺失：`samr_local_enum` 之前只调 `hSamrEnumerateGroupsInDomain`，
  本地组实际是 `hSamrEnumerateAliasesInDomain`（Builtin 域别名）；已增加 `aliases` /
  `aliases_count` 输出与对应单测，并重建 `artex-redteam-worker:0.2.0`
  （worker_image_id `sha256:6b8f7d67e7e907f652e48a328af00c4ac37aba46a5a4bd6616da3664491e0094`）。
  策略生效后 `localadmin` 对 `C$` 的 ACL 也成功读取（5 ACE，evidence
  `evidence:ev-20261231-114032-f21744`）；`测试` 共享 4 ACE（evidence
  `evidence:ev-20261231-114031-b76772`）。全量 Python 回归 **70 个 unittest PASS**
  （ad 8、bridge 27 等）。严格未加域工作组差异仍需另备工作组主机/快照，当前成员机是加域主机。
- 工作组本地账号格式修复（2026-12-31 后续）：`ad_readonly.py` 新增 `_split_smb_username` /
  `_smb_login`：`.\user` 归一化为空域；`HOST\user` 先按域尝试，遇
  `STATUS_LOGON_FAILURE` 时以空域重试本地 SAM 登录；SAMR 传输同样支持空域回退。新增
  ad 单测 2 个（`test_split_smb_username_forms`、`test_smb_login_retries_local_account_with_empty_domain`）。
  重建 `artex-redteam-worker:0.2.0`，worker_image_id
  `sha256:18a341d712b8e0ee15167f03aba2ff7e2de7586985b54e77e1a153bfdc879687`。
  重建后成员机 VM 已关机（445 Connection refused），`.\localadmin` / `HOST\localadmin` 的 live 复测
  留到下次开机/工作组模式测试时进行；此前 `localadmin` 裸用户名的 SAMR 成功与别名修复已验证。
  全量 Python 回归 **72 个 unittest PASS**（ad 10、bridge 27 等）。
- P2-8 最小 worker 收尾（2027-01-01）：`redteam/ad/Dockerfile.worker` 改为
  `debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c`，
  固定 `python3=3.11.2-1+b1`、`python3-ldap3=2.9.1-2`、`python3-impacket=0.10.0-4`、
  `python3-ldapdomaindump=0.9.3-2`；镜像 `artex-redteam-worker:0.2.0` 约 241MB，ID
  `sha256:2d517dc0e9e5f976a959ca4ffaae3eba7d24b3563fb84bb2cef839214100524c`，UID 10001；
  域控冒烟 `overview`、`samr-enum`（LABDOMAIN 5 users/15 groups/5 aliases，Builtin 28 aliases）、
  `ldapdomaindump`（5 个 JSON 文件）均通过。停止 ARTEX 面板容器后，CLI 仍以该 worker 读取
  DC `overview` 与 `NETLOGON` ACL（9 ACE），随后恢复面板；产物
  `minworker-panel-stopped-overview.json` / `minworker-panel-stopped-acl.json`。
  bridge `/health`、启动审计与版本快照新增 `ad_worker_image_id`。
- P2-10 自动验收补 SAMR：`redteam/acceptance/run_p2_readonly.py` 增加 opt-in `--smb-samr`，
  在域控上实测 7 项全部通过（catalog_ad、scope_denied、ad_live、smb_security、smb_shares、
  smb_acl、smb_samr）；产物
  `redteam/engagements/eng-lab-20261231/acceptance/p2-readonly-minimal-samr.json`。
- R08 实跑并接入验收（2027-01-01）：故障注入 `missing-nuclei-image:0` 下同一 Nuclei 计划
  4 个批次全部 exit 125（run `rt-20261231-024448-125415-run-20270101-102607-3789`）；
  恢复 `artex-worker-intranet:0.7.3` 后重跑成功，run
  `rt-20261231-024448-125415-run-20270101-102633-303f`，2 结果、4 批次、0 失败。
  并发：两次 Nmap 扫描得不同 scan_id `rt-20270101-102420-888cda` / `rt-20270101-102446-63d69e`；
  两次 Nuclei run 并发得不同 run_id `...102531-049c` / `...102506-6a2a`。
  `run_acceptance.py` 新增 `--r08-json`，带 `--live-rounds-json` 与 `--run-component` 重跑：
  **10 pass / 0 fail / 0 pending**，产物
  `redteam/engagements/eng-lab-20261231/acceptance/acceptance-20270101-102728.json|md`
  与 `r08-live-20270101.json`。
- 清理：删除 worktree 根目录 30 个未跟踪临时 `.log`；保留运行产物（engagements/scans/nuclei/runs
  均在 redteam/.gitignore 中）。未提交 Git。
- 开源准备：新增 `docs/REDTEAM-COMMUNITY-DISCUSSION-20270101.md` 汇总当前状态、已验证能力、
  未完成边界和希望社区讨论的问题；根 `.gitignore` 增加 `/*.log`，避免本地验收日志误提交。
- 老系统探测专项（2027-01-01，基于现有模块，不新增独立模块）：
  - `redteam/vulnkb/fingerprint_rules.json`：35 条应用指纹规则（旧中间件与框架、国产 OA/ERP
    业务系统、数据库/缓存、DevOps/监控/管理面板、远程接入、邮件/协作等）；
  - `redteam/vulnkb/eol_catalog.json`：endoflife.date 离线快照，19 个产品（快照日期 2027-01-01）；
  - `redteam/vulnkb/legacy.py` + `match_assets.py`：指纹识别（product/version/CPE/NSE
    title/header/banner）、版本→EOL 查询、`legacy_score/legacy_reasons`、`services[]` 输出，
    CVE 候选附 `legacy` 字段；评分 = EOL +3、高危 CVE 候选 +3、登录面 +2、敏感类别 +2、
    旧组件 +1、管理面 +1；
  - bridge `redteam_match_assets` 返回 `legacy_services`（按 legacy_score 排序）、
    `legacy_services_total/eol`，`priority_candidates` 预览带 app_guess/eol_status/legacy_score；
  - `redteam/nuclei/plan_nuclei.py` 把 `services[].nuclei_templates` 纳入现有 tier 门禁与 lane；
  - 新增测试：`vulnkb/tests/test_legacy_fingerprint.py`（7 个）、
    `nuclei/tests/test_legacy_planning.py`（1 个）；全量 Python 回归 **80 个 unittest PASS**；
  - 文档同步：`skills/redteam-intranet/SKILL.md`、`redteam/README.md`、`redteam/ENGAGEMENTS.md`。
  - 未做：基于真实靶场的老系统 live 扫描验收、深度 Web 指纹（favicon/JS/body）、受控利用/接管（P-G，后续）。
- 公开资料整理（2027-01-01）：老系统公开问题类型与来源已另存本地私有参考，**不纳入公开仓库**
  （避免在 GitHub 公开文档中点名具体厂商）。公开仓库只保留通用类别与检查思路。
- 下一阶段路线图（2027-01-01）：新增 `docs/REDTEAM-NEXT-ROADMAP-20270101.md`，
  记录“AI 分工 + 能力补齐”计划（阶段 A–G：老系统闭环、应用层、数据层、业务逻辑、扩展面、
  受控利用、报告与工程化），README 已增加入口。
