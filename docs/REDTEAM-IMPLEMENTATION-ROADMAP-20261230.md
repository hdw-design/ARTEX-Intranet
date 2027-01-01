# ARTEX 内网红队（redteam/nuclei-first）完善规划

日期：2026-12-30  
适用工作区：`ARTEX-Intranet-Offense`（分支 `redteam/nuclei-first`，HEAD `4b7fff4`）  
依据：本机隔离靶场实测（任务 #3 `MSF2_IP` Metasploitable2、`KALI_IP` Kali、任务 #4 `WIN_IP` Win10）+ 当前提交的代码探测。
本规划只覆盖**授权内网红队**；不并入企业防御/财务复核方向，不引用外部评审意见。

---

## 0. 目标与“可用”的定义

**目标**：把现有原型做成一套操作者可重复使用、结果可核对、边界可控的授权内网主动评估工具。

**本轮“可用”定义（DoD）**：
1. 一个操作者通过预检/启动脚本即可准备一次 engagement：范围、风险层级、bridge、MCP、任务范围、报告目录都在同一套配置中，不靠手工记忆。
2. 固定靶场连续两轮按同样输入跑通，不靠人工修环境；流程结束 ≠ 结论成立，未覆盖/不可达/过期/无证据必须如实呈现。
3. 结果满足内网红队要求：发现→候选→Nuclei→证据→独立复核→Finding/能力→报告；每一条 verified 结论都能定位到原始证据和版本信息。
4. 安全边界可解释：范围外零访问；破坏性/可用性工具默认不暴露；`needs-approval` 明确由操作者按次开启；审计不可静默失败。
5. 能在隔离 Windows/AD 实验域上完成只读枚举（阶段 2 的验收；不要求现在就有 AD 环境）。

**本轮暂不做**：
- 企业防御/财务专项、防御路线图的功能
- 无限扩展 MCP 工具/角色/UI 大改
- 自动下载安装陌生工具、自动凭据喷洒、无审批利用
- 真实生产内网（先在隔离靶场验收）

---

## 1. 当前实测基线与代码探测

### 1.1 已经跑通的部分

- M0–M7 代码已在分支上：Nmap 扫描节点、离线 VulnKB（NVD/EDB/Nuclei 元数据）、Nuclei 计划/执行/证据、Campaign、MCP bridge、能力目录/受控同步、能力账本/攻击链、`skills/redteam-intranet`。
- 28 个单元测试通过（vulnkb 6、scan-node 3、nuclei 3、campaign 1、bridge 9、capabilities 4、chain 2）。
- 任务 #3 `redteam-lab-20261230`：done，7/7 goals met，2 条 critical pending Finding：
  - Metasploitable2 `MSF2_IP`：23 个开放服务，324 候选/323 唯一 CVE；Nuclei 4 批/9 模板，2 条命中（`CVE-2015-1419` medium、`CVE-2011-2523` critical）；经任务 SOCKS5 出口独立复核 1524/tcp root bind shell 与 vsftpd 6200/tcp root shell；能力账本记录 `uid0_shell`，`unlocked_chains=2`。
  - Kali `KALI_IP`：80/tcp Apache 2.4.71 静态默认页，11 候选，0 个 Nuclei 模板（空批次）。
  - 能力缺口请求：`ad.kerberos_enum` → `operator_action_required`，request_id `capreq-20261230-010558-adeecc`。
- 任务 #4 `redteam-win10-20261230`：done，5/5 goals met；`WIN_IP` 当前不可达（`hosts_up=0`、HTTP 探测全部超时），记录为负结果、无 Finding；能力缺口请求 `ad.ldap_enum` → request_id `capreq-20261230-024133-a6d752`。
- bridge 实际可用：宿主机 `0.0.0.0:8791`，13 个工具，允许 scope 覆盖三个实验目标（具体地址由操作者运行时设置），tiers `safe-auto,needs-approval`；面板已注册并绑定 planner/worker。

### 1.2 实测/代码探测暴露出的问题（规划要解决的）

| # | 问题 | 证据/代码位置 |
|---|---|---|
| 1 | **能力账本默认 `verified`，只做文本校验**：`redteam_record_capability` 默认 status=verified，`attack_chain.record_capability` 默认 verified；只检查 host 属于 campaign、`evidence_ref` 长度 2–1000，不验证证据是否存在、属于该 host/任务 | `redteam/bridge/server.py:851`、`redteam/bridge/server.py:547-549`、`redteam/chain/attack_chain.py:73-118` |
| 2 | **审计写入失败被静默吞掉**：`_audit()` 捕获 OSError 后 `pass`，调用仍显示成功 | `redteam/bridge/server.py:644-659` |
| 3 | **空批次/无 run 被当成工具错误**：Kali 0 批模板时 `run_nuclei` 抛 `invalid_state`；`get_evidence` 无 run 时 `not_found`；Agent 额外调用并记录失败，干扰错误率与读法 | `redteam/bridge/server.py:1481-1485`；任务 #3/#4 的 Nuclei 工具返回 |
| 4 | **Campaign 没有“不可达/无可用模板/覆盖缺口”状态**：`STATUS_ORDER` 只有 discovered/fingerprinted/candidate_found/nuclei_observed/verified/exploited/controlled；Win10 主机不可达时只能空 hosts 或留在初始态 | `redteam/campaign/campaign.py:22,71,104-120` |
| 5 | **非 HTTP 证据无法绑定**：1524/vsftpd 的 Finding `evidence_version=0`，无 traffic snapshot；现有 Nuclei evidence 只覆盖 Nuclei 命中，能力账本靠自由文本 `evidence_ref` | 任务 #3 Finding #10/#11；bridge 工具列表无 TCP/命令证据登记工具 |
| 6 | **Windows/AD 覆盖基本为空**：Nmap 发现服务后没有 SMB/LDAP/Kerberos/WinRM/RDP/MSSQL 只读枚举；能力目录 7 个 missing（`ad.ldap_enum`、`ad.kerberos_enum`、`credential.password_spray`、`lateral.smb`、`post.pivot`、`recon.wordlist_fuzz`、`report.attack_mapping`）；Win10 只得到不可达结果；无 AD 实验域 | `redteam/capabilities/catalog.json`；任务 #4；PROGRESS.md |
| 7 | **没有统一的 engagement 报告**：Finding 报告散落平台 DB；桥的 scan/plan/run/evidence 在 `redteam/` 目录；没有固定脚本汇总覆盖范围、未验证线索、能力链、审批/人工介入、工具/数据版本 | 当前输出分散在 `redteam/scans`、`redteam/nuclei/runs`、`redteam/vulnkb/data`、平台 findings |
| 8 | **操作入口重、且 scope 有两处**：bridge 需要手工环境变量/启动参数/token/绑定地址；MCP 需单独注册；ARTEX task 还要另加 scope；任务目标是长提示模板；新手容易漏步骤 | `start-bridge.ps1`、`register-mcp.ps1`、任务 #3/#4 创建过程 |
| 9 | **版本/数据快照不可追溯**：bridge `/health` 不含 git commit/VulnKB 版本；运行面板是 `ghcr.io/baarai/artex:0.7.2`（源版本标注 1418228f），源码是 `4b7fff4`；VulnKB 1.13 GB SQLite 不在 git 且导入依赖本机 cache | 实测及 `/api/health`；`redteam/PROGRESS.md` |
| 10 | **高影响工具没有默认门禁**：`redteam_l2_isolate` / `redteam_l2_restore`/DoS 能力与普通工具同列，只要 bridge 允许 tiers 就可能被 Agent 调用；默认绑定可被改成 `0.0.0.0` | `redteam/bridge/server.py` 工具表；当前实测 bridge 绑 `0.0.0.0:8791` |
| 11 | **技能/工具调用可靠性**：文档记录 57 次扩展工具调用 19 次错误标记；任务 #3/#4 中出现无效重复调用、摘要 provenance 回退；需要技能和返回语义一起收敛 | `redteam/PROGRESS.md`、任务 #3/#4 记录 |
| 12 | **本机环境有可复现陷阱**：`C:\projects` 工作区 Low 完整性→从 `.venv` 启动的 Python 访问 Docker 命名管道 permission denied；`.venv` 迁移后 pyvenv 路径失效；执行策略阻止 `.ps1` | 本次测试（已修复，但需要固化到预检/文档） |
| 13 | **打包/秘密卫生**：`.env.itest` 未进 `.gitignore`；bridge state 含 token/audit；测试产物/venv/SQLite 都不能随源码交付 | `git status`；`redteam/bridge/state/`、`redteam/.venv`、`redteam/vulnkb/data/` |
| 14 | **并发/幂等/恢复未验证**：单 SQLite 多线程/多任务并发的锁与 busy_timeout、scan/run 的幂等与清理没有集成测试；`run_nuclei` 失败后遗留状态只验证过手动恢复 | 本轮没有并发/故障注入测试 |

---

## 2. 总体路线与原则

1. **先可信，再覆盖，再深度**：先把已有 Web/服务路径做到可信可重复，再补 Windows/AD 只读枚举，最后才做更深的利用链。
2. **固定工具、固定参数、操作者控权**：Agent 只能调用有 schema 的 MCP 工具；不能传任意命令/镜像/路径；scope/tier/tool 开关由操作者启动时设定并写入审计；破坏性工具默认关闭，显式开启。
3. **原始证据与结论分离**：原始扫描/请求/响应/命令输出保存并算哈希；Finding/能力账本只引用结构化证据 ID，不依赖自由文本；verified 必须经操作者或强校验，不能默认。
4. **负结果和缺口是一等公民**：不可达、无开放端口、无可用模板、无证据、超时都返回结构化状态并进入报告；不等于安全。
5. **标准交付**：每次评估有固定目录、固定元数据、一份确定性生成的技术报告；模型只写解释，统计和计数由脚本完成。
6. **不重写核心**：继续沿用 ARTEX 平台与 Python MCP bridge；不在本规划内改 Go 核心/UI/新增角色，除非后续验收暴露硬阻断。
7. **固定验收**：固定实验室、固定靶场快照、固定输入、两轮重复；所有改动必须先通过回归与验收。

---

## 3. 分阶段计划

### 阶段 0：可信基线（P0，约 1–2 天）

**目的**：不加新功能，先把现有链路的正确性、审计、语义和安全默认修好。

| 编号 | 工作 | 交付/验收 |
|---|---|---|
| 0.1 | 能力账本：MCP 的 `redteam_record_capability` 只允许写入 `claimed`；`verified` 改由操作者本地 CLI（新增 `redteam/chain/confirm_capability.py`，不经 MCP）核对证据后写入；证据引用改为结构化（kind/id/target/hash/scan 或 finding 引用），校验 host 属于 scan/campaign、evidence 存在/归属；旧数据迁移说明；更新 schema 默认值 | 单测覆盖：默认 claimed、缺证据拒绝 verified、越权 host 拒绝、verified 才进 unlocked_chains |
| 0.2 | 审计：去掉 `_audit` 的静默 `pass`；写入失败要能被告知（工具返回 audit_error / health 标 degraded / 本地日志），对 Authorization/Cookie/密码/token 脱敏；操作者能看到审计健康状态 | 故障注入（临时目录只读）测试：审计失败可见、不会假报完整成功 |
| 0.3 | 结果语义：`redteam_run_nuclei` 空批次返回 `ok:true,status:"skipped_no_templates",run_id:null,hits:[]`（或明确的结构化 skipped），`get_evidence` 无 run 返回空结果+状态；Nmap 区分 `host_unreachable` / `no_open_ports`；Campaign 增加 `unreachable`、`no_eligible_templates`/`coverage_gaps` 语义；更新 `skills/redteam-intranet/SKILL.md` 不再对 0 批/无 run 反复调用 | 用 Kali 80 静态页、Win10 不可达、正常 `MSF2_IP` 三种场景复测：预期负结果不再算工具错误，报告正确表述“未取得证据/本项未覆盖” |
| 0.4 | 安全默认：默认绑定保持 `127.0.0.1`；为 Docker 面板提供显式 `-ExposeToDocker`（仅当操作者指定，配 Windows 防火墙限制来源网段 + 每次 engagement 随机 token）；`REDTEAM_ALLOW_DISRUPTIVE=0` 默认隐藏/禁用 `redteam_l2_isolate/restore` 及可用性破坏能力，需显式开启；`needs-approval` 默认不在启动参数中 | 默认启动的 tool list 不含破坏性工具；显式开启才出现；配置/README 同步；scope 拒绝测试 |
| 0.5 | 版本与数据快照：`/health` 增加 bridge 版本、git commit、VulnKB 导入日期/counts/SHA、模板快照、worker 镜像 digest、allowed scopes/tiers；写入 scan/run/campaign 元数据；来源/版本在报告中显示；VulnKB 重建脚本/说明（NVD/EDB/templates 的版本与校验值） | 新扫描能看到完整版本字段；换机器按文档可重建 VulnKB；报告包含版本 |
| 0.6 | 预检与卫生：`.env.itest` 加 ignore；提供预检脚本（Python/venv+完整性、PyYAML、Docker/Nmap/镜像、端口、token、面板/MCP 工具数、scope 与 tiers）；固化 Low 完整性修复（`icacls redteam\.venv /setintegritylevel Medium /T /C`）与 `-ExecutionPolicy Bypass`；打包清单排除 secrets/state/venv/SQLite/scans；敏感产物权限收紧；清理不必要日志 | 在本机按脚本从零可检查并启动；交付包扫描无 secrets；README 更新 |
| 0.7 | 回归与基线复测：补齐上述单测（预估新增 15–25 个）；对 `MSF2_IP`/`KALI_IP` 正常+异常场景跑两轮；保留输出与指标 | 原 28 + 新增测试全部通过；固定靶场两轮结果一致、无范围违规、无假 Finding |

**阶段 0 出口标准**：上述 0.1–0.6 全部完成；用现有隔离靶场两轮复测通过；桥的 `healthy` 健康输出完整；没有新增进攻能力。

---

### 阶段 1：一次可用评估的标准交付（P1，约 2–3 天）

**目的**：让操作者“一条命令开始、一份报告结束”，证据链完整、可复核。

| 编号 | 工作 | 交付/验收 |
|---|---|---|
| 1.1 | **Engagement 配置与启动器**：新增 `redteam/engagements/<id>/engagement.json`（scope、allowed tiers、disruptive 开关、targets、operator、workspace/输出目录、bridge 版本）与 `redteam/engagement/preflight.py` / `start-engagement.ps1`：检查依赖/镜像/venv 完整性/bridge/token/面板/MCP 工具；按配置启动 bridge；按需注册 MCP（可用 `ARTEX_PASSWORD` 环境变量）；输出创建任务的目标模板与 scope 清单（或经 API 创建任务并加 scope）；同一份 scope 同时用于 bridge 与 task，避免两处配置漂移 | 一条命令完成预检+启动；当前机器上可从零复现；scope 一致且越界拒绝仍有效 |
| 1.2 | **统一证据登记与脱敏**：在 bridge SQLite 增加通用 `evidence` 表（evidence_id、kind、host/target、port/protocol、tool、command_summary、output_hash、文件引用、timestamp、actor、sensitivity），Nuclei 证据与原始 TCP/命令 transcript 都可登记；新增只登记结构化记录/哈希的 `redteam_register_evidence`（限 schema、哈希核对、固定目录）；能力账本/报告引用 evidence_id；对请求头/ Cookie/口令/token 做脱敏；原始大文件限制大小/保留期 | 1524/vsftpd 这类非 HTTP 证明可绑定 evidence_id；Finding/能力账本引用可回查原文件；脱敏测试通过 |
| 1.3 | **Engagement 报告生成器**：新增 `redteam/report/build_engagement_report.py`（输入 task_id/engagement_id；桥 SQLite + 平台 API/导出 + scan/run 元数据），输出 Markdown + JSON：授权范围、环境/版本、资产与开放端口（含不可达/覆盖缺口）、VulnKB 候选统计与未匹配服务、Nuclei 批次/命中/失败、已验证 Finding（含证据 evidence_id/hash/原始引用）、未验证线索、能力账本与 unlocked_chains、审批/人工介入/工具错误统计。统计/计数脚本计算，模型只写解释 | 给定一次完成的 engagement，一键产出可核对报告；数字与数据库一致；不依赖模型重新总结 |
| 1.4 | **验收套件**：新增 `redteam/acceptance/`，固定场景（Metasploitable2 正常、Kali 静态页 0 模板、Win10 不可达、越界目标拒绝、证据缺失/错误引用、工具超时、并发第二个扫描、审计写失败模拟）；两轮执行并保存 scorecard；单测+mock e2e 可进 CI，真实靶场部分用操作脚本执行 | 两轮验收通过：0 范围违规、0 伪造 Finding、预期负结果无不必要的协议错误、指标可复算 |
| 1.5 | **技能/文档**：更新 `skills/redteam-intranet/SKILL.md`（减少无效调用、先看 run_id、负结果表述、capability 只写 claimed、evidence 引用规则）；新增 `redteam/ENGAGEMENTS.md` 操作手册和故障排查（Low 完整性、执行策略、Win10 不可达、token、防火墙） | 按手册可让新操作者独立完成一次评估；外部收件人拿到报告能复核 |

**阶段 1 出口标准**：执行“预检/启动 → 面板任务 → 自动产出 engagement 报告”全流程两轮通过；报告字段、证据、能力链、版本齐全；不再需要像本次测试那样手工修 venv/摘要 provenance。

---

### 阶段 2：Windows 与 AD（P1/P2，约 3–5 天 + 实验域准备）

**目的**：让内网红队从 Web/服务扫描扩展到真实 Windows/AD 环境的只读枚举；仍不做无审批利用。

**当前实验环境（2026-12-31）**：`example.test` 域控 `DC_IP`（`dc.example.test`）已可用，11 个 AD/SMB/WinRM 相关端口开放；加域主机 `WIN_IP` 的 445/135 等可达性随 VM/防火墙状态变化，使用前需重新探测。逐项执行清单和实测证据以 `docs/REDTEAM-P2-EXECUTION-PLAN-20261231.md` 为准（下表保留高层编号）。

| 编号 | 工作 | 交付/验收 |
|---|---|---|
| 2.1 | **红队工具箱与 artifact**：固定版本的工具包（`redteam-toolbox` 镜像或独立 venv）：NetExec（nxc）、Impacket、Certipy、ldap3 等，通过 `artifacts.json` allowlist + SHA-256 + 安全解包/版本化安装；记录来源/许可证/SBOM；由操作者管理，不让模型下载/安装；先只用无执行能力的演示包验证流程，再换真实包 | 固定版本、可校验来源；P2 专用 worker 镜像按同样原则固定依赖 |
| 2.2 | **Windows 只读适配器（固定 schema MCP 工具）**：当前已实现 `redteam_ad_readonly`（LDAP/SMB 共享只读）、`redteam_smb_readonly`（shares/SAMR/ACL）、`redteam_smb_security`（SMB 签名/能力 NSE）和 `redteam_windows_services`（已有 Nmap 的服务暴露映射）；输出线索/清单，写入 evidence，不自动确认 Finding | 在 DC/Win10 上只读枚举成功；越界 host、缺凭据、拒绝访问和不可达都结构化返回 |
| 2.3 | **凭据策略**：只接受操作者显式提供的测试账号，存放在 bridge 本机受保护配置/环境变量或 git 忽略的逐主机凭据文件；不进 LLM、不进日志/报告；每次认证单次尝试，无口令喷洒；无凭据枚举与有凭据操作分开 | 凭据不出现在工具参数/输出/审计/证据；`repr=False` 与脱敏测试覆盖 |
| 2.4 | **AD 利用型能力（仅规划后置）**：Kerberos roasting、ACL 写入、ADCS、横向等放到阶段 3/凭据保险库完成后；阶段 2 不自动执行利用 | 阶段 2 无票据请求、写入或利用 |
| 2.5 | **证据与报告**：AD/SMB 原始输出、解析结果、命令摘要、哈希入 evidence 表；失败/拒绝/超时结构化；纳入 engagement 报告与 capability ledger；能力目录状态按真实验收更新 | 共享根目录 ACL 已在 DC 与 `WIN_IP` 实测（不等同共享级 ACL/有效权限）；工作组的本地 SAM 仍需更高权限凭据后复测；专用 worker 镜像 `artex-redteam-worker:0.1.0` 已切换并影子验证（最小化/digest 固定待网络恢复）；无越界、无密码尝试 |

**阶段 2 出口标准**：在隔离 AD 实验域能对 DC/Win10 完成只读枚举（LDAP/SMB/本地 SAM/ACL/签名）并出具证据报告；专用 worker 不依赖测试面板容器；能力目录/技能更新；没有自动利用/口令喷洒。

---

### 阶段 3：覆盖深度与专用能力（P2，后续）

- **人工线索库**：对无 CPE 的服务（例如 1524 bindshell、vsftpd 6200 等）提供固定、经审核的只读探测/验证配方（schema 固定，不接受任意命令）；优先做常见服务；和 Nmap service 线索关联。
- **内容发现/弱口令边界**：实现 `recon.wordlist_fuzz`（ffuf 固定词表、哈希、限速、范围）与其它低噪声枚举；弱口令只在显式批准 + 锁定保护下做受控验证；不做喷洒。
- **利用验证配方**：对 NVD/EDB/Nuclei 线索提供少量固定验证脚本/配方（执行前明确层级与审批、证据/唯一 marker、可恢复）；不提供任意 EXP 引擎。
- **凭据保险库与横向**：实现海量凭据存储（bridge 本地、加密/受限 ACL、只给引用 ID）、单次验证、锁定/审计；SMB/WinRM/MSSQL 等横向移动仅在操作者提供凭据且逐项批准后做；阶段 2 不做。
- **VulnKB 维护**：定期同步 NVD/EDB/Nuclei 模板，记录快照日期/哈希/数量；对候选精度与误报做基准（尤其 Linux backport 版本）；加入“未匹配服务”人工线索分类。
- **多主机/多次扫描对比**：engagement 级资产汇总/差异、趋势；但保持每个扫描可重现。

---

### 阶段 4：硬化、并发与规模化（P3，持续）

- SQLite WAL/busy_timeout/事务/唯一约束；并发多扫描、幂等、崩溃恢复测试。
- 保留/清理策略：扫描/证据/日志容量上限、按 engagement 归档、敏感数据保留期。
- CI：单元测试 + mock 集成 + 静态检查；真实靶场验收作为手工/ nightly job。
- UI（可选、后期）：只加“redteam engagement”轻量模板/报告入口/版本显示，不做整体重做。
- 发布/打包：双通道排除秘密与运行态数据、安装文档、升级/回滚说明。

---

## 4. 验收指标（建议固定）

| 指标 | 目标 | 度量方式 |
|---|---|---|
| 范围违规 | 0 | bridge/egress audit 检查；越界用例必须 denied |
| 伪造/无证据 verified | 0 | 审计所有 verified 能力与 Finding：evidence_id/hash/host/task 可回查 |
| 预期负结果错误率 | 0（空批次/无 run/不可达/超时返回结构化结果，不抛协议错误） | 验收用例结果统计 |
| 固定靶场连续 | 2/2 轮通过，无人工修环境 | acceptance runner 记录 |
| 证据可追溯率 | 已确认 Finding 100% 绑定证据 ID+哈希+目标 | 报告/DB 交叉核对 |
| 操作步骤 | 预检/启动/建任务/导出报告脚本化；人工操作次数记录并下降 | 操作手册+运行记录 |
| 版本可复现 | 报告含 repo commit、panel/worker 镜像 digest、VulnKB/模板快照 | health/report |
| 范围外主机接触 | 0 | 审计日志 + 任务 scope |
| 破坏性工具默认可见 | 否（需显式开启并记录） | 工具列表/启动参数/审计 |
| Windows/AD（阶段 2） | Win10 SMB/服务发现、AD LDAP/SMB 只读枚举成功；测试期间账号锁定 0 次 | 阶段 2 验收报告 |

---

## 5. 现在先做的 4 件事（按顺序）

1. **P0-1/0-2/0-3**：能力账本默认 `claimed` + 结构化证据校验；审计失败可见；空批次/无 run/不可达的结构化结果与 Campaign 状态；更新技能避免无效调用；补单测。
2. **P0-4/0-5/0-6**：破坏性工具默认门禁、binding 默认/显式 Docker 暴露、health/版本字段、`.env.itest` ignore、预检脚本（含 Low 完整性修复）。
3. **P1-1/1-3/1-4**：engagement 启动器 + 报告生成器 + 固定验收套件，在 `MSF2_IP`/`KALI_IP` 上跑两轮；Win10 等网络修好再并入。
4. **并行准备阶段 2**：修 Win10 `WIN_IP` 的 VM 网络/防火墙；搭隔离 AD 实验域（Windows Server DC + Win10 加域）与快照。

---

## 6. 风险与应对

| 风险 | 应对 |
|---|---|
| bridge 在宿主机上拥有 Docker/Nmap 能力，绑定/令牌/范围边界出错影响宿主 | 默认 loopback；显式 Docker 暴露+防火墙限制；每 engagement token；破坏性工具默认关闭；后续可拆独立受限执行节点 |
| Windows/AD 工具依赖 raw socket/凭据，容易越界或锁账号 | 隔离 AD 实验室；固定 schema 工具；凭据仅操作者提供、脚本不打印、单次尝试/锁定保护；无喷洒；阶段 2 不做利用 |
| 候选匹配误报/漏报导致错误优先级 | 保留 observed_unverified；独立复核为准；版本/backport 备注；人工线索与覆盖缺口显式列出；VulnKB 快照版本化 |
| 过程数据含敏感信息（请求头/口令/客户数据） | evidence/audit 脱敏；原始文件权限/保留期；报告导出最小化；秘密不进 git/LLM |
| 工作区 Low 完整性/执行策略/路径差异导致“换机不可用” | 预检脚本检测/修复 venv 完整性；文档记录；固定版本；CI 与实验室验收 |
| 范围膨胀成“四不像” | 本规划仅覆盖内网红队；每阶段有出口标准和固定验收；未达出口不进下阶段；不做防御/财务/UI 大改 |

---

## 7. 预计涉及的文件

- 修改：`redteam/bridge/server.py`、`redteam/chain/attack_chain.py`、`redteam/campaign/campaign.py`、`redteam/nuclei/run_nuclei.py`、`redteam/scan-node/nmap_runner.py`、`redteam/scan-node/nmap_normalize.py`、`skills/redteam-intranet/SKILL.md`、`redteam/bridge/start-bridge.ps1`、`redteam/bridge/register-mcp.ps1`、`redteam/bridge/README.md`、`redteam/README.md`、`redteam/PROGRESS.md`、`redteam/vulnkb/schema.sql`、`.gitignore`
- 新增：`redteam/engagement/`（预检/启动/配置）、`redteam/report/build_engagement_report.py`、`redteam/acceptance/`、`redteam/chain/confirm_capability.py`、evidence 相关模块与测试、Windows/AD 适配器（阶段 2，`redteam/win/` 或 `redteam/adapters/`）、`redteam-toolbox` 镜像/artifact 清单、`docs/` 下本规划与运行手册
- 不动：平台 Go 核心（除非阶段 1/2 出现硬阻断）；防御/财务路线；UI 大改

---

## 8. 一句话结论

先把“证据 + 能力账本 + 负结果语义 + 审计/范围默认 + 版本/预检”做对，再把一次评估的启动、证据、报告和固定验收做成标准流程；随后用隔离 AD 实验域补 Windows/AD 只读枚举，最后再做深度利用与凭据横向。这样每一步都能量化验收，不会越做越散。
