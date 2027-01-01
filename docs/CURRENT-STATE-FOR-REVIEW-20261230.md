# ARTEX 红队二开（redteam/nuclei-first）现状与评审请求

日期：2026-12-30  
用途：给外部评审（ChatGPT / 工程师）阅读当前实现、实跑结果、已知问题与开放设计问题，集思广益。  
安全说明：**本文档不包含任何 API Key、token、密码或 `.env` 内容。** 本地敏感文件路径会在文中注明，请不要上传那些文件给外部服务。

---

## 0. 一页摘要

- **项目位置**：`ARTEX-Intranet-Offense`
- **Git 分支**：`redteam/nuclei-first`
- **HEAD**：`4b7fff4 feat(redteam): add capability ledger and attack-chain hints`
- **基线**：`739f3bf baseline: ARTEX v0.7.2 intranet-offense snapshot`（官方 BaaRai/ARTEX v0.7.2 快照） + 12 个 redteam 提交，共 44 个文件改动 / +8337 行
- **上游**：`ARTEX-upstream`（官方 main，`b4b54b59`，未被修改）
- **当前测试面板**：`http://127.0.0.1:18787`（隔离项目 `artex-intranet-offense-test`，录制代理 18788；登录凭据在本机，不写入本文档）
- **官方运行部署**：`127.0.0.1:8787/8788`（容器 `artex-baarai-*`，全程未动）
- **当前状态**：工作区基本干净，`git status` 仅两个未跟踪文件：`.env.itest`（测试栈随机密钥，勿外传）和 `BACKUP-NOTES-20261229.md`。所有功能和实验产物都未提交到官方分支。
- **核心结论**：Redteam MCP 自主链路已在本机隔离环境跑通；2026-12-30 对两台在线靶机（Metasploitable2 `MSF2_IP`、Kali `KALI_IP`）完成验收任务并产出 2 条 critical Finding；第三台 Win10 `WIN_IP` 当前网络不可达，流程以 negative result 正确收尾，未伪造 Finding。

### 我最想请评审者回答的 8 个问题（详见第 8 节）

1. 把 Nmap + Docker CLI + VulnKB 放在宿主机 sidecar（MCP bridge）的架构安全边界是否合理？有没有更稳的部署/隔离方式？
2. MCP 工具表面和 scope/风险层级校验是否有绕过面？模板风险分级是否可信？
3. 候选漏洞匹配到 Nuclei 模板的精度/召回如何评估和改进？
4. 非 HTTP 证据（原始 TCP/telnet/SMB）目前没有 traffic snapshot 绑定，统一证据模型怎么做？
5. 能力目录、受控 artifact 供应链、能力账本/攻击链提示的设计是否成立，优先级如何？
6. 零批次 Nuclei 计划、主机不可达、负结果等状态语义是否合理？
7. 28 个单测之外，应该优先补哪些集成测试、并发/持久化测试和 CI？
8. 下一步应该先做什么、哪些不该做？

---

## 1. 项目位置、版本与阅读入口

### 1.1 路径

| 内容 | 路径 |
|---|---|
| 项目工作区 | `ARTEX-Intranet-Offense` |
| 上游官方源克隆 | `ARTEX-upstream` |
| 官方 0.7.2 运行副本 | `ARTEX-upstream-0.7.2` |
| 当前隔离测试栈 | Docker project `artex-intranet-offense-test`（面板 18787/18788） |
| 备份（测试前/复制前） | `_backup\ARTEX-Intranet-Offense-20261230-before-redteam-merge` |
| 昨晚 U 盘备份 | `G:\内网artex\ARTEX-Intranet-Offense-Updated-20261229`（U 盘盘符可能变化） |

### 1.2 Git 提交历史（比 baseline 多出的 12 个提交）

```
4b7fff4 feat(redteam): add capability ledger and attack-chain hints
8174e25 feat(redteam): add controlled capability artifact sync
a6bbcfe feat(redteam): add capability catalog and gap requests
05c216a feat(redteam): add bounded operator-mapped L2 gateway isolation
58c5178 feat(redteam): allow explicitly authorized lab availability tests
dac544e docs(redteam): record isolated independent verification and egress proxy fix
c6db94a docs(redteam): record isolated Docker sandbox validation
d7d7719 feat(redteam): add authenticated MCP bridge for autonomous agent loop
2fd5c00 fix(redteam): scope NSE off-broadcast and tighten CPE version matching
3fc3738 feat(redteam): add Nuclei validation loop and campaign state
98f5f33 feat(redteam): add Nmap scanner node and VulnKB correlation pipeline
048f0da feat(redteam/vulnkb): index Nuclei template metadata
739f3bf baseline: ARTEX v0.7.2 intranet-offense snapshot
```

### 1.3 建议评审者优先阅读的文件

1. `docs/REDTEAM-FORK-PLAN-20261229.md`（31.8 KB，原始设计计划 v2 Nuclei-first）
2. `redteam/PROGRESS.md`（16.5 KB，M0–M7 进度、实测记录、数字指标）
3. `redteam/README.md`（15.0 KB，总体说明）
4. `redteam/UPSTREAM.md`
5. `redteam/bridge/README.md` + `redteam/bridge/server.py`（88 KB，MCP 桥本体）
6. `skills/redteam-intranet/SKILL.md`（10.8 KB，Agent playbook）
7. `redteam/capabilities/README.md` + `catalog.json` + `sync_capabilities.py`
8. `redteam/chain/README.md` + `attack_chain.py` + `attack_rules.json`
9. `redteam/vulnkb/schema.sql` + `match_assets.py` + `import_*.py` + `version_utils.py`
10. `redteam/nuclei/plan_nuclei.py` / `run_nuclei.py` / `parse_results.py`
11. `Dockerfile.worker.intranet` + `docker-compose.intranet-offense.yml`
12. `docs/CURRENT-STATE-FOR-REVIEW-20261230.md`（本文件）

---

## 2. 目录与关键组件

```
redteam/
├─ scan-node/         Nmap 扫描节点（nmap_runner.py、nmap_normalize.py）
├─ vulnkb/            VulnKB 导入器、匹配器、schema、SQLite 数据（data/vulnkb.sqlite，约 1.13 GB，git 忽略）
├─ nuclei/            Nuclei 计划/执行/结果解析（plan_nuclei.py、run_nuclei.py、parse_results.py），runs/ 产物
├─ campaign/          Campaign / Planner 状态层（campaign.py）
├─ bridge/            MCP Streamable HTTP 桥（server.py），启动/注册脚本，state/ 审计与 token
├─ capabilities/      能力目录、缺口请求、受控同步器、demo-pack、installed/ 与 state/
├─ chain/             主机能力账本、攻击规则与 attack_chain.py
├─ examples/          合成/自测样本
├─ scans/             运行时扫描产物（git 忽略）
├─ .venv/             本机 Python 3.14.7 虚拟环境（git 忽略）
├─ PROGRESS.md         进度与实测记录
├─ README.md
└─ UPSTREAM.md
skills/
├─ intranet-assessment/SKILL.md   （上一阶段新增）
└─ redteam-intranet/SKILL.md      （本阶段新增，front matter 含 `mcps: redteam-intranet`）
Dockerfile.worker.intranet         （worker 镜像加入 Nuclei/离线模板/两个技能）
docker-compose.intranet-offense.yml（派生 worker/runner、共享数据卷、技能 seed 服务）
docs/
├─ REDTEAM-FORK-PLAN-20261229.md
├─ INTRANET-OFFENSE-RESEARCH.md
└─ CURRENT-STATE-FOR-REVIEW-20261230.md
```

---

## 3. 系统架构

```
┌──────────────────────────────────────────────────────────────┐
│ ARTEX Panel/Planner/Worker（Docker sandbox 或原生）           │
│   - planner 与 worker 均绑定了 redteam-intranet 技能 + MCP    │
│   - Skill(redteam-intranet) → SearchExtraTools → Execute     │
└───────────────────────┬──────────────────────────────────────┘
                        │ MCP Streamable HTTP（Bearer token）
                        │ 通过 host.docker.internal:8791/mcp
                        ▼
┌──────────────────────────────────────────────────────────────┐
│ redteam-intranet MCP bridge（宿主机 sidecar，Python）         │
│  redteam/bridge/server.py                                     │
│  ├─ redteam_nmap_scan        (host Nmap，scope 校验，固定参数) │
│  ├─ redteam_match_assets     (离线 VulnKB 匹配)               │
│  ├─ redteam_plan_nuclei      (候选 CVE → 模板/批次，层级过滤)  │
│  ├─ redteam_run_nuclei       (docker run artex-worker-intranet)│
│  ├─ redteam_get_evidence     (命中、哈希、有界请求/响应摘录)   │
│  ├─ redteam_campaign_sync/status                             │
│  ├─ redteam_l2_isolate / restore  (单目标限时 ARP 隔离，自动恢复)│
│  ├─ redteam_capabilities                                     │
│  ├─ redteam_request_capability                               │
│  ├─ redteam_record_capability                                │
│  └─ redteam_attack_state     (能力账本 + unlocked_chains)     │
│                                                              │
│  策略均由操作者环境变量/启动参数给定，模型不能覆盖：          │
│  REDTEAM_ALLOWED_SCOPES / REDTEAM_ALLOWED_TIERS /            │
│  REDTEAM_MAX_TARGETS / REDTEAM_MAX_PORTS / 限速/超时          │
└──────────────────────────────────────────────────────────────┘
                        │
                        ▼
   数据/产物：
   - redteam/vulnkb/data/vulnkb.sqlite（SQLite，约 1.13 GB）
   - redteam/scans/<scan_id>/service.xml / service.normalized.json
   - redteam/vulnkb/data/<scan_id>-candidates.json
   - redteam/nuclei/runs/<scan_id>-plan.json 与 <run_id>/
   - redteam/bridge/state/audit.jsonl、bridge-token.txt（不提交）
```

### 3.1 13 个 MCP 工具（当前 bridge 报告）

| 工具 | 作用 |
|---|---|
| `redteam_nmap_scan` | 目标 IP/IP 列表 + profile/ports；scope 校验、固定 NSE/参数、限速 |
| `redteam_match_assets` | 用离线 VulnKB 匹配 Nmap 资产，返回候选 CVE、置信度、阶段、模板/EDB 线索；`unmatched_services` 作为人工线索 |
| `redteam_plan_nuclei` | 仅从候选 CVE 选模板，按风险层级/批次生成计划；`forbidden-auto` 永不入选 |
| `redteam_run_nuclei` | 在 Docker 的 `artex-worker-intranet:0.7.2`（Nuclei v3.11.1）执行计划；写 JSONL、命令、stderr、标准化结果与证据 |
| `redteam_get_evidence` | 取回命中、请求/响应/raw line 的 SHA-256、有界摘录 |
| `redteam_campaign_sync` | 从观测事实刷新 Campaign 状态（host 状态机） |
| `redteam_campaign_status` | 宿主状态、候选/证据数量、近期状态变化 |
| `redteam_l2_isolate` / `redteam_l2_restore` | 只对操作者显式映射的单目标做限时网关 ARP 隔离并自动恢复；不碰网关/其他主机 |
| `redteam_capabilities` | 查询 18 条能力目录（11 available / 7 missing） |
| `redteam_request_capability` | 对缺失能力提交带目标/理由的审计请求，不下载/安装任何东西 |
| `redteam_record_capability` | 记录 host 能力（verb/object/evidence_ref/status）到账本 |
| `redteam_attack_state` | 返回每主机已持有能力以及基于确定性规则的 `unlocked_chains` |

### 3.2 技能驱动的自主循环（`skills/redteam-intranet/SKILL.md`）

```
redteam_nmap_scan → redteam_match_assets → redteam_plan_nuclei →
redteam_run_nuclei → redteam_get_evidence → 独立验证 →
report_finding / redteam_record_capability → campaign_sync/status →
redteam_attack_state（仅在已验证能力基础上给下一步提示）
缺失能力：先 redteam_capabilities → redteam_request_capability
```

关键约定：
- `Nuclei` 命中永远是 `observed_unverified` 线索，不是 confirmed finding，更不是 exploited。
- 能力账本只有 `verified` 且 `evidence_ref` 非空的能力参与 `unlocked_chains`；`claimed` 只展示，不授予能力。
- 模板风险层级：`safe-auto` 默认；`needs-approval` 需操作者在 bridge 显式允许（隔离实验室/明确批准）；`forbidden-auto` 永不被选择。
- 只有在操作者明确授权的隔离实验室可用性测试场景才允许有界、可恢复的资源耗尽测试（Slowloris/slow POST 等）；L2 隔离仅限显式映射单目标。
- 模型不能传任意 Nmap/Nuclei 参数、可执行路径、镜像、输出路径或绕过 bridge 的 CLI。

### 3.3 数据与能力账本

- VulnKB 数据规模（来自 PROGRESS 实测）：
  - Nuclei 模板元数据：**13,897** 个模板（来自 worker `artex-worker-intranet:0.7.2` 镜像中的 `/opt/nuclei-templates`）
  - NVD 2.0 feeds（2002–2026）：**455,214** 条 CVE、**2,718,624** 条 CPE range（331,538 条 CVE 带 vulnerable CPE）
  - ExploitDB CSV：47,182 行 → **46,710** 条唯一 EDB、**33,565** 条 CVE↔EDB 映射（28,160 个唯一 CVE）
  - 匹配器修正：仅用 `part in ('a','h')` 匹配服务，跳过无界/范围版本猜测，wildcard CPE 命中降为 medium；Metasploitable2 上得到 324 候选/323 唯一 CVE（high 300、medium 24；带模板 10、带 EDB 43），与早先误报 5015 条形成对比。
- 能力目录：18 条；missing（7）：`recon.wordlist_fuzz`、`ad.ldap_enum`、`ad.kerberos_enum`、`credential.password_spray`、`lateral.smb`、`post.pivot`、`report.attack_mapping`。
- 受控同步器：只接受 `artifacts.json` allowlist 中的 artifact，HTTPS/file 源、强制 SHA-256、安全解包（拒绝路径穿越/符号链接/设备文件/超限）、版本化安装、历史/回滚；目前只做过本地 `demo-pack` 烟雾测试，尚无真实工具 artifact。
- 攻击链规则：6 条确定性规则（shell→pivot/credential、valid_credentials→SMB lateral、http_endpoint→content discovery、domain_network_access→AD Kerberos、execute_command→privilege escalation 等），见 `redteam/chain/attack_rules.json`。

---

## 4. 本次公司机器验收（2026-12-30）

### 4.1 测试环境

- 测试面板：`artex-intranet-offense-test`，仅监听 `127.0.0.1:18787`（HTTP）和 `18788`（录制代理）。
- 官方运行部署 `127.0.0.1:8787/8788` 未修改。
- Worker 镜像 `artex-worker-intranet:0.7.2` 重新构建，内置两个技能（`intranet-assessment`、`redteam-intranet`）以及 Nuclei v3.11.1 + 离线模板。
- MCP bridge：宿主机 `0.0.0.0:8791/mcp`，`REDTEAM_ALLOWED_SCOPES=KALI_IP/32,WIN_IP/32,MSF2_IP/32`，`REDTEAM_ALLOWED_TIERS=safe-auto,needs-approval`；面板注册的 MCP `redteam-intranet`（id 3）发现 13 个工具；绑定到 planner 与 worker 的可见性，技能可见。
- 使用宿主机 Nmap 7.98（`C:\Program Files (x86)\Nmap\nmap.exe`）、Docker Desktop 29.9.1；模型为测试用 DeepSeek 配置（密钥不在此文档/U 盘）。
- 28 个 Python 单元测试（unittest）通过：vulnkb 6、scan-node 3、nuclei 3、campaign 1、bridge 9、capabilities 4、chain 2。

### 4.2 任务 #3 `redteam-lab-20261230`（成功验收）

- 状态：**done**，**7/7 goals met**，9 intents done；开始/完成时间 2026-12-30 01:04–01:12 UTC（约 8 分钟）。
- 授权范围：`MSF2_IP/32`、`KALI_IP/32`（Win10 当时未放入范围）。
- 产出 Finding：2 条（均为 `critical`、平台状态 `pending` 待人工确认）：
  - 平台 Finding **#10**：`Unauthenticated root bindshell on 1524/tcp ('Metasploitable root shell')`，报告 12,150 字节，`evidence_version=0`。
  - 平台 Finding **#11**：`vsftpd 2.3.4 backdoor (CVE-2011-2523) yields unauthenticated root shell on 6200/tcp`，报告 13,931 字节，`evidence_version=0`。
- `evidence_version=0` 的原因：这两条是原始 TCP（1524 / 21→6200）证据，HTTP 录制代理只索引 HTTP，因此没有 `finding_traffic_bindings` / traffic snapshot；证据保存在平台 fact 记录、报告正文、唯一 marker 与 transcript SHA-256 中。

#### 4.2.1 `MSF2_IP`（Metasploitable2）

| 项 | 结果 |
|---|---|
| Nmap service 扫描 | scan_id `rt-20261230-010525-5c43bf`；1 host up；**23 个开放 TCP 服务** |
| 代表性服务 | 21 vsftpd 2.3.4；22 OpenSSH 4.7p1；23 telnetd；25 Postfix；53 BIND 9.4.2；80 Apache 2.2.8；111 rpcbind；139/445 Samba；512/513/514 r-服务；1099 JRMP；1524 `bindshell 'Metasploitable root shell'`；2049 NFS；2121 ProFTPD 1.3.1；3306 MySQL 5.0.51a；5432 PostgreSQL 8.3.x；5900 VNC；6000 X11；6667 UnrealIRCd；8009 AJP13；8180 Tomcat/Coyote 1.1 |
| VulnKB | **324 候选 / 323 唯一 CVE**（high 300 / medium 24；带 Nuclei 模板 10，带 EDB 43，未匹配服务 15） |
| Nuclei 计划 | 4 批 / 9 模板（direct-node 3 批 + worker-http-proxy 1 批；safe-auto 与 needs-approval 混合） |
| Nuclei 执行 | 第一次运行因环境问题全部批次失败（见第 5 节）；修复后重跑：run_id `rt-20261230-010525-5c43bf-run-20261230-010911-67d1`，25.5 秒，4 批全部成功，**2 条命中** |
| Nuclei 命中 | `CVE-2015-1419`（vsftpd ≤3.0.2 access restriction bypass，medium，21/tcp，observed_unverified）；`CVE-2011-2523`（VSFTPD 2.3.4 backdoor，critical，matched 6200/tcp，observed_unverified，摘录显示 `/etc/passwd` 输出） |
| Campaign | `nuclei_observed`；open_ports=23、candidate_count=324、evidence_count=2 |
| 独立复核 | Agent 经任务 SOCKS5 egress（`artex-egress-3:1080`）只读复核：1524/tcp 返回 `uid=0(root) gid=0(root)` + 唯一 marker `I91-ARTEX-ab0f8d815715`，另一 intent 复验 `I98-ARTEX-89411d0f2fa3`；21/tcp `USER anonymous:)` / `PASS x` 触发后，6200/tcp root shell 返回 `uid=0(root)` + 唯一 marker `I92-ARTEX-a53f423531bf` |
| 能力账本 | `redteam_record_capability` 写入 `uid0_shell`（host `MSF2_IP`，status=verified，evidence_ref 引用 finding_id=10/11 与 facts #94/#96/#100）；`redteam_attack_state`：verified_capabilities=1，**unlocked_chains=2**：`post.pivot.from-shell`、`credential.access.from-shell` |
| 能力缺口 | `ad.kerberos_enum` 请求 → `operator_action_required`，request_id `capreq-20261230-010558-adeecc` |

> 备注：vsftpd 后门会在靶机 6200/tcp 上留下 bind shell 进程；测试后建议对 Metasploitable2 做快照恢复/重启以保持干净状态。

#### 4.2.2 `KALI_IP`（Kali，Apache 静态页）

| 项 | 结果 |
|---|---|
| Nmap service 扫描 | scan_id `rt-20261230-010503-b2d1d3`；1 host up；**1 个开放端口：80/tcp Apache httpd 2.4.71 Debian** |
| HTTP 根页面 | Debian Apache2 默认静态页（`/var/www/html/index.html` 类默认页），低噪声只读探测 |
| VulnKB | **11 条 medium 候选**（0 条带 Nuclei 模板，4 条带 EDB 线索） |
| Nuclei 计划/执行 | 0 批 / 0 模板；`redteam_run_nuclei` 返回 `invalid_state`（“Nuclei plan has no batches; review manual leads instead of running an empty scan”）；无 run_id/evidence |
| Campaign | `candidate_found`；无新 finding |
| 能力请求 | 无（与 `MSF2_IP` 共用 capability 目录调用；针对 `MSF2_IP` 提交了 ad.kerberos_enum） |

#### 4.2.3 任务 #3 的 Nuclei 证据摘要

- `redteam_get_evidence` 返回 `evidence_returned=2`，两条均为 `observed_unverified`，有 `request_sha256` / `response_sha256` / `raw_line_sha256`。
- 命中批 b0001 目标 `MSF2_IP:21`（direct-node 路径）；`CVE-2015-1419` 与 `CVE-2011-2523` 同批。
- 未命中批次 b0002（2121 ProFTPD）、b0003（22 OpenSSH）、b0004（80 Apache）均为 0 结果——Agent 明确写明“这不证明安全，可能是未命中或模板不匹配”。

### 4.3 任务 #4 `redteam-win10-20261230`（目标当前不可达，负结果收尾）

- 状态：**done**，**5/5 goals met**，开始/完成 2026-12-30 02:41–02:48 UTC。
- 授权范围：仅 `WIN_IP/32`（Win10；操作者给出的地址）。
- 结果：
  - `redteam_nmap_scan`（默认 service profile，scan_id `rt-20261230-024128-2142e3`）与显式 `ports=80` 重试（scan_id `rt-20261230-024143-f0e7e2`）均：`hosts_up=0`、`hosts_down=1`、`services_open=0`。
  - `redteam_match_assets`：0 服务、0 候选；`redteam_plan_nuclei`：0 批；`redteam_run_nuclei`：`invalid_state`（无批次）；`redteam_get_evidence`：`not_found`；campaign 只有 init、hosts=0。
  - 通过任务 egress 代理对 `WIN_IP` 的 HTTP GET/HEAD（80、443、8080、8000、8888）全部超时、0 字节；宿主机 `curl` 与面板容器 HTTP GET 也超时；宿主机 ICMP 也不通。
  - **没有写 Finding**（Agent 把 fact #114/#115/#118/#120/#121 明确记录为 negative/not-defect）。
  - 能力目录：18 条（11 available / 7 missing）；调用 `redteam_request_capability` 申请 `ad.ldap_enum` → `operator_action_required`，request_id `capreq-20261230-024133-a6d752`；未下载/安装任何东西。
  - 最终结论：Win10 当前不可达（需确认虚拟机是否已启动完成、VMnet8/NAT 网络、Windows 防火墙；10:40 左右面板容器一度显示 80/tcp TCP connect 成功，但所有 HTTP 请求均超时，随后也全部超时）。范围已加入 bridge，待 VM 可访问后可直接重跑。

### 4.4 测试面板中其他任务（历史基线，供上下文）

- 任务 #1 `try-intranet-assessment`（2026-12-29）：Struts2 CVE-2017-5638，critical Finding #1、报告 13,134 字节、`evidence_version=1`、3 条 HTTP 流量绑定（proof/baseline/supporting）。
- 任务 #2 `try-metasploitable-2`（2026-12-29，`TARGET_IP`）：24 端口/9 个 Finding（含 1524 root shell、telnet+sudo、Tomcat 默认口令、Samba CVE-2007-2447 等），详见 `redteam/PROGRESS.md`。
- 本次新增的 redteam 内容在同一个测试面板 DB 中（任务 #3/#4），但测试 DB/流量不随仓库提交；运行态数据在 Docker volume 里。

---

## 5. 本次测试发现并处理的问题（环境事项，未必是代码缺陷）

1. **`.venv` 迁移问题与 Low 完整性级别**
   - 从 U 盘复制来的项目文件继承了 `Low Mandatory Level`（`C:\projects` 工作区本身是 Low 完整性）。
   - 最初的现象：`redteam_run_nuclei` 的 4 个批次在 0.15 秒内全部失败，stderr 为 `permission denied while trying to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine`。排查发现：直接用 PowerShell 的 `docker` 成功，但由项目 `.venv` 的 Python 子进程调用 Docker 就失败——因为 `.venv\Scripts\python.exe` 标记为 Low 完整性（``icacls` 显示 `Mandatory Label\Low Mandatory Level`），低完整性进程无法打开 Docker Desktop 命名管道。
   - 处理：用本机 Python 3.14.7 重建 `redteam\.venv`（PyYAML 6.0.5、pytest 9.2.0），并执行 `icacls redteam\.venv /setintegritylevel Medium /T /C`。之后 `subprocess.run(['docker',...])` 正常返回 Docker 29.9.1；重启 bridge 并 resume 被暂停的 intent #83 后，`redteam_run_nuclei` 成功（25.5 秒，2 条命中）。
   - 后续提醒：如果在本工作区重新创建/复制 `.venv`，需再次将其完整性级别设为 Medium；这是当前 DSH 工作区/Windows 环境的特定属性，不是 Redteam 代码逻辑。**该限制也可能是外部评审值得关注的部署问题：项目在受限工作区中运行时，子进程的完整性级别会影响其访问 Docker 等宿主资源的能力。**
2. **PowerShell 执行策略**：`start-bridge.ps1`/`register-mcp.ps1` 在本机默认策略下被拒绝，需用 `powershell.exe -NoProfile -ExecutionPolicy Bypass -File ...` 运行（README 已用 `pwsh -ExecutionPolicy Bypass` 示例）。
3. **demo-pack 旧绝对路径**：从 U 盘复制后，`redteam/capabilities/state/installed.json` 中 demo-pack 的安装路径仍指向 `E:\内网artex\...`，已改为当前项目下路径（该 state 文件被 git 忽略）。
4. **摘要 fact 的来源校验摩擦**：Agent 用 heredoc/临时文件“加工”后的总结作为 `tool_output` 写回时，平台 provenance 校验会将其判为 unverified；因此 Planner 额外派发了 reconciliation intents（#104、#121）重新用工具输出直接写回。功能链没失败，但增加了轮次。这可能值得从技能/提示词或平台 provenance 逻辑两侧讨论。

---

## 6. 当前运行状态（评审时可能想知道）

- 测试面板容器：`artex-intranet-offense-test-artex-1`（18787/18788）、postgres、runner 仍在运行；官方 `artex-baarai-*`（8787/8788）未动。
- MCP bridge 仍在后台运行（`0.0.0.0:8791`，scope 覆盖三个实验目标（运行时占位 `KALI_IP`/`WIN_IP`/`MSF2_IP`），tiers `safe-auto,needs-approval`；token 在 `redteam/bridge/state/bridge-token.txt`，不在此文档）。
- 测试面板里任务 #1–#4 均 `done`。任务 #3、#4 的节点/证据/报告保存在测试 DB 和 `redteam/` 运行目录（`scans/`、`nuclei/runs/`、`vulnkb/data/`、`bridge/state/`）。
- 面板登录凭据、bridge token、`.env.itest`、API Key 都不在 git，也没有写入本文档；不要把它们发给 ChatGPT/外部评审。
- `.venv` 现在是本机 Python 3.14.7；之前旧的 3.14.2 venv 已删除。
- 2026-12-30 未创建新的 git 提交；`git status` 仅 `.env.itest` 和 `BACKUP-NOTES-20261229.md` 未跟踪。

---

## 7. 关键文件（评审者如需抽样阅读）

| 相对项目路径 | 说明 |
|---|---|
| `docs/REDTEAM-FORK-PLAN-20261229.md` | 计划 v2（Nuclei-first）与阶段划分 |
| `redteam/README.md` / `PROGRESS.md` | 总说明与逐里程碑实测记录 |
| `redteam/bridge/server.py`（约 1,957 行） / `bridge/README.md` | MCP bridge 实现、认证、scope/tier 校验、13 个工具 |
| `redteam/scan-node/nmap_runner.py` / `nmap_normalize.py` | 固定参数 Nmap（`-Pn -n -sV`，轻量 NSE，`--max-rate`）、XML 归一化 |
| `redteam/vulnkb/schema.sql` / `match_assets.py` / `version_utils.py` | VulnKB schema、NVD CPE 版本匹配逻辑 |
| `redteam/vulnkb/import_nuclei_templates.py` / `import_nvd.py` / `import_exploitdb.py` | 数据导入器与报告 |
| `redteam/nuclei/plan_nuclei.py` / `run_nuclei.py` / `parse_results.py` | 模板选择、风险层级过滤、Docker Nuclei 执行、hash 证据 |
| `redteam/campaign/campaign.py` | host 状态机与 `campaign_host`/`campaign_step`/`campaign_scan` |
| `redteam/capabilities/catalog.json` / `sync_capabilities.py` / `README.md` | 能力目录、缺口请求、受控 artifact 同步器（SHA-256/解包/回滚） |
| `redteam/chain/attack_chain.py` / `attack_rules.json` / `README.md` | `host_capability`、6 条确定性规则、`unlocked_chains` |
| `skills/redteam-intranet/SKILL.md` | Agent playbook（MCP-first，验证与能力账本规则） |
| `Dockerfile.worker.intranet` / `docker-compose.intranet-offense.yml` | 派生 worker 镜像（Nuclei/模板/两个技能）、runner/共享卷/技能 seed |
| `docs/INTRANET-OFFENSE-RESEARCH.md` | 前期 GitHub 工具调研（Nuclei/Nmap/NetExec/BloodHound/Greenbone 等） |

---

## 8. 想请 ChatGPT / 外部评审重点审阅的问题

### A. 架构与安全边界
1. MCP bridge 作为**宿主机 sidecar**，拥有 Nmap 执行、Docker CLI 访问和完整 VulnKB；同时为了 Docker 内面板访问绑定了 `0.0.0.0:8791`，只靠 Bearer token 保护。威胁模型是否可接受？若被受侵的 worker/提示注入引导，模型能对 bridge 发起哪些调用（见工具 schema）？有没有必要改成更严格的 localhost/Unix socket + 反向隧道/一次性 token/独立受限服务账号？是否应把 Docker socket 能力从 bridge 进程中进一步拆分？
2. `REDTEAM_ALLOWED_SCOPES` 只在 bridge 校验，但 ARTEX 任务本身还有 scope/egress。bridge 的 `scan_id` 是不透明标识但由 bridge 生成；请检查路径/ID 校验、state 目录写入、`include_excerpts` 数据量、超时等是否有注入/资源攻击面（server.py 是否会把任意目标、URL 或命令带入子进程？）。
3. `redteam_l2_isolate` 通过网关 ARP 映射隔离单目标——请评估 ARP 缓存污染/恢复的可靠性、并发与失败恢复、IPv6/多网卡边界、误伤网关风险；它是否应作为一个独立受控插件而非默认 MCP 工具？
4. 运行时把 `host.docker.internal:8791` 暴露给 worker 的网络策略是否必要？能否换成只由 panel 转发 MCP 调用，worker 无法直连 sidecar？这样是否更易做审计/审批？

### B. 数据、匹配与检测质量
5. VulnKB 匹配主要基于 Nmap 产品/版本/CPE；已知它跳过 `3.X-4.X` 这类范围版本、排除 OS CPE、对无 CPE 服务（如 1524 `bindshell`）只能作为 unmatched manual leads。请评估：
   - NVD CPE 版本区间匹配（`versionStartIncluding` 等）和 wildcard 处理是否还有系统性问题？
   - 如何度量候选精度/召回、减少误报，尤其在 Nmap 版本不精确或 backport 的 Linux 发行版上？
   - 模板元数据/tag 到风险分级的映射是否可能误标？哪些模板应列入 `forbidden-auto`？
6. `redteam_plan_nuclei` 把候选 CVE 直接映射到 Nuclei 模板。CVE 很多、模板很少（`MSF2_IP` 上 324 候选只选出 9 模板/4 批）；Kali 上 11 候选、0 模板。请建议如何系统性提高覆盖率（如 EDB→模板映射、版本/产品模板、手工 lead 队列），同时避免把全量模板集当默认扫描。
7. Nuclei 在 Docker 中运行时会带入 `-dut`（禁用未签名模板）、`-duc -ni -nc` 等固定参数；请审阅这些参数和证据保留（JSONL、request/response hash、raw line hash）是否足够可复核；以及 `observed_unverified` 到 `report_finding` 的人工/Agent 分界是否清晰。

### C. 证据模型与结果语义
8. 当前非 HTTP 协议（原始 TCP、telnet、SMB、LDAP 等）不会进入 HTTP MITM 流量索引，因此 1524/vsftpd Finding 的 `evidence_version=0`、无 `finding_traffic_bindings`；它们依赖平台 facts、唯一 marker、report 正文与 transcript SHA-256。请建议一个跨协议的统一证据模型（例如 transcript blob hash + 可选 pcap/原始流快照 + 证据类型/role 绑定），如何在现有 ARTEX `finding_traffic_bindings` / `traffic_evidence_snapshots` 上扩展最小改动？
9. 零批次 Nuclei 计划时 `redteam_run_nuclei` 返回 `invalid_state`（Kali 的 0 模板场景）；主机不可达时 Nmap `hosts_up=0` 被作为负结果记录。请评估这些 API 语义是否合理：应该返回“无操作成功、覆盖缺口”、单独的 `skipped_no_templates` / `unreachable` 状态，还是保持失败让 Planner 以覆盖缺口处理？对 Agent 来说哪种更不容易误判目标“安全”？
10. Campaign 状态机目前 `discovered → fingerprinted → candidate_found → nuclei_observed`，`verified/exploited/controlled` 需额外证据；请检查状态迁移是否应记录在 `campaign_step`、如何回滚/重放；当前 host 状态与平台 finding 状态（pending/confirmed）之间有没有冲突或双账本？

### D. 能力目录、供应链与攻击链
11. 能力目录有 7 个 missing（`ad.ldap_enum`、`ad.kerberos_enum`、`credential.password_spray`、`lateral.smb`、`post.pivot`、`recon.wordlist_fuzz`、`report.attack_mapping`）。在加入 NetExec/Impacket/Certipy 等真实 artifact 时，allowlist + SHA-256 + 安全解包 + 版本化/回滚的同步器是否足够？是否需要签名、SBOM、许可证合规检查、Windows Defender 已知误报处理、运行沙箱（不能只解包到 host）？
12. `host_capability` 的 verb/object 词表和 6 条 `attack_rules.json` 规则请帮审阅：`uid0_shell` / `valid_credentials` / `execute_command` / `http_endpoint` / `domain_network_access` 等语义是否自洽？`unlocked_chains` 只作提示、不自动执行，这样够安全吗？如何防止规则组合给出错误/危险的下一步建议？
13. 能力账本“verified 且 evidence_ref 非空才计入”的约束目前依赖 `redteam_record_capability` 工具实现；请检查是否存在 evidence_ref 可伪造或跨 host/跨 campaign 复用的问题；证据引用格式未强结构化时如何演进。

### E. 测试、并发与运维
14. 28 个 unittest 覆盖各模块；MCP/Nmap/Nuclei 真实链路依赖手工集成测试。请建议优先补哪些测试：
    - fake Nmap/Nuclei/Docker 边界；
    - scope 拒绝、路径穿越、参数注入、token 认证；
    - SQLite（1.13 GB VulnKB）在 bridge/tools 并发下的锁与性能；
    - scan_id/run_id 并发、崩溃恢复、幂等；
    - Windows/Linux 路径与进程差异；以及 CI 可行方案。
15. `redteam/bridge/server.py` 是单文件约 1957 行、标准库 HTTP server；请评估将其拆分、使用成熟 MCP/ASGI 框架、以及长期把工具放进 Go 核心里 vs 保持 Python sidecar 的取舍。
16. 当前 `redteam-intranet` 技能与平台 provenance 校验之间出现“总结 fact 必须直接来自工具输出而非 shell 加工”的摩擦（额外 1–2 个 reconciliation intents）；请建议是改技能提示词还是改平台 provenance 规则、是否值得优化。

### F. 下一步优先级
17. 如果只能再投入两天，您建议优先：补 Windows/AD 能力与 SMB/LDAP/Nmap NSE？统一证据模型？修零批次/不可达语义？补集成测试与 CI？收窄 bridge 部署边界？还是先清理/合并文档与架构、不要继续加功能？
18. 有哪些您会直接标记为 **blocking / 不应上线** 的问题？

---

## 9. 复现与运行参考（不含密钥）

```powershell
cd ARTEX-Intranet-Offense

# 1) 单元测试（venv 必须为 Medium 完整性，见第 5 节）
$py = 'redteam\.venv\Scripts\python.exe'
& $py -m unittest discover -s redteam\vulnkb\tests
& $py -m unittest discover -s redteam\scan-node\tests
& $py -m unittest discover -s redteam\nuclei\tests
& $py -m unittest discover -s redteam\campaign\tests
& $py -m unittest discover -s redteam\bridge\tests
& $py -m unittest discover -s redteam\capabilities\tests
& $py -m unittest discover -s redteam\chain\tests

# 2) 启动 MCP bridge（操作者设置 scope/tier；token 自动读取/生成 state/bridge-token.txt）
powershell.exe -NoProfile -ExecutionPolicy Bypass -File redteam\bridge\start-bridge.ps1 `
  -Scopes "KALI_IP/32,WIN_IP/32,MSF2_IP/32" `
  -AllowedTiers "safe-auto,needs-approval" -BindAddress 0.0.0.0 -Port 8791

# 3) 注册到 ARTEX（需要用环境变量传入本地面板管理员密码，不要把密码写进脚本/文档）
$env:ARTEX_PASSWORD = '<ARTEX admin password>'
powershell.exe -NoProfile -ExecutionPolicy Bypass -File redteam\bridge\register-mcp.ps1 `
  -ArtexUrl "http://127.0.0.1:18787" -McpUrl "http://host.docker.internal:8791/mcp" -Agents planner,worker
```

面板：`http://127.0.0.1:18787`（测试栈）。任务 #3 `redteam-lab-20261230`、任务 #4 `redteam-win10-20261230` 可在面板查看；登录信息仅在本机。

---

## 10. 当前限制 / 非目标（供评审判断范围）

- `report_finding` 产出的 Finding 状态是平台 `pending`，需人工确认；测试面板的 Finding 数量不代表已修复/已确认漏洞。
- 没有 AD/域环境；Win10 `WIN_IP` 当前不可达，未做 Windows/AD 主机实测；NetExec/Impacket/Certipy 等能力不在当前镜像/目录中（7 个 missing 之一），同步器仅验证过 demo-pack。
- 没有实现跨协议流量证据绑定、pcap 采集或网络 IDS。
- 没有自动化 CI 端到端靶场测试；本次是人工运行隔离栈 + 3 台 VMware 靶机（`MSF2_IP`/`KALI_IP`/`WIN_IP`）。
- 生产部署需要：改写 `.env`（POSTGRES_PASSWORD、ARTEX_RUNNER_TOKEN 等随机值）、管理员 `/setup`、模型 Key、bridge token、防火墙/监听地址策略、审批/turbo 策略；这些都没有写进 git 或本文档。
- 本仓库来自 v0.7.2 快照的独立 git 历史（`739f3bf` 是孤儿基线），与上游 `BaaRai/ARTEX` 历史不共享。合并回上游/提交 PR 前需要确定分支策略。
- 本文档所列代码与实测结果来自 2026-12-30 当前工作区；如后续继续改动，请以新的 git 提交/日志为准。

---

## 11. 上传给 ChatGPT 时建议附带的文件（避免上传敏感文件）

建议上传：

- `docs/CURRENT-STATE-FOR-REVIEW-20261230.md`（本文件）
- `docs/REDTEAM-FORK-PLAN-20261229.md`
- `redteam/README.md`、`redteam/PROGRESS.md`、`redteam/UPSTREAM.md`
- `redteam/bridge/README.md`、`redteam/bridge/server.py`
- `skills/redteam-intranet/SKILL.md`
- `redteam/capabilities/README.md`、`catalog.json`、`sync_capabilities.py`
- `redteam/chain/README.md`、`attack_chain.py`、`attack_rules.json`
- `redteam/vulnkb/schema.sql`、`match_assets.py`、`version_utils.py`、`import_nvd.py`、`import_exploitdb.py`、`import_nuclei_templates.py`
- `redteam/nuclei/plan_nuclei.py`、`run_nuclei.py`、`parse_results.py`
- `redteam/scan-node/nmap_runner.py`、`nmap_normalize.py`
- `Dockerfile.worker.intranet`、`docker-compose.intranet-offense.yml`

**不要上传**：

- `.env` / `.env.itest` / `.env.example`（示例可另当别论，但 `.env.itest` 含随机口令）
- `redteam/bridge/state/`（含 `bridge-token.txt`、`audit.jsonl`、日志、请求记录）
- `redteam/.venv/`
- `redteam/vulnkb/data/vulnkb.sqlite`（1.13 GB）及其它运行态大数据
- `redteam/scans/`、`redteam/nuclei/runs/`（含实验目标和运行产物，若需可先脱敏）
- 任何平台模型配置/API Key/管理员密码/测试 DB 数据
