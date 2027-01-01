# ARTEX 纯红队内网二开 · 执行计划 v2（Nuclei-first）

日期：2026-12-29  
工作草稿：`C:\AITEST\ARTEX-Intranet-Offense`  
状态：**计划稿 v2，尚未按本计划改业务代码**  
本版变更：按用户确认，**不再集成 Nessus / OpenVAS**；需要时由用户单独使用 Nessus。核心检测/验证/利用引擎统一为 **Nuclei**，配合 Nmap 资产发现与本地漏洞知识库。

---

## 0. 决策摘要

| 决策 | 内容 |
|---|---|
| 上游基线 | 官方 `BaaRai/ARTEX` **v0.7.2**，tag commit `1418228f`（最新正式发布版）。今天拿到的 `C:\AITEST\ARTEX-Intranet-Offense` 正是该 tag + 今日 5 处红队改动；`main` 已到 `80e73dab`，有未发布提交，暂不追 main |
| 产品方向 | **纯红队内网主动评估/利用**；不合并防御复核页，不把旧 Windows 版整体嫁接过来 |
| 资产发现 | 外部 **Scanner Node** 跑完整 Nmap（`-sV`/NSE/OS），worker 自带代理版 nmap 只做快速 TCP 探测 |
| 漏洞检测/验证/利用主引擎 | **Nuclei**（已内置 v3.11.1 + 约 14104 模板在派生 worker）。HTTP 可走 worker 代理；原生 socket/需直连内网的模板由外部 Nuclei 执行节点或受控隧道出口执行 |
| 漏洞知识库 | 本地 **VulnKB**：Nuclei 模板元数据 + NVD CVE/CPE + ExploitDB(EDB) + 可选 MSF 模块映射/PoC 仓库链接。用于“资产指纹 → 候选漏洞 → 对应模板/EDB”匹配 |
| 利用执行 | 第一优先全部走 **Nuclei 模板**：官方模板只选安全/验证档；内部自研模板用于验证/利用，需签名、测试、风险分级。**不把未签名的 JS 模板、破坏性模板、全量 14k 模板无脑跑** |
| 不做 | Nessus/OpenVAS 集成、商业扫描器打包、防御体检页、钓鱼/社工、C2 平台（后两者不在本计划范围） |
| 交付节奏 | 先打通 **Nmap → VulnKB → Nuclei 模板选择/验证 → 证据/能力 → Planner 下一跳** 的最小闭环，再谈 AD 原生工具、Metasploit 兜底等高级模块 |

### 0.1 数据流总览

```
授权范围 / 任务目标
      │
      ▼
[Scanner Node: Nmap -sV -sC/--script safe,default,discovery]
      │ nmap.xml + NSE 输出
      ▼
[归一化] hosts / ports / services(product,version,CPE,script) / URLs
      │
      ├──────────────► [VulnKB] NVD CPE命中 + Nuclei模板元数据(CVE/tags) + EDB查找
      │                         │
      │                         ▼
      │                candidates: CVE / EDB-ID / template-id / 置信度 / 风险标签
      ▼                         │
[Target/Template 构建] ◄────────┘
  - HTTP/HTTPS/domain → URL 队列
  - 原生服务 → host:port + template 变量
  - 模板选择：按 CVE/tag/id 精确选，而非全量
      │
      ▼
[Nuclei 执行层]
  - worker 内：HTTP/HTTPS 等经任务 egress/recording proxy
  - 外部 Nuclei 节点：需直连内网的模板/大范围扫描
      │ JSONL（request/response/matched-at/template-id/severity 等）
      ▼
[结果归一化 + 独立复核]
  - 检测命中 → candidate / evidence
  - 利用模板证明 → report_finding + 证据绑定 + record_capability
  - 失败/不适用 → 记录 fact（带 observation_scope）
      │
      ▼
[Planner / 红队 Campaign] 下一阶段：认证验证 / 扩大面 / 横向目标 / 报告
```

### 0.2 “发现即利用”的落地定义

| 级别 | 判定 | 执行方式 |
|---|---|---|
| L0 线索匹配 | 仅版本/CPE 匹配出 CVE | 只生成 candidate，不发包 |
| L1 无损检测 | Nuclei 官方模板/自研只读验证模板、无需认证或已给认证 | 可自动批量，命中必须独立复核；排除 dos/intrusive/brute-force/fuzz/oast 等风险标签 |
| L2 受控利用 | 自研/官方验证型模板能证明实际影响（命令回显、读文件、写数据、回调等） | Nuclei 显式 template-id 执行；记录请求/响应证据；成功后写 finding/capability |
| L3 手工/未覆盖 | 没有可靠 Nuclei 模板，需 EDB PoC/改参数/多步交互 | 只给候选和 EDB 线索；后续由操作者或单独 Metasploit/手工程序处理，不做自动盲跑 |

**Nuclei 能覆盖的 CVEs 是有限的**：模板覆盖 Web/常见服务较多，很多内网/AD/本地提权/小众设备 CVE 没有模板。计划里用 VulnKB 的 EDB/MSF 元数据把这些列成 L3 线索，不夸大覆盖率。

---

## 1. 已有能力 vs 缺口

### 1.1 已有（直接复用，不从零造）

- ARTEX v0.7.2：任务/Exploration Graph/Finding/证据/能力台账/Planner/Worker/审批门禁。
- 今日派生 worker：Nuclei v3.11.1 + 约 14104 模板（`/opt/nuclei-templates`，离线 `DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true`）、`nmap` 代理包装器、`ffuf`、`artex-exec-wrap`。
- 今日 `sandbox/docker.go` 执行 WorkingDir 修复、`docker-compose.intranet-offense.yml`、`intranet-assessment` skill 已验证可跑；本机已有隔离栈 9 个 Finding 记录（Struts2 CVE-2017-5638、1524 root shell、telnet/sudo、Samba CVE-2007-2447、Tomcat 默认口令、phpinfo、mod_negotiation）。
- `ingest_scan_output` 已支持 nmap-xml/nuclei-jsonl/httpx-jsonl/ffuf-json；`ingest_bbot`；`finding-evidence` 证据绑定流程。
- 现有测试资产/镜像：`06-靶机镜像`（Metasploitable2、bWAPP/Mutillidae etc、DC-1、DVWA Docker）、`07-攻击机` Kali ISO、已有的 Vulhub 靶场与本地 Docker 栈。

### 1.2 缺口（本计划的开发对象）

1. **完整 Nmap**：worker 的 `nmap` 是代理包装器，只支持 `-sT/-Pn/-n/-6/-p/-oN/-oX/--open/--reason/-T/--max-rate/--max-retries` 等，不能 `-sV`/NSE/OS；需要外置 Scanner Node 与结果解析。
2. **资产指纹归一**：Nmap XML 的 product/version/extrainfo/CPE/NSE script 输出目前没有形成统一资产模型，也没有把 HTTP 服务自动转为目标 URL。
3. **VulnKB**：没有本地“CVE/CPE/EDB/Nuclei 模板/MSF模块”索引，无法自动把扫描结果变成有依据的候选漏洞列表。
4. **Nuclei 模板分级/选择**：已有 14k 模板，但没有本地元数据索引、CVE→template-id 映射、风险/协议/是否适合自动执行的分级；技能仍是人工操作手册。
5. **Nuclei 执行编排**：无“按候选生成批次→选择模板→运行→解析→复核→回写状态”的稳定调度；当前主要是示例命令。
6. **非 HTTP 证据闭环**：今日记录已确认原始 TCP/telnet/SMB 类 Finding 没有 traffic snapshot 绑定，只有文字事实/报告证据。Nuclei network/tcp 模板也需要补非 HTTP 证据留存（stdout/JSONL request/response/script transcript/文件 hash）。
7. **红队 Planner/Campaign**：当前 `intranet-assessment` 偏“评估+找漏洞”，没有跨主机红队链状态机（asset→candidate→exploited→controlled→pivot），也不够主动地循环“下一跳”。
8. **自定义利用模板库**：没有内部维护/测试/签名的 Nuclei 模板仓库与 CI 靶场。
9. **Git 基线**：当前新源码无 `.git`，需先初始化并建二开分支。

---

## 2. 架构（最终形态）

```
ARTEX v0.7.2（薄二开）
 ├─ 原 server/agent/worker/sandbox/finding 等尽量不改
 ├─ redteam/ 新目录：VulnKB、扫描/模板索引、模板库、计划状态、sidecar 客户端
 ├─ skills/ 新红队 playbook（Nuclei-first）
 └─ 少量 UI/API：候选漏洞视图、扫描job、模板选择结果

Sidecars / 外部节点（由操作者管理，不在 ARTEX worker 权限内）
 ├─ Scanner Node (Linux VM/物理): Nmap 完整版 -sV -O --script safe,default,discovery；可加 ffuf/naabu
 ├─ Nuclei Direct Node (Linux VM): 需要原生直连/大范围/非 HTTP 模板时使用；输出 nuclei JSONL
 └─ Exploit Node (后续可选): 仅当 Nuclei 模板确实不能覆盖时才接 Metasploit/审核过的 EDB wrapper

本地数据
 ├─ nuclei-templates 固定版本/快照（已含在派生 worker 镜像，也可提取到节点）
 ├─ VulnKB SQLite/JSON（独立索引，不污染官方数据库）
 └─ ARTEX evidence：原 finding/traffic/artifacts/facts/capability ledger
```

### 2.1 为什么 Nuclei 要两路执行

- **worker 内 Nuclei**：适合 HTTP/HTTPS/headless/DNS/SSL 等能走任务代理的模板，自动获得 egress 限制/录制/范围门禁；现有 Struts2 验收已证明 HTTP Nuclei 经 `-proxy "$HTTP_PROXY"` 可跑。
- **外部 Nuclei Direct Node**：对大批量内网目标或需要 raw socket（如原始 TCP 等）的模板，worker 没有直连路由。该节点只接受带任务授权清单的作业，范围必须与 ARTEX task scope 一致，输出 JSONL 回传。不要把 worker 改成 host 网络来省事。
- Nuclei 官方模板 `-tags/-id/-severity/-protocol` 精确筛选；**v3.11.0 起使用 `javascript:` 协议的自定义模板必须数字签名**，未签名 JS 模板会被跳过；内部模板用 Nuclei 签名机制，库里记录模板文件 hash/是否签名/协议/风险标签。

### 2.2 模块规格

#### A. Scanner Node — Nmap 完整扫描适配器（P0）

输入：`{job_id, task_id, targets:[IP/CIDR/host], mode:"discovery|service|vuln_scripts", rate, timeout}`  
硬规则：targets 必须与 ARTEX 下发 scope 一致；拒绝宽泛 `0.0.0.0/0`；命令由模板生成，不接受任意 shell。
建议参数档：
- `discovery`：`-sn` 探活（可先 ARP/ICMP/TCP ping）。
- `service`：`-Pn -sV --version-all -O --osscan-limit -p <端口集> -oX out.xml --script safe,default,discovery`（`-O` 需管理员/cap_net_raw，节点上控制）。
- `auth`：仅操作者给的账号/凭据，通过独立认证任务触发；不自动全跑。
- `vuln`：NSE vuln 类脚本需显式白名单（默认不跑）。
输出：Nmap XML + 命令元数据（开始/结束时间、退出码、xml hash）+ 节点标识；归一为资产 JSON：
`host{ip,mac,hostname,osmatches[{name,accuracy,cpe}]}`, `service{port,protocol,state,service,product,version,extrainfo,tunnel,cpe,scripts[{id,output}]}`。
验收：在 Metasploitable 2 上能识别 21/22/23/80/139/445/3306/5432/8180 等及 `vsftpd 2.3.4`、Samba、Apache Tomcat 版本/CPE（以实际靶机扫描输出为准），不把代理版 nmap 的 filtered 误报当结论。

#### B. VulnKB — 本地漏洞知识库（P0）

**来源（按优先级）**
1. **Nuclei 模板元数据**：解析模板 YAML 的 `id`, `info.name/severity/description/tags/reference/classification`, `protocol`, `type`, `flow`, `self-contained` 等，生成 `template_entry`；从派生 worker 的 `/opt/nuclei-templates` 或仓库快照导入；记录模板版本/hash。
2. **NVD CVE/CPE**：CVE 基本字段（CVSS、描述、CWE、引用、EPSS/KEV可选）；CPE → vendor/product/version 范围。最少先支持按 CPE 与版本匹配。
3. **ExploitDB**：`files_exploits.csv` → EDB-ID、标题、CVE、平台、类型、路径、日期；只做线索，不自动执行。
4. **可选（P1以后）**：Metasploit 模块元数据（CVE/平台/模块名/是否有 check）、PoC-in-GitHub 的 CVE→仓库链接（不可信，仅情报）。
5. 不做 Nessus/OpenVAS 数据源。

**核心表（可用 SQLite/独立 schema）**
- `vuln_source(name, version, hash, imported_at, license)`
- `vuln_entry(cve_id primary, title, cvss, epss, kev, description, cwe, refs_json, updated_at)`
- `cpe_range(vuln_id, vendor, product, version_start_incl, version_start_excl, version_end_incl, version_end_excl)`
- `template_entry(template_id primary, path, name, severity, protocol, tags_json, cve_ids_json, signed, risky_tags_json, source_hash, updated_at)`
- `exploit_ref(cve_id, source='edb|msf|poc_github', external_id, title, url/path, platform, verified_lab boolean)`
- `asset_candidate(asset_key, ip, port, service, product, version, cve_id, evidence_kind, confidence, reasons_json, first_seen, status)`

**匹配算法（可解释）**
1. Nmap → 服务指纹（product/version/cpe）；URL/HTTP 指纹补充 Server header/title/tech。
2. service + version → CPE（Nmap cpe:/... 优先；无则精确 product/version 字典匹配）→ NVD CPE 版本范围 → 候选 CVE（confidence: cpe-exact=high, product-only=medium, version-string=low）。
3. candidate CVE ∩ template_entry.cve_ids → 可直接用的 Nuclei template-id（high confidence）。
4. CVE ∩ exploit_ref.edb → EDB 线索（仅 L0/L3，不自动）。
5. 输出每条候选必须带 `reasons`：匹配到的 product/version/cpe、CVE、模板 id 或 EDB-ID；不允许只给一个无来源的 CVE 列表。

**验收**：对 Metasploitable 2 的 Nmap service 输出，生成 ≥ 若干候选：vsftpd 2.3.4 → CVE-2011-2523，Samba usermap_script → CVE-2007-2447，Tomcat/default credentials 相关模板/线索等（以模板库实际有对应模板为准）；无模板覆盖的只列 EDB/L3 线索，不伪造可自动利用。整个库可离线重建，输出 `import_report.json`（各来源条数/hash/失败）。

#### C. Nuclei 模板库与选择器（P1）

1. **固定模板快照**：记录官方 `nuclei-templates` 版本（今日派生镜像对应 v10.x 量级），不运行时自动更新；内部模板放 `redteam/nuclei-templates/`。
2. **模板风险分级**：依据 tags/协议/官方注释与人工清单：
   - `safe-auto`：只读检测，无侵入（拿不到模板元数据时默认保守）
   - `needs-approval`：auth/brute-force/fuzz/intrusive/headless/oast/network 原生等
   - `exploit-approved`：内部审核过、在靶场证明成功且有明确成功判定的利用模板
   - `forbidden-auto`：dos/wiper/破坏性/不确定
3. **选择器**：输入候选 CVE 列表/服务，输出 Nuclei 命令计划（批处理）：`template_ids`、`targets`、`proxy 路径`、速率/并发、超时、排除 tags；优先精确 `-id` 或 `-tags cve-xxxx`，避免全量扫描。
4. **自定义模板规范**：每个模板 YAML 头部带 `id`, `info.name/author/severity/description/reference/classification`, `tags: intranet,artex,redteam,cve-xxxx`，`metadata: artex_risk: safe|auth|exploit, requires: proxy|direct, verification: ...`；模板文件入 Git，CI 在 Vulhub/本地靶场跑通，记录 `verified_lab`, `verified_at`, `template_sha256`。
5. **签名**：内部 JS 模板/分发模板签名；运行前校验模板来源和 hash。
6. **认证模板**：支持从任务凭据向模板注入 cookie/header/var（`-var` 或 `-H`），不把密钥写进模板文件或 prompt；无凭据默认只跑未授权面。

#### D. Nuclei 执行与回写（P1，核心闭环）

1. 执行入口：
   - worker 内已有 Nuclei 二进制/模板，HTTP 任务显式 `-proxy "$HTTP_PROXY"`，不加 `-update-templates`；输出 `-jsonl -o` 到 run 目录并保存命令/stdout/stderr/开始结束时间。
   - 外部 Direct Node 用于需直连/非 HTTP/大批量任务，节点回传 JSONL + 原始证据文件 hash；ARTEX 侧只接受 task_id 关联的 scope 内目标。
2. 参数档：
   - `probe`：`-severity critical,high,medium`、排除 `dos,intrusive,brute-force,fuzz,headless,oast` 等；低速率。
   - `targeted`：`-id <template-id>` 或 `-tags <cve-tag>` 单 CVE 组；限速更低。
   - `exploit`：仅 `exploit-approved` 内部模板；每模板规定目标协议、必需变量、成功证据模式；默认逐条执行、失败即记录不重试狂刷。
3. 归一化：
   - 解析 Nuclei JSONL 字段 `template-id`, `info.name/severity/tags`, `matched-at`, `host`, `ip`, `port`, `timestamp`, `request`, `response`, `type`；按模板 metadata 映射到 `candidate.status`。
   - **独立复核**：Nuclei 命中先作为线索；HTTP 类走已有 proxy 流量绑定/二次验证；非 HTTP 或命令类保存完整 transcript/证据 artifact，扩展 ARTEX evidence 支持非 HTTP blob 绑定或在报告中引用 artifact hash + 命令输出。避免“扫描器说命中就 finding”。
   - 成功：`report_finding`（critical/high/...) + `bind_finding_traffic`（HTTP）或 artifact 证据 + `record_capability`（已获得访问/命令执行/文件读取等能力）。
4. 证据文件结构建议：
```
run/<task>/<job>/
  command.json            # argv, env 脱敏, template hashes, start/end, exit
  nuclei.jsonl            # raw
  requests/ responses/    # 若有，或引用 artifact blob
  evidence.json           # 归一化 matched results
  stdout.log stderr.log
```

#### E. 红队 Planner / Campaign（P2）

- **技能**：新 `skills/redteam-intranet/SKILL.md`（或强化 `intranet-assessment`）；阶段：`Recon → Enumeration → VulnMatch → SafeCheck → Exploit → Access/Capability → Lateral → Objective/Report`。明确每阶段输入/退出条件；不确认的候选不跳利用。
- **任务模式**：可移植昨夜 `intranet` 模式思路（新增 `task_mode="redteam"` 或只做 profile），默认 `coverage=false`、quiet=false；保留原 goal 模式的全部 scope/审批/沙箱边界。只做薄改动，不动核心 agent 机制。
- **Campaign 状态**（独立 redteam 状态表/JSON，不重写 exploration graph）：
  - host: `discovered → fingerprinted → candidate_found → validated → exploited → controlled`
  - edge: `has_service`, `candidate`, `exploited_to`, `credential_for`, `admin_on`, `pivot_to`
  - objective: 例如“拿域控/读指定共享/证明某服务 RCE”。
- **LLM 使用原则**：Nmap/VulnKB/Nuclei 的确定性数据由程序处理；只把压缩后的候选/证据/主机摘要给 Planner；原始 14k 模板/大量 JSONL 不给 LLM。Planner 只决定下一批模板/目标/是否人工升级。

#### F. 非目标/后续可选模块（明确不进当前主线）

- Nessus/OpenVAS/Greenbone 集成：**不做**；用户临时单独使用。
- 防御复核页/资产基线合规：不合并到本分支。
- C2 平台、钓鱼/社工、免杀：不在本计划首版（未来如需另立分支/模块）。
- Metasploit / EDB 自动执行：**当 Nuclei 模板覆盖不到时才考虑**；预留 `ExploitExecutor` 接口，不阻塞 Nuclei 主线。若要接，先做 L3 手工审核包装器，不自动批量。
- AD/BloodHound/NetExec：可在 Nuclei/Web 主线完成后作为 P3 扩展（原生 SMB/LDAP/Kerberos 需要外部 Linux 节点）。

---

## 3. 分批实施任务（WBS）

> 规模 S/M/L 为相对工作量；每批结束必须能独立演示/测试，不把大改堆到最后。

### M0 仓库基线与开关（S，约半天）

| ID | 任务 | 产出 | 验收 |
|---|---|---|---|
| M0-1 | 在 `C:\AITEST\ARTEX-Intranet-Offense` 初始化 Git（无 `.git`），提交当前 v0.7.2+今日改动为 baseline，建分支 `redteam/nuclei-first`；不配置推送凭据 | `.git`、baseline commit、分支 | `git log -1` 可看到 baseline；不提交任何 keys/.env/镜像 tar |
| M0-2 | 新建 `redteam/` 目录与 `redteam/README.md`（目录约定：vulnkb、nuclei、scan-node、campaign）；记录上游 tag/commit 到 `redteam/UPSTREAM.md` | 目录+文档 | 新目录不影响现有 Go build/测试 |
| M0-3 | 建立红队测试基线清单：Metasploitable2 目标 IP/端口；用今天包内靶机起一台隔离靶 | 记录文件 | ping/端口可达；ARTEX 隔离栈可登录 |

### M1 Nmap Scanner Node + 资产归一（M，1-2 批）

| ID | 任务 | 产出/文件 | 依赖 | 验收 |
|---|---|---|---|---|
| M1-1 | 写 Nmap Scanner Node 执行器（建议 `redteam/scan-node/nmap_runner.py`，Windows/Linux 可跑；优先 Linux/Kali/容器）：scope target 校验、参数模板（discovery/service）、超时、`-oX`、输出命令元数据 | runner 脚本 | M0 | 对 Metasploitable2 生成 XML；超出 scope 的 CIDR 被拒绝；无任意 shell 注入 |
| M1-2 | 写 Nmap XML 归一化器（Python `xml.etree` 或 Go）：host/port/service/cpe/osmatch/script → normalized JSON；同时生成可喂给 `ingest_scan_output` 的摘要 | `nmap_normalize.py`+测试 fixture | M1-1 | 单元测试用真实 XML fixture；输出字段完整 |
| M1-3 | 接 ARTEX：先把扫描结果以 artifact/事实方式输入（不先改核心 DB）；后续加 Go API/工具封装时再写薄适配 | 任务可读到归一结果 | M1-2 | 在 ARTEX 任务内能看到主机/服务表格或结构化 fact；不污染 finding |
| M1-4 | 调参：service 模式 `-sV -O --script safe,default,discovery` 在靶机跑通并记录耗时/输出大小；对比代理版 nmap 结果 | 实测记录 | M1-1..3 | 至少识别 target 关键服务/版本/CPE；输出可重复 |

### M2 VulnKB 与模板索引（M，1-2 批）

| ID | 任务 | 产出 | 依赖 | 验收 |
|---|---|---|---|---|
| M2-1 | Nuclei 模板元数据解析器：扫描 `/opt/nuclei-templates`（从 `artex-worker-intranet` 提取或挂载）→ `templates_index.json/sqlite`；解析 id/name/severity/tags/classification.cve-id/protocol/signed/risk tags | `redteam/vulnkb/import_nuclei_templates.py` + 统计报告 | M0 | 输出模板总数（约 14k 量级）、按 severity/协议/tag/CVE 的分布；能查一个已知 CVE 对应模板 id |
| M2-2 | NVD CVE/CPE 导入器（离线 JSON，先少量 fixture 跑通再全量快照）：cve_id、CVSS、CPE 范围、引用 | `import_nvd.py` + schema | M0 | 可离线重建；记录源版本/hash；查询 CVE-2007-2447、CVE-2011-2523 命中 |
| M2-3 | ExploitDB CSV 导入器：EDB-ID/CVE/平台/路径 | `import_exploitdb.py` | M2-2 | 查询上述 CVE 返回 EDB 行或明确无 |
| M2-4 | 匹配器 v0：Nmap normalized → CPE/版本匹配 → candidates；CVE → Nuclei template id/EDB 引用；置信度/理由字段 | `match_assets.py` + CLI | M1-2,M2-1..3 | 对 Metasploitable2 输出候选列表+理由；无伪造；离线可跑 |
| M2-5 | 模板风险分级初版：整理 safe-auto / needs-approval / exploit-approved / forbidden-auto 清单文件 | `redteam/vulnkb/template_policy.json` | M2-1 | 扫描全部模板后每个模板有分级或默认保守；自动执行只选 safe-auto |

### M3 Nuclei 执行闭环（L，2 批，核心价值）

| ID | 任务 | 产出 | 依赖 | 验收 |
|---|---|---|---|---|
| M3-1 | 模板选择/命令构建器：输入候选+资产 → 输出 Nuclei 运行计划（template ids、targets、proxy/direct 路径、rate/concurrency）；按候选精确筛选，不跑全量 | `redteam/nuclei/planner.py` | M2 | 对 Metasploitable2 生成针对 Struts2/Tomcat/Samba/vsftpd 等已知靶标的最小模板集/命令；参数可审计 |
| M3-2 | worker HTTP lane：封装 Nuclei 执行（在 ARTEX worker 或 sidecar 调用），显式 `-proxy`、`-duc/-ni`、`-jsonl/-o`、排风险 tags；保存原始证据 | `redteam/nuclei/run_worker.py` + ARTEX skill/命令说明 | M3-1 + ARTEX 隔离栈 | 在 Vulhub Struts2/靶场用官方模板命中并生成 JSONL；证据完整；无代理参数错误 |
| M3-3 | Direct Node lane：外部 Nuclei 节点执行器（scope校验、JSONL回传、文件hash） | `redteam/nuclei/direct_node.py` | M3-1 | 可对靶机原生服务运行 network 模板；越界 target 被拒绝；JSONL 落盘可追溯 |
| M3-4 | 结果解析 + 去重 + 独立复核：JSONL→matched results；与候选关联；HTTP 命中走已有流量/二次验证；非 HTTP 存 artifact/transcript；L1/L2 状态更新 | `redteam/nuclei/results.py` | M3-2/3 | 靶场：Nuclei 命中 → 独立验证 → `report_finding` + capability（HTTP 有 traffic binding，非 HTTP 有 artifact 记录）；误报命中不会被直接当 confirmed |
| M3-5 | 内部自定义验证/利用模板样板：从现有靶场已知漏洞选 1-2 个（如 Struts2 已有验证、Tomcat manager 默认口令）做成带 metadata/signed/hash 的 `exploit-approved` 模板并写靶场测试 | `redteam/nuclei-templates/...` | M3-4 | 模板有明确成功判定（不是仅 200）；靶场重复成功；失败/错误输入安全不崩 |

### M4 红队 Planner/Campaign（L，1-2 批）

| ID | 任务 | 产出 | 依赖 | 验收 |
|---|---|---|---|---|
| M4-1 | 新红队技能 `skills/redteam-intranet/SKILL.md`：阶段机、输入输出、Nuclei-first、证据要求、停止条件、何时升级 L3 | skill | M3 | 能被 Planner 加载；写明不把候选当 finding |
| M4-2 | 薄任务模式/profile（如 `task_mode=redteam` 或只 prompt）：默认关 coverage、非 quiet、同 goal 模式边界；可移植昨夜 `intranet` 思路但重写为纯红队 | Go/提示词少量改动 | M4-1 | API 创建 `redteam` 任务可跑；默认值/测试通过；不破坏官方已有测试 |
| M4-3 | Campaign 状态与视图：host 状态、candidate→validated→exploited；用独立 redteam JSON/SQLite 或 facts 先实现，后接 UI | `redteam/campaign/` + API/CLI | M4-2,M3-4 | 在靶场从 scan→候选→Nuclei命中→复核→finding 追踪一条完整链；可导出 JSON |
| M4-4 | 红队报告/ATT&CK映射初版：Finding 附 CVE/template-id/EDB 线索/证据 hash；可导出 3 个靶场案例 | report export | M4-3 | 报告能说服人：命令/请求/响应/证据来源/修复建议 |

### M5 可选扩展（不阻塞首版，按需）

- P2-1 认证 Nuclei 扫描：从 ARTEX 任务凭据库注入 auth var/header，扫描登录后漏洞；凭据脱敏；
- P2-2 非 HTTP evidence 完善：pcap/transcript/hash + finding 绑定模型；
- P2-3 自定义模板 CI：`redteam/nuclei-templates` 每次改动在 Vulhub/DVWA 靶场自动跑；
- P3-1 AD 外部节点：NetExec/Impacket/Certipy/BloodHound（需隔离域环境）；
- P3-2 仅当 Nuclei 覆盖不到的 CVE：Metasploit RPC/受审 EDB wrapper 兜底。

---

## 4. 验收矩阵（MVP 目标，用已有靶场）

| 靶标 | 已知漏洞/线索（今日验证基础） | 本计划 MVP 要证明 |
|---|---|---|
| Metasploitable 2 | 1524 root shell、telnet/sudo、Samba CVE-2007-2447、vsftpd 2.3.4、Tomcat manager 默认口令、phpinfo、mod_negotiation | Nmap 完整识别服务/版本/CPE；VulnKB 匹配候选；Nuclei 命中相应模板；Nuclei 验证/利用（若模板覆盖）→ finding + capability + evidence |
| Vulhub Struts2 | CVE-2017-5638 已有 Nuclei 模板命中+独立 OGNL 复核 | 新调度链路可复现今日 9 Finding 中的 Struts2 路线；报告/证据不退化 |
| DVWA/本地 Web | 登录后的漏洞扫描（认证场景后续） | M5 才做；首版无认证即可跑常规模板 |
| DC-1 | AD/域渗透（后续） | P3 可选，不进 MVP |

**MVP 通过标准（一句话）**：在一台 Metasploitable 2 上，只用授权范围 + 本地离线数据，能自动/半自动完成 `Nmap → VulnKB → 最小 Nuclei 模板集 → 命中 → 独立复核 → Finding/Capability/证据落盘 → 红队报告`，且无范围外请求、无未审批破坏性动作、模板/数据来源可追溯。

---

## 5. 现在先做的 6 件事（下一步行动清单）

1. **建 Git 基线**（M0-1）：`git init`，提交 baseline，开 `redteam/nuclei-first` 分支；写 `redteam/UPSTREAM.md` 记录 v0.7.2 / `1418228f` / 今日改动。
2. **搭 VulnKB 最小骨架 + Nuclei 模板元数据解析**（M2-1）：这是最快能看到“14k 模板→CVE/tag索引”的一步，且不需要外部数据库。
3. **做 Nmap Scanner Node 执行器 + XML归一化**（M1-1/2）：在 Metasploitable 2 上拿真实 `-sV`/NSE 数据。
4. **匹配器 v0**（M2-4）：把 Nmap 输出的 product/version/CPE 关联到 Nuclei template id/EDB 线索，输出 candidates JSON。
5. **Nuclei 选择/执行/解析闭环**（M3-1/2/4）：优先在工作机 ARTEX 隔离栈的 worker 上跑 HTTP lane；Direct Node 其次。
6. **红队技能与报告**（M4-1）：先手写 `skills/redteam-intranet/SKILL.md`，再决定是否加 `task_mode`（尽量薄）。

---

## 6. 风险与工程边界（纯红队也需要，不是防御功能）

1. **模板爆炸/误伤**：14k 模板全跑会慢+噪声+风险；只跑匹配到的 template-id/tag，默认排除 dos/intrusive/brute-force/fuzz/oast 等；风险分类可审计。
2. **Nuclei 命中≠确认漏洞**：模板版本敏感/可能误报；保持现有“独立复现 + evidence”要求，HTTP 绑定 traffic，非 HTTP 扩展 artifact 证据。
3. **网络路径**：worker 代理版 nmap 只做快速 TCP；需要 raw/UDP/NSE 的走外部 Scanner Node；Nuclei 原生协议模板也需 direct node 或授权隧道。不要把 worker 改 host network。
4. **签名模板**：v3.11+ JS 模板必须签名；内部模板库固定版本/hash、测试后再允许自动利用；不加载来源不明的模板。
5. **范围/凭据/密钥**：scope 由任务/操作者给定；凭据只放 vault/变量注入，不进 LLM prompt/日志；U 盘/报告不含真实密钥。
6. **上游漂移**：官方日更；只在新目录/少量扩展点开发，不重写核心；每次合并上游按 tag 做回归（Docker runner、`intranet-assessment` 已验证部分必须保持通过）。
7. **许可证**：ARTEX AGPL-3.0；Nuclei/templates MIT；ExploitDB、NVD 等数据源按其许可使用；不要把商业扫描器/闭源数据打进仓库。
8. **破坏性模板需门控**：内部 `exploit-approved` 只允许已审计、靶场验证过、成功判定明确的模板；其他只能是 L3 线索。

---

## 7. 明确不在本计划的内容

- ❌ Nessus / OpenVAS / Greenbone / pyTenable 集成（用户单独用 Nessus）。
- ❌ 防御复核页/只读合规体检合并进本分支。
- ❌ C2 平台、钓鱼社工、免杀、持久化框架（如以后需要另立模块）。
- ❌ 大规模口令喷洒/破坏性利用自动化（保留为 L3 手工/后续审批）。

---

## 8. 参考

- 上游：https://github.com/BaaRai/ARTEX （v0.7.2 commit `1418228f`；main HEAD 2026-12-29 `80e73dab` 领先未发布）
- 今日已有调研：`docs/INTRANET-OFFENSE-RESEARCH.md`
- Nuclei：https://github.com/projectdiscovery/nuclei ；签名 JS 模板变更 https://github.com/projectdiscovery/nuclei/releases/tag/v3.11.0
- Nuclei Templates：https://github.com/projectdiscovery/nuclei-templates
- Nmap/NSE：https://github.com/nmap/nmap ；https://nmap.org/book/man-nse.html
- ExploitDB：https://github.com/offensive-security/exploitdb ；Vulhub 靶场：https://github.com/vulhub/vulhub
- fscan（可选外置工具）：https://github.com/shadow1ng/fscan
- 对比/后续可选：Metasploit https://github.com/rapid7/metasploit-framework 、pymetasploit3 https://github.com/DanMcInerney/pymetasploit3 ；NetExec https://github.com/Pennyw0rth/NetExec ；Impacket https://github.com/fortra/impacket ；Certipy https://github.com/ly4k/Certipy

---

## 9. 实施后记：M5 自主工具桥（2026-12-29）

原计划的 M1–M4 已落地为独立 CLI/状态层；为满足“给一个目标由 Agent 自己拆解、查库、选模板、验证并继续规划”，新增 M5：

- `redteam/bridge/server.py`：MCP Streamable HTTP sidecar，Bearer token 鉴权，IP/CIDR scope 强制校验，风险层级策略由操作者配置并在 plan/run 双重校验；只封装固定工具，不接受任意命令/路径/可执行文件/镜像参数。
- `redteam/bridge/start-bridge.ps1`、`register-mcp.ps1`：生成/复用随机 token，启动桥，自动注册到 ARTEX 并绑定 `planner`/`worker` 与 `redteam-intranet` 技能。
- `skills/redteam-intranet/SKILL.md`：加 `mcps: redteam-intranet`，改为 MCP-first 的自主闭环 playbook；Worker 镜像与 Compose skill seed 加入该技能。
- 工具：`redteam_nmap_scan`、`redteam_match_assets`、`redteam_plan_nuclei`、`redteam_run_nuclei`、`redteam_get_evidence`、`redteam_campaign_sync`、`redteam_campaign_status`。
- 端到端验收（任务 #4）：Worker 自主调用 7 个工具，Nmap 23 端口 → 324 候选 → 9 模板/4 批 → 2 条 `observed_unverified` 证据 → 独立复核确认 1524 bindshell 与 CVE-2011-2523 root shell → 2 条 critical findings 写回；Campaign 到 `nuclei_observed`；Planner 判定 3/3 目标完成。详细记录见 `redteam/bridge/README.md` 与 `redteam/PROGRESS.md`。

已补充 Docker required-sandbox 回归：官方 panel + 重建 worker + runner 的干净栈中，`isolation.mode=isolated`、安全姿态告警计数为 0，MCP 链自主完成（任务 #1，2/2 目标）；加载 offline egress-proxy 后补跑任务 #2，Worker 通过 SOCKS5 出口独立确认 1524/tcp root bindshell 与 6200/tcp vsftpd 后门，写入 2 条 critical findings（任务 #2，3/3 目标，done）。仍属后续项：把只读验证探针封装进桥、把 `record_capability` 与更结构化的红队报告导出接入桥；当前不把 Nuclei 命中自动提升为 verified/exploited。
