# ARTEX 内网主动评估版 · 开源方案调研与接入计划

日期：2026-12-29

分支基线：`feat/intranet-offense`，从官方 `BaaRai/ARTEX` tag `v0.7.2`
（commit `1418228f`）切出。原运行副本 `ARTEX-BaaRai-0.7.2` 和原项目
`D:\各类项目\ARTEX312` 均不改动。

## 1. 目标

在**明确授权、预先批准的内网网段/资产范围**内，形成一条可复核的主动评估链路：

1. 发现授权范围内存活主机、开放端口、协议与服务指纹；
2. 用模板/规则做已知漏洞、错误配置、敏感暴露与弱口令线索扫描；
3. 让 ARTEX 的 Planner/Worker 只在范围内做受控验证/利用测试，证明实际影响；
4. 原始证据、验证请求、工具输出和报告可追溯，能停就停，不做无边界破坏。

这与 `F:\AIwork\ARTEX-Intranet` 的“只读防御体检版”目标不同；防御版只保留作
参考或独立报告模块，不作为本分支基础。

## 2. 已核对的 ARTEX 现有能力

### 2.1 可直接复用

| 能力 | 位置 | 说明 |
|---|---|---|
| 扫描输出摄入 | `agent/scan_ingest_tool.go` | `ingest_scan_output` 支持 `nmap-xml`、`nuclei-jsonl`、`httpx-jsonl`、`ffuf-json`；结果只写入工具事实，不直接生成 finding |
| BBOT 摄入 | `agent/bbot_ingest_tool.go` | 支持 `output.json`（JSONL），按 `scope_distance` 区分范围内资产和第三方情报 |
| ffuf | `Dockerfile.worker`、`/usr/local/bin/ffuf` | worker 已预装 |
| nmap（代理版） | `cmd/artex-nmap` | worker 的 `/usr/local/bin/nmap` 实际是 ARTEX 自研包装器，通过任务的 SOCKS5 出站代理做 TCP connect 扫描 |
| nuclei 技能 | `skills/nuclei-scan/` | 已有安全模板档位、限速、关闭 OAST（`-ni`）、不更新模板、证据复现要求 |
| bbot 技能 | `skills/bbot-recon/` | 已有被动/主动模块划分、范围控制和 JSON 摄入流程 |
| 审批、范围、证据链 | 原版 server/agent/egress-guard | 保持启用；不要把沙箱降级或关闭 scope/approval 当成“内网兼容”方案 |

### 2.2 必须注意的镜像差异

本机实测官方 `v0.7.2` 镜像：

- **panel 镜像** `ghcr.io/baarai/artex:0.7.2` 的 `/usr/local/bin` 含：
  `bbot`、`dalfox`、`ffuf`、`httpx`、`katana`、`nuclei`、`sqlmap`、`subfinder`
- **worker 镜像** `ghcr.io/baarai/artex-worker:0.7.2` 只含：
  `/usr/local/bin/artex-exec-wrap`、`/usr/local/bin/ffuf`、`/usr/local/bin/nmap`；
  `/opt` 只有 `wordlists`，没有 `/opt/bbot` 或 `/opt/nuclei-templates`。

因此 `skills/nuclei-scan/SKILL.md` 中“nuclei 已安装、模板已烘焙在 worker 镜像”的
描述在 `v0.7.2` 的 **sandbox worker 上不成立**。执行任务的 agent 运行在 worker 中，
不能想当然调用 nuclei/bbot。下一步需要：

- 要么给本分支构建一个派生 worker 镜像，把固定版本的 Nuclei、模板及必要工具
  加进 worker，并加启动后自检；
- 要么把需要原生 socket/AD 协议的工具放到独立的、受控的内网扫描节点/容器，
  再把结构化输出送回 ARTEX。

### 2.3 现有 nmap 包装器边界

`cmd/artex-nmap` 只支持：

```
-sT -Pn -n -6 -p <ports> -oN <file> -oX <file> --open --reason -v -d
-T<0-5> --max-rate <n> --max-retries <n> --unprivileged
```

并限制每次最多 1024 个连接探测、默认扫描 top 1000 端口、单次预算 5 分钟；
拒绝 SYN/UDP/ACK/ICMP/OS 检测等需要 raw packet 的模式。它适合作为“经任务
代理的快速端口探测”，**不是完整 nmap NSE 服务/版本探测**。

需要 `-sV`、`--script`、SMB/LDAP/SNMP/RDP 脚本或 Windows/SMB 原生协议时，应使用
单独的受控内网扫描能力，不能把被包装器拒绝的参数硬塞给 worker 的 `/usr/bin/nmap`
（其无默认路由，结果会误导为 filtered/net-unreach）。

## 3. 可借鉴的开源工具（不重复造轮子）

### 3.1 第一层：资产与服务发现（必选）

| 工具 | 仓库 | 借鉴的方法 | 接入方式 |
|---|---|---|---|
| Nmap + NSE | https://github.com/nmap/nmap ； https://nmap.org/book/man-nse.html | 主机/端口/服务发现；NSE 按 `safe`、`default`、`discovery`、`auth`、`vuln` 分类，先跑 `safe/default/discovery`，`vuln` 脚本需单独批准 | 端口快速探测复用现有代理包装器；完整 `-sV`/NSE 放到受控扫描节点，XML 由现有 `nmap-xml` 摄入 |
| ffuf | https://github.com/ffuf/ffuf | 目录、虚拟主机、参数发现；已有内置词表 | worker 已安装；输出 JSON 由现有 `ffuf-json` 摄入 |

方法建议：先被动/低噪声（现有资产表、条目证据、DNS/证书/服务信息），再端口扫描，
再按端口引导协议检查；不要一开始全 /16 全端口扫。

### 3.2 第二层：Web/服务模板扫描与漏洞线索（首选 Nuclei）

| 工具 | 仓库 | 理由 |
|---|---|---|
| Nuclei | https://github.com/projectdiscovery/nuclei （MIT） | 官方现成技能、JSONL 摄入和证据复现流程；模板覆盖 HTTP、TCP、DNS、SSL、WHOIS 等协议；比重新写 POC 引擎划算 |
| Nuclei Templates | https://github.com/projectdiscovery/nuclei-templates （MIT） | 社区模板量大；必须固定模板版本，离线烘焙，运行时禁 `-update-templates` |
| BBOT | https://github.com/blacklanternsecurity/bbot （AGPL-3.0） | 递归事件图、被动/主动分段；偏 OSINT/域名侦察，纯内网是补充而非主引擎 |

安全档位（沿用现有技能，首次内网评估默认）：

```
nuclei -l targets.txt -severity critical,high,medium \
  -etags dos,intrusive,fts,brute-force,network,headless,oast \
  -rl 20 --per-host-rate-limit -c 10 -bs 10 \
  -duc -ni -nc -jsonl -o nuclei-out/baseline.jsonl
```

注意：

- Nuclei 命中只是线索，必须由 ARTEX worker 按 `finding-evidence` 独立复现、
  绑定证据后才算 finding。
- 内网 HTTP 扫描优先走任务 egress/recording proxy；`network` 原始 TCP 模板、
  headless、fuzz、OAST 默认关闭，写入/破坏性/口令猜测类必须单独授权和审批。
- Nuclei 官方 README 明确提示“本工具主要按独立 CLI 使用，作为服务运行可能有风险”；
  必须继续放在一次性、非特权、受网络限制的 worker 或隔离扫描容器中。

### 3.3 第三层：Windows/AD 内网审计（按需，不建议全塞进 worker）

| 工具 | 仓库/许可证 | 用途 | 默认策略 |
|---|---|---|---|
| NetExec (nxc) | https://github.com/Pennyw0rth/NetExec （BSD-2-Clause）；文档 https://www.netexec.wiki/ | SMB/LDAP/WinRM/MSSQL/WMI/RDP 等协议枚举、共享/用户/域信息、认证后检查 | P1；先只读枚举（`--shares`、LDAP/SMB info），凭据仅用操作者明确提供的测试账号；密码喷洒/凭据转储/远程执行必须逐项审批，防止锁定账号 |
| BloodHound CE + SharpHound | https://github.com/SpecterOps/BloodHound （Apache-2.0）；采集器 https://github.com/SpecterOps/SharpHound | 从域控/成员主机采集对象、ACL、会话、GPO 等，分析提权/横向路径 | P2；需要 AD 只读采集账号和隔离测试域；结果作为分析附件和线索 |
| PingCastle | https://github.com/netwrix/pingcastle （原 vletoux/pingcastle） | 快速 AD 健康/风险评分（权限、委派、信任、陈旧对象等） | P2；许可证为 Non-Profit OSL 3.0：企业可内部使用（含营利公司内部 IT），但**不能货币化/作为付费服务提供**；默认不打进分发包，作为可选外部工具 |
| Certipy | https://github.com/ly4k/Certipy （MIT） | ADCS 证书服务错误配置（ESC 系列）枚举与验证 | P3；高影响，仅明确授权且独立测试环境 |
| Impacket | https://github.com/fortra/impacket | Kerberos/SMB/WinRM 等协议验证基础库 | P3；只作为受控验证依赖，不默认暴露任意脚本工具 |

落地建议：**不要在 ARTEX worker 里直接塞一整套 NetExec/BloodHound/PingCastle 并放开执行**。
这些工具大多需要原生 TCP/445/389/88/5985 等协议、域凭据和域主机路由，而 worker 只有
HTTP/SOCKS 代理出口且隔离严格。更稳的路线是：

1. 先做“外部内网扫描节点”：部署在已授权的内网网段，仅对批准 CIDR 扫描；
2. 扫描节点输出 Nuclei JSONL / Nmap XML / 结果摘要，送回 ARTEX 用现有工具摄入；
3. 需要 AD 图谱时，由操作员在隔离域环境采 BloodHound/PingCastle，把报告关联到
   资产/任务；不把域凭据写到 ARTEX 的 LLM 上下文里。
4. 若后续要做“worker 直接调 NetExec”，需先扩展网络策略支持 SMB/LDAP 代理透明接入、
   凭据保管和命令审批，不能为了省事把 worker 改成 host network 或关闭沙箱。

### 3.4 可选：完整漏洞扫描（Nessus 的替代思路）

| 工具 | 仓库/许可证 | 说明 |
|---|---|---|
| Greenbone Community Edition / OpenVAS Scanner | https://github.com/greenbone/openvas-scanner （GPL-2.0）；架构 https://greenbone.github.io/docs/latest/architecture.html | 开源漏洞扫描与管理栈（gvmd + openvas-scanner + 数据服务等），支持带凭据的深度配置审计；适合作为**外部重型服务**，通过 GMP API/报告导出与 ARTEX 集成，不适合直接打进单 worker |
| Nessus | 商业闭源 | 不要在镜像/产品里打包分发；如果已有合法授权，可单独部署后走其 API/报告导出，输出作为外部数据源摄入。先确认许可条款 |

优先顺序：`Nmap + Nuclei + ffuf` 先跑通（轻、已有摄入）；`Greenbone CE` 作为可选
外挂用于更深的 CVE 和主机配置核查；AD 专项单独用 `NetExec/PingCastle/BloodHound`。

## 4. 建议的具体实施路线

### Phase 0（当前已完成）

- 建立独立副本与分支：`feat/intranet-offense` @ `v0.7.2`；
- 不改官方运行副本与旧版 0.3.12；
- 本调研文档已写入新副本（未提交 Git）。

### Phase 1：先跑通“内网主动 Web/服务评估”（已完成本机端到端验收）

1. **工具链与镜像（已实现）**：
   - 新增 `Dockerfile.worker.intranet`，从官方已固定的 `artex:0.7.2`
     镜像复制 Nuclei v3.11.1 与 `/opt/nuclei-templates` 到官方
     `artex-worker:0.7.2`，保留 `USER 10001:10001` 与离线模板环境变量；
   - 新增 `docker-compose.intranet-offense.yml`，worker/runner 都指向本分支
     构建的派生镜像；panel 与 runner 共享同一个 `data` 命名卷（修正 Docker
     Desktop 下 panel 写命名卷、runner 仍绑宿主目录导致的空工作区问题），
     并由一次性 `intranet-skill-seed` 服务把 `skills/intranet-assessment`
     种入 skills 卷（Windows 宿主目录在 Docker Desktop 上为 0777，会触发
     panel 的 fail-closed 隔离检查，因此不直接用宿主绑定）；
   - 修复 `sandbox/docker.go` 的真实执行缺口：新 worker 只有 `/workspace`，
     panel 以 `/workspace/iN` 为 WorkingDir 创建 exec 时 Docker 直接拒绝。
     现在先以 worker 用户经 `artex-exec-wrap` 执行 `mkdir -p`，失败返回
     exit 126 而不是停掉任务。已用 Go 1.26.12 交叉编译 Linux runner 并在
     隔离栈中实测通过；
   - 本机实测：非特权用户可运行 `nuclei -version`（v3.11.1）、
     `nmap --help`（ARTEX 任务代理版）、`ffuf -V`（2.3.0），模板目录含
     14104 个 YAML 文件；在派生容器内对临时本地 HTTP 服务完成一次离线
     Nuclei `tech-detect` 扫描，7.2 秒返回 2 条 JSONL 匹配；
2. **内网范围配置**：用操作者明确批准的 CIDR/IP/域名作为 task scope；只允许
   该范围内资产。不要用 `0.0.0.0/0` 或 `10.0.0.0/8` 这种宽口径。
3. **任务技能（已实现）**：新增 `skills/intranet-assessment/SKILL.md`，指导 Planner：
   资产清单→存活/端口（现有 nmap wrapper）→Web 指纹→Nuclei 安全档位→
   ffuf 定向枚举→发现线索→独立复现→`report_finding` + 证据绑定。
   技能写明 `traffic_capture` 必须先开启、Nuclei 显式 `-proxy "$HTTP_PROXY"`
   走任务代理链、模板档位要窄、超时产生的部分 JSONL 只能当线索。
4. **限速/停机**：默认低速率（如 `-rl 10~20`，单主机少并发），遇到 429/5xx、
   超时、WAF/证迹、业务异常或预算耗尽就停并记录；默认不打 `dos/intrusive/brute-force`。
5. **输出闭环**：保持现有 `ingest_scan_output` 和 `finding-evidence`；不把原始
   JSONL 塞进大模型上下文。

#### 端到端验收结果（隔离项目 `artex-intranet-offense-test`，任务 #4）

- 环境：Vulhub `vulhub/struts2:2.3.30` 作为唯一目标
  `http://LAB_HOST_IP:18080`；面板只监听 `127.0.0.1:18787/18788`，与正在
  运行的官方 8787/8788 实例完全隔离。
- 任务链：范围审批 → `artex-worker-intranet:0.7.2` 派生 worker 启动 →
  nmap 代理包装器确认 TCP 18080 open 并摄入 XML → 定向 Nuclei
  `-tags struts,cve -duc -ni -proxy "$HTTP_PROXY"` 经任务 egress→录制代理
  执行（约 105 秒、11219 个请求的 12% 处被取消），期间命中
  `CVE-2017-5638` → `ingest_scan_output` 作为线索摄入 → Agent 独立发送
  只读 OGNL `id` 证明并返回 `uid=0(root) gid=0(root) groups=0(root)` →
  `report_finding` → `bind_finding_traffic` 绑定 2 条快照（role=proof 与
  supporting）→ `update_finding_report` 写入逐字证据引用 → 任务 `done`，
  两个目标均 `met`。
- 证据指标：Finding #2 为 critical，`report_len=11280`、
  `evidence_version=1`、`report_evidence_version=1`；2 条
  `traffic_evidence_snapshots` / 2 条 `finding_traffic_bindings`；proof 快照
  为 GET `/`、HTTP 200、响应体 `uid=0(root) gid=0(root) groups=0(root)`；
  panel 流量索引 `exchanges` 由 506 增至 608。
- 关键前置条件：`traffic_capture` 默认关闭，必须先打开（并开启
  `agent_traffic_binding`）；否则 worker 只有直连 egress 的代理、没有录制
  链，finding 能建但无法绑定证据，目标不会闭合。已在技能中显式写明。
- 全部改动仍在工作区，未提交 Git；官方运行副本未被改动。

### Phase 2：补内网原生协议与 Windows/AD

- 先做 NetExec 等工具的“只读枚举安全档”和外置扫描节点适配；
- 加操作者凭据保险柜/一次性注入，不进聊天上下文、不写 prompt；
- 增加 `nxc` 等结构化输出的解析器，或先让 worker 以受控方式调用并把关键证据写事实；
- 在隔离测试域验证：开放共享、LDAP 匿名绑定、SMB 签名关闭、WinRM/MSSQL 暴露、
  弱配置；只在有书面授权的范围内启用口令测试/利用验证。

### Phase 3：AD 图谱与深度漏扫外挂（可选）

- BloodHound/PingCastle 报告导入和资产/路径可视化；
- Greenbone CE 外挂（GMP API）做带凭据的漏洞审计；
- 只保留必要模块，避免把 `F:\AIwork` 式的多份复制和手工 zip 再复制一遍。

## 5. 固定安全约束（所有阶段都适用）

- **授权范围**：操作者明确写出授权书/范围、时间窗口、禁测清单；先做范围与规则审批。
- **隔离执行**：保留 `ARTEX_SANDBOX=required`、egress proxy、任务容器、只读根文件系统和
  `no-new-privileges`；不得通过 `host network`、`docker.sock` 注入或关闭隔离来“方便扫描”。
- **默认低噪声**：先 GET/只读枚举；写操作、口令尝试、凭据转储、远程执行、DoS、
  OAST 回连必须单独显式批准。对密码策略/锁定阈值未知的主机禁止盲扫口令。
- **证据优先**：扫描器命中是线索，不是完成；须记录请求/响应、命令、时间和证据摘要，
  并区分已确认、待核实、未发现。不能把“工具报错/无回包”写成“安全”。
- **停机条件**：拿到可复核证据即停止该方向；出现疑似业务影响、告警、被限流、
  超出时间窗口立即停跑并人工确认。
- **凭据与数据**：不得把真实口令、票据、内存转储、客户数据发给外部 LLM 或留在仓库；
  只保留经批准的最小脱敏摘要，报告导出走受控路径。
- **许可证**：Nuclei/templates MIT；ffuf MIT；NetExec BSD-2；BloodHound CE Apache-2.0；
  BBOT AGPL-3.0；OpenVAS Scanner GPL-2.0；PingCastle 为非营利 OSL 3.0（企业内部可用，
  不能打包成商业付费服务）；Nessus/商业版 PingCastle 不可随意再分发。

## 6. 下一步

Phase 1 已在本机隔离栈完成端到端验收；后续按需推进 Phase 2：

1. 先做 NetExec 等工具的“只读枚举安全档”和外置扫描节点适配，不把 worker
   改成 host network 或放开任意命令；
2. 需要 SMB/LDAP/AD 原生协议时，再评估外置内网扫描节点与凭据保险柜，用
   结构化输出（Nmap XML / Nuclei JSONL / nxc 输出）回传 ARTEX 摄入；
3. 在隔离测试域验证后再考虑真实授权内网。

不要先碰真实公司内网；先在 Vulhub / 本机隔离 target 上验收。

## 参考链接

- ARTEX upstream v0.7.2：https://github.com/BaaRai/ARTEX/releases/tag/v0.7.2
- Nuclei：https://github.com/projectdiscovery/nuclei
- Nuclei 模板：https://github.com/projectdiscovery/nuclei-templates
- Nmap NSE：https://nmap.org/book/man-nse.html
- NetExec：https://github.com/Pennyw0rth/NetExec ；文档 https://www.netexec.wiki/
- BloodHound CE：https://github.com/SpecterOps/BloodHound ；SharpHound：https://github.com/SpecterOps/SharpHound
- PingCastle：https://github.com/netwrix/pingcastle
- Greenbone OpenVAS：https://github.com/greenbone/openvas-scanner ；https://greenbone.github.io/docs/latest/architecture.html
- BBOT：https://github.com/blacklanternsecurity/bbot
- ffuf：https://github.com/ffuf/ffuf
- Vulhub（隔离靶场）：https://github.com/vulhub/vulhub
