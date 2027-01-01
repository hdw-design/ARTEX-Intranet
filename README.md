<div align="center">

# ARTEX-Intranet

**面向内网服务器的红队视角检查：只读侦察、受控验证、证据可复核。**

基于 [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) v0.7.3 的内网红队方向薄二开 · AGPL-3.0

</div>

---

## 为什么做这个

不少单位对外网和边界的防护投入较多，但内网服务器——尤其是财务、ERP 这类系统和老旧业务系统——的加固往往不足。看到一些企业财务系统被入侵的新闻后，我想从红队视角模拟内网里的攻击路径和风险发现，帮助企业提前找到隐患。

内网环境差异很大：工作组还是域、用什么财务软件、运维习惯如何，每个单位都不一样。一个人的视角有限，所以把这个方向开源出来，欢迎一起补测试场景、修误报、完善检查配方和加固建议。

> **关于 Nessus 的取舍**：Nessus 是很成熟的商业扫描器，但评估后没有把它放进主流程——许可/API、数据闭环、证据链与 Agent 工作流的集成成本较高。本项目主流程使用 Nmap + 离线 VulnKB + Nuclei 安全模板；Nessus 仍然可以独立运行，作为补充扫描或结果对照。

## 这个项目是什么

- **薄二开**：上游 ARTEX 的核心代码尽量不改；新增能力集中在 `redteam/`、`skills/redteam-intranet/`、专用 worker 镜像和 compose 扩展里。
- **范围受控**：bridge 带鉴权、scope、端口级限制、越界拒绝和审计日志。
- **只读侦察 + 受控验证**：AD/SMB 只读采集、Nmap 服务发现、VulnKB 匹配、Nuclei 安全模板验证。
- **证据化**：结果进入证据登记与上游 proof chain / 能力账本，报告可复核。
- **不是**：不是无条件自动化利用工具，也不替代业务系统自身的加固。

## 适用环境：域环境与工作组环境

内网常见两类 Windows 环境本项目都覆盖，走同一套 bridge scope、越界拒绝和审计日志：

| 环境 | 只读能力 | 当前验证程度 |
|---|---|---|
| **域环境（Active Directory）** | LDAP 概览 / 用户 / 组与成员 / 密码策略 / Kerberos 线索（SPN、关闭预认证等）；`ldapdomaindump` 导出；SMB 签名、共享列表、共享根目录 ACL；SAMR 本地用户与组（含 Builtin 本地组别名） | 在实验域（域控 + 成员机）上实测通过，含最小 worker 独立运行、停止面板容器后的只读采集 |
| **工作组环境（Workgroup，非域）** | SMB 签名、共享列表、共享根目录 ACL；SAMR 本地用户与组；账号支持 `.\user`（本机）与 `HOST\user`（先按域尝试，失败后回退本地 SAM 登录） | 本地 SAM/SAMR、共享/ACL、本地管理员及 `LocalAccountTokenFilterPolicy=1` 场景已在加域主机的本地账号上实测；**严格未加域的工作组主机快照仍待社区补测** |

工作组环境的注意点：非内置管理员默认受远程 UAC（Remote UAC）过滤，SAMR 等远程只读请求可能被拒；只在授权演练中临时放开 `LocalAccountTokenFilterPolicy=1` 或使用内置管理员，验收后立即恢复。域环境建议使用只读域账号，不对 AD 做任何写入。

## 当前已完成并验证的能力

| 模块 | 内容 |
|---|---|
| 内网资产发现 | `redteam/scan-node` 封装 Nmap 外部扫描；bridge 做目标校验、端口级 scope 与越界拒绝 |
| 漏洞匹配与验证 | 离线 VulnKB（NVD / ExploitDB / Nuclei 模板元数据）+ `redteam/nuclei` 模板选择、执行与结果解析；默认只跑安全模板 |
| AD/SMB 只读 | `redteam/ad`：LDAP 概览/用户/组/Kerberos 线索、`ldapdomaindump` 导出；SMB 签名、共享列表、共享根目录 ACL；SAMR 本地用户与组（含 Builtin 本地组别名） |
| 专用最小 worker | `artex-redteam-worker:0.2.0`：基于 `debian:bookworm-slim`（digest 固定），约 241MB，UID 10001，运行时不依赖面板容器 |
| 证据与报告 | bridge evidence registry + 上游 Finding 证明链（`grants`、能力账本、`unlocked_chains`）；engagement 报告汇总 AD/SMB 只读覆盖 |
| MCP bridge | `redteam-intranet`：暴露 `redteam_*` 工具，带 Bearer 鉴权、scope 策略、审计日志；`/health` 返回工具链、worker 镜像 ID 等版本信息 |
| 自动验收 | `redteam/acceptance/`：R01–R10 验收、AD/SMB 只读验收、R08 故障注入与并发实跑脚本 |

**验证状态（2027-01-01）**

- Python 全量回归：**80 个 unittest PASS**
- Linux 容器（纯 LF 源码）全量 Go 回归：**56 个有测试的包通过、FAIL 0**
- 验收套件：**10 pass / 0 fail / 0 pending**（R08 为实机故障注入 + 并发后接入）
- AD/SMB 只读验收：**7 项通过**（能力目录、越界拒绝、AD 实时导出、SMB 签名/共享/ACL、SAMR）
- 停止 ARTEX 面板容器后，最小 worker 仍可独立完成域控 `overview` 与 `NETLOGON` ACL 只读采集

## 内网测试维度：准备探测什么

内网的暴露面远不止“域 / 工作组”两种身份环境。除了已经实现的 Windows 只读采集，本项目准备沿着下面这些常见的内网思路逐步扩展探测——**目标是尽可能多地把潜在问题找出来，帮助企业发现问题、修复问题、复测确认，而不是“尽可能拿下内网”**。所有探测都限定在授权 scope 内：先被动再主动、只读优先、限速、每步留证据。

| 维度 | 打算探测的内容 | 当前状态 |
|---|---|---|
| 身份与主机 | AD 域、工作组/本地 SAM、SMB/SAMR；Linux、信创、网络设备、IoT/OT 等异构主机 | AD 与工作组只读已有；其余规划中 |
| 资产与服务测绘 | IP 段、存活主机、端口/服务/版本、OS 与设备指纹、TLS 证书、共享 | Nmap 服务发现已有；更多指纹与资产归属待补 |
| 网络架构 | VLAN、DMZ、办公/生产/财务/访客等网段隔离、路由与 ACL 边界、VPN、代理、DNS/DHCP | 规划中（先被动再主动） |
| 权限与访问关系 | 本地/域组、共享与 NTFS ACL、SMB 签名、AD 委派与信任、有效权限 | 共享根 ACL、SAMR 已有；有效权限计算等规划中 |
| 账号生命周期 | 离职/调岗/长期未登录/临时/服务/共享账号是否仍可用、权限是否残留、旧会话是否有效 | 规划中 |
| 远程接入与第三方运维 | VPN/SSL VPN、堡垒机、远程桌面/WinRM、外包/厂商账号、临时授权与 MFA 强制情况 | 规划中 |
| 安全设备与防护体系 | 防火墙、WAF、IDS/IPS、EDR、NAC、上网行为管理、堡垒机、蜜罐、网闸/光闸 | 规划中（低噪声指纹识别，不做绕过） |
| 业务系统层（应用层） | 财务/ERP 等业务系统、OA、HR/CRM/SCM/WMS、数据库与中间件、数据库管理面板、DevOps、监控、文件共享、邮件、虚拟化 | 规划中（指纹识别、入口/接口/未授权面发现与受控验证） |
| 老旧系统 / EOL | 老版本产品与组件、停更操作系统、过期证书、旧 TLS、默认安装页；版本 → EOL/停更时间 → 历史 CVE 关联，形成“先打谁”的优先级 | 已有基础版：Nmap/NSE 指纹规则 + 离线 EOL 目录 + `legacy_score`（经现有 `match_assets`/`plan_nuclei` 输出）；深度 Web 指纹、受控利用接管属后续阶段 |
| 业务逻辑层 | 审批流绕过、金额/数量篡改、状态机非法跃迁、重复提交/并发双花、重放、越权导出、权限生命周期 | 规划中（测试租户/测试单据，生产只读） |
| 数据安全与导出 | 敏感数据位置地图、未授权导出、批量拉取、越权下载、脱敏缺失、网盘/共享匿名、对象存储暴露 | 规划中 |
| 备份与灾难恢复 | 备份文件/快照/备份管理台、对象存储 bucket、备份凭据、恢复后旧账号是否仍可用 | 规划中 |
| 内部人员风险 | 合法账号滥用路径：批量导出、越权查询、自审、代理审批、共享账号、长期会话 | 规划中 |
| AI 应用与智能体平台 | 本地 LLM 服务、AI 工作台、向量库、MCP 端点、模型网关；未授权、权限过大、RAG 数据源越权、提示词注入导致工具滥用 | 规划中（仅在授权测试环境验证） |
| 运维管理平台与自动化 | CI/CD、配置管理、监控/日志平台暴露面、计划任务/脚本中的硬编码凭据与共用 Key | 规划中 |

其中**应用层与业务逻辑层**是下一阶段的重点：不只列系统名称，而是按红队视角把“找系统 → 找入口 → 找接口 → 找数据/权限/业务逻辑缺陷”做成可执行的探测流程；问题清单以 Finding + 证据为主，整改建议和处理方式作为报告附录后期补充。

**工作原则**

- **发现问题、推动修复**：交付物是风险清单、证据、加固建议和复测结果，不是追求“域控拿下 / 全内网横向”。
- **授权与范围**：只在书面授权的 scope 内探测；bridge 做目标校验、端口级限制、越界拒绝，全程审计。
- **低噪声**：先做被动信息收集，再小范围主动扫描；限速，避免影响业务。
- **只读优先**：先只读枚举和证据化验证；受控利用只在批准后作为验证手段（当前以安全模板和只读采集为主）。
- **可复核**：每条发现绑定证据，企业可以按报告逐项整改和复测。

## 与上游的关系和借鉴来源

- **二开基线**：[BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) **v0.7.3**（tag `v0.7.3`，commit `13afe834033e8f46014b60936cf97fd27581476d`）。
- **上游提供的核心能力**：planner/worker 任务图、资产图 + 探索图、Finding 证明链、能力账本、clean-room、审批门禁、端口级 scope、Web 面板和 runner。本项目直接复用这些能力，不自造一套。
- **设计借鉴**：上游的 `grants` + 能力账本 + `unlocked_chains` 思路；早期在 `redteam/chain` 做过一个 bridge 侧薄原型，在上游 v0.7.3 内置这些能力后，旧入口已标记为兼容提示。
- **集成/使用的开源工具与数据**：Nmap（含 NSE）、ProjectDiscovery Nuclei 及模板、Impacket、ldap3、ldapdomaindump、离线 VulnKB、Docker Compose；本地模型路线可选 llama.cpp + Qwen GGUF。各组件版权与许可证归各自项目所有。
- **许可证**：上游为 **AGPL-3.0**，本仓库原样保留 [LICENSE](LICENSE) 与上游版权声明；再分发时请遵守 AGPL-3.0。
- **上游原版说明**（完整安装、配置、架构、API 等文档仍在生效）：
  [English](README.upstream.md) · [简体中文](README.upstream.zh-CN.md) · [Bahasa Indonesia](README.upstream.id.md) · [Deutsch](README.upstream.de.md) · [INSTALL.md](INSTALL.md)

## 仓库结构

```text
redteam/                             内网红队扩展（本项目主体）
  ad/                                AD/SMB 只读采集；Dockerfile.worker + build-worker.ps1
  bridge/                            redteam-intranet MCP bridge（鉴权 / scope / 审计）
  scan-node/                         Nmap 外部扫描节点
  vulnkb/                            离线漏洞知识库导入、匹配与策略
  nuclei/                            模板选择、执行与结果解析
  evidence/ engagement/ report/      证据登记、engagement 流程、报告生成
  acceptance/                        自动验收脚本与实验基线
  capabilities/ campaign/ chain/     能力目录、攻击链兼容层
skills/redteam-intranet/             ARTEX 技能说明（SKILL.md）
docs/                                设计、实施计划、联网审计、社区讨论稿
docker-compose.intranet-offense.yml  v0.7.3 内网改造 compose 扩展
Dockerfile.worker.intranet           worker 镜像（旧版入口）
README.upstream*.md                  上游原版 README（保留，勿与本文混淆）
```

## 从哪里看起

| 想了解 | 看这里 |
|---|---|
| 项目动机、能力边界、想和社区讨论的问题 | [docs/REDTEAM-COMMUNITY-DISCUSSION-20270101.md](docs/REDTEAM-COMMUNITY-DISCUSSION-20270101.md) |
| 下一阶段路线图（AI 分工 + 能力补齐） | [docs/REDTEAM-NEXT-ROADMAP-20270101.md](docs/REDTEAM-NEXT-ROADMAP-20270101.md) |
| 扩展模块目录与历史 | [redteam/README.md](redteam/README.md)、[redteam/PROGRESS.md](redteam/PROGRESS.md)、[redteam/UPSTREAM.md](redteam/UPSTREAM.md) |
| 演练流程与验收命令 | [redteam/ENGAGEMENTS.md](redteam/ENGAGEMENTS.md) |
| AD/SMB 只读采集 | [redteam/ad/README.md](redteam/ad/README.md) |
| MCP bridge | [redteam/bridge/README.md](redteam/bridge/README.md) |
| 实施计划与阶段文档 | [docs/](docs/)（P0–P2 执行计划、v0.7.3 集成计划、Phase 3 收敛说明） |
| 给 ARTEX Agent 的技能 | [skills/redteam-intranet/SKILL.md](skills/redteam-intranet/SKILL.md) |
| 上游平台的安装与配置 | [INSTALL.md](INSTALL.md)、[README.upstream.md](README.upstream.md)、[SECURITY.md](SECURITY.md) |

## 当前边界与路线图

以下内容**尚未完成或尚未完整验证**，欢迎社区一起补：

1. 严格未加域的工作组主机快照/主机上的完整验收（本地 SAM/SAMR 已在加域主机上验证）
2. 绑定 proof traffic 的 clean-room/流量证明级 Finding 验证
3. 内容发现与财务/ERP 等应用层的低噪声、可复核检查配方（老系统指纹规则与 EOL 目录已有基础版，深度 Web 指纹与更多产品规则待补）
4. **受控利用与接管验证**（在现有 Nuclei 模板分层与审批机制上扩展，不新增独立模块；尚未实现自动化配方；当前只到只读侦察与 Nuclei 安全模板验证）、凭据保险库与横向移动、VulnKB 维护、多主机对比
5. CI/打包/发布脚本与默认运行栈正式切换；更友好的前端展示

## 参与和反馈

- 欢迎在 Issues / Discussions 提交测试场景、误报样本、检查配方和设计建议。
- 提交日志、截图或配置前请**先脱敏**：不要上传真实客户数据、凭据、密钥、真实内网 IP/域名/主机名/账号。
- 本项目仅用于**已获授权**的安全测试与演练；使用者需自行确保测试范围合法合规。

## English

ARTEX-Intranet is a thin, AGPL-3.0 fork of [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) v0.7.3 focused on intranet red-team workflows: read-only AD/SMB enumeration (domain and workgroup / local SAM), Nmap/VulnKB/Nuclei validation, scoped MCP bridge, evidence and reproducible reports. It keeps the upstream core untouched and adds its modules under `redteam/` and `skills/redteam-intranet/`. The roadmap extends to broader intranet discovery — network architecture, asset mapping, permissions, security-device fingerprinting, and finance/ERP systems — with the aim of finding and fixing risks, not full takeover. The upstream documentation remains valid — see [README.upstream.md](README.upstream.md).

**Disclaimer**: This project is provided for authorized security assessments, red-team exercises, and security research only. Unauthorized scanning, intrusion, or any illegal use is strictly prohibited. The authors and contributors accept no liability for misuse, data loss, service disruption, or any other damage or legal consequence.

## 使用限制与免责声明

本项目（ARTEX-Intranet 及其内网扩展模块）仅用于**已获得明确授权**的安全评估、红队演练、教学研究与防御性验证。

- **禁止违法使用**：严禁将本项目用于未经授权的扫描、探测、入侵、渗透、横向移动、数据窃取、破坏，或其他任何违反法律法规、侵害他人合法权益的行为。
- **使用者责任**：使用者应自行确认对目标资产拥有授权，并遵守所在地的法律法规与合同约定；使用本项目产生的一切行为与后果，由使用者自行承担。
- **责任豁免**：作者与贡献者不对因使用或滥用本项目造成的任何直接或间接损失、数据损坏、业务中断、法律纠纷或其他后果承担责任；因违反授权范围或用于违法活动造成的后果，与作者及贡献者无关。
- **无担保**：本项目按“现状”提供，不附带任何明示或默示的担保，包括但不限于适用性、准确性、稳定性或不侵权的担保。
- **不对第三方修改负责**：作者与贡献者不提供针对特定目标的攻击、入侵或绕过服务，也不对第三方修改后的版本承担责任。

继续使用、复制、分发或修改本项目，即视为已阅读并同意以上说明。

## 许可证

本项目以 **GNU Affero General Public License v3.0 (AGPL-3.0)** 发布，详见 [LICENSE](LICENSE)。上游 ARTEX 的版权与许可证声明保留不变；第三方工具的许可证归各自项目所有。完整的使用限制与免责声明见上游原版说明的 “License and disclaimer” 章节：[README.upstream.md](README.upstream.md#license-and-disclaimer)。
