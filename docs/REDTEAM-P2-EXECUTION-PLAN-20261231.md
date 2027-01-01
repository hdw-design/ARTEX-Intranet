# ARTEX 内网红队 P2 执行计划：Windows / AD 只读覆盖

日期：2026-12-31  
适用分支：`redteam/nuclei-first`  
关联路线图：`docs/REDTEAM-IMPLEMENTATION-ROADMAP-20261230.md` 阶段 2  
当前实验环境：`example.test`，DC `DC_IP`（`dc.example.test`），加域主机 `WIN_IP`；授权范围以操作者设置的 bridge scope 为准。

本文是阶段 2 的逐项执行清单和现状基线，取代路线图中“AD 部分依赖尚未搭建的实验域”的旧描述。凭据只由操作者在运行时通过环境变量提供，不进入文档、报告、审计、Git 或模型提示词。

> **2026-12-31 更新**：上游 `v0.7.3` 已可用，包含 AD 离线图/路径、证明型 Finding、能力账本和端口级 scope。新的顺序是先按 [v0.7.3 迁移计划](REDTEAM-UPSTREAM-V073-INTEGRATION-PLAN-20261231.md) 升级基线，再在 v0.7.3 上继续 P2-9/P2-10；本计划中的自建 chain/图分析部分将尽量改为复用上游，不再继续扩展重复实现。

## 1. 目标与边界

**目标**：在隔离的 Windows/AD 环境中，把服务发现、只读目录/共享/账号枚举、SMB 配置观察和证据登记做成可重复的操作者工具，并保持固定 schema、范围校验、审计与人工复核边界。

**本阶段不做**：

- 口令喷洒、口令猜测、改密、创建/修改 AD 或本地账号/组；
- Kerberos TGS/AS-REQ 请求、Kerberoasting、AS-REP roasting；
- SMB 写入、删除、改权限、改属主、利用或横向移动；
- 把只读结果自动升级为 Finding、`verified` 能力或“已控制”；
- 用模型生成的任意命令替换固定工具。

**通用约束**：

- 每个工具都要先校验 host 已属于指定 scan 的 campaign，并在 bridge 允许的 scope 内。
- 每次认证只做一次；凭据来自 bridge/CLI 进程环境或操作者的本地凭据映射文件，不接受工具参数。
- 成功或语义完整的观察结果默认登记 `evidence` 表并返回 `evidence_ref`；失败、不可达、拒绝访问和空结果要结构化返回，不伪装成“安全”或“有漏洞”。
- 原始输出有界保留、脱敏；审计不记录密码。

## 2. 当前状态（2026-12-31）

| 编号 | 工作项 | 状态 | 当前交付/实测 |
|---|---|---|---|
| P2-1 | AD 只读 LDAP/SMB 框架 | **已完成** | `redteam/ad/ad_readonly.py`、`run_ad_readonly.py`、MCP `redteam_ad_readonly`；`overview/users/groups/kerberos-clues/smb-shares/all`；host 校验、evidence、审计已接入 |
| P2-2 | Kerberos 只读线索 | **已完成** | 只读 LDAP 的 `servicePrincipalName`、`userAccountControl`、`dontRequirePreAuth`；列出 SPN 账户和关闭预认证账户；不发 TGS/AS-REQ。当前域普通用户 SPN 为空、关闭预认证为空 |
| P2-3 | Windows 服务暴露映射 | **已完成** | MCP `redteam_windows_services`；从已有 Nmap normalized 结果映射 WinRM/RDP/MSSQL/SMB/LDAP/Kerberos 等，不新增探测、不需要凭据；DC `DC_IP` 实测暴露清单 |
| P2-4 | 通用 SMB 只读共享/目录适配 | **已完成（DC 已验证）** | MCP `redteam_smb_readonly` 的 `mode=shares`；逐主机本地凭据优先（`REDTEAM_SMB_CREDENTIALS_FILE`），再回退单账号/AD 账号；支持 `HOST\user`、`.\user`；DC `DC_IP` 实测共享列表并自动登记 evidence |
| P2-5 | 工作组本地用户/组只读（SAMR） | **已完成（DC 与成员机本地 SAM 均已实测）** | `redteam_smb_readonly` 的 `mode=samr`；worker SAMR 只读枚举 SAM 域、用户、组与本地组别名。DC `DC_IP` 返回 `LABDOMAIN` 5 个用户、15 个组，`Builtin` 空；成员机 `WIN_IP` 在通过 VMware Tools 本地管理员上下文设置 `LocalAccountTokenFilterPolicy=1` 后，`localadmin` host-profile 执行 `mode=samr` 成功（evidence `evidence:ev-20261231-114111-02e2bc`）：账号域 `WIN_HOSTNAME` 返回 6 个本地用户（Administrator、DefaultAccount、defaultuser0、Guest、localadmin、WDAGUtilityAccount）、`groups_count=1`（占位组 None，RID 513）；`Builtin` 域 `aliases_count=19`（Administrators、Users、Remote Desktop Users 等本地组）。此前 `rpc_s_access_denied` 为远程 UAC 令牌过滤；worker 已修复为同时调用 `hSamrEnumerateAliasesInDomain`（原实现只枚举 groups 会漏掉本地组），并重建 `artex-redteam-worker:0.2.0` |
| P2-6 | SMB 签名/能力观察 | **已完成（DC 与成员机均已复测）** | MCP `redteam_smb_security`；固定 Nmap NSE `smb2-security-mode,smb2-capabilities`；不登录、不用凭据；DC `DC_IP` 为 `signing=required`（SMB 3.1.1）；`WIN_IP` 当前复测为 `signing=not_required`（SMB 3.1.1） |
| P2-7 | 共享/NTFS ACL 只读细节 | **已完成（共享根目录 ACL）** | `redteam_smb_readonly` 的 `mode=acl`：SMB2 `QUERY_INFO(SECURITY)` 读取共享根目录 owner/group/DACL 并解析 ACE。DC `NETLOGON` 读到 9 条 ACE；DC 全共享 3 个可读、`ADMIN$`/`C$` 返回 `access_denied`；`WIN_IP` 的 `测试` 共享读到 4 条 ACE（含 Everyone `0x001F01FF`）。**只覆盖共享根目录对象安全描述符，不是 Server Service 共享级 ACL，也不是有效权限结论** |
| P2-8 | AD/SMB 专用 worker 镜像 | **已完成（最小 Debian slim + digest 固定 + 面板停止独立验收）** | `redteam/ad/Dockerfile.worker` 改为基于 `debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c`，固定 `python3=3.11.2-1+b1`、`python3-ldap3=2.9.1-2`、`python3-impacket=0.10.0-4`、`python3-ldapdomaindump=0.9.3-2`；`artex-redteam-worker:0.2.0` 约 241MB（镜像 ID `sha256:2d517dc0e9e5f976a959ca4ffaae3eba7d24b3563fb84bb2cef839214100524c`），以 UID 10001 运行；`build-worker.ps1` 默认使用该 digest。bridge `/health`、启动审计和版本快照新增 `ad_worker_image_id`。域控冒烟 `overview`、`samr-enum`、`ldapdomaindump` 均成功；停止 ARTEX 面板容器期间 `overview` 与 `NETLOGON` ACL（9 ACE）仍成功，随后恢复面板。`REDTEAM_AD_WORKER_IMAGE` 优先于旧 `REDTEAM_AD_CONTAINER` |
| P2-9 | 工作组差异与负结果实测 | **已完成（本地 SAM/组别名已实测；严格未加域差异未覆盖）** | 已测通过：SMB 签名 `not_required`、共享列表、`测试` 共享根目录 ACL 4 ACE（evidence `evidence:ev-20261231-102054-774215` / `evidence:ev-20261231-102055-c708b0` / `evidence:ev-20261231-102056-39f82a`）；逐主机本地管理员 `localadmin`（裸用户名、host-profile）共享/ACL（evidence `evidence:ev-20261231-110835-82f9c0` / `evidence:ev-20261231-110836-5f7292`，本轮复测 `evidence:ev-20261231-113740-fc33e6` / `evidence:ev-20261231-113742-6ad094`）。负结果（CLI JSON 在 `redteam/engagements/eng-lab-20261231/`）：设置策略前 `localadmin` 对 `C$`、`ADMIN$` 与域账号 `domainuser` 对 `C$` 的 ACL 读取返回结构化 `access_denied`（整体 `ok=true`、0 ACE），`localadmin` 与 `domainuser` 对 `测试` 均为 `acl_observed` 4 ACE；`localadmin` 对 `C$` 的 `smb-shares` 目录列表返回 `STATUS_ACCESS_DENIED`；不存在的共享 `NoSuchShare_xyz` 返回 `STATUS_BAD_NETWORK_NAME`；`domainuser` 对 `测试` 目录列表成功（2 项）。本地 SAM：通过 VMware Tools 以本地管理员 `localadmin` 上下文在成员机设置 `LocalAccountTokenFilterPolicy=1`（原值不存在；设置后 `reg query` 为 `0x1`）并重测，`mode=samr` 成功（evidence `evidence:ev-20261231-114111-02e2bc`：账号域 6 本地用户、Builtin 19 本地组别名），随后 `localadmin` ACL 对 `测试` 与 `C$` 均 `acl_observed`（4 / 5 ACE，evidence `evidence:ev-20261231-114031-b76772` / `evidence:ev-20261231-114032-f21744`）。严格未加域工作组差异需另备工作组主机/快照，当前成员机是加域主机，未覆盖 |
| P2-10 | 验收、报告、能力目录与技能同步 | **已完成（AD+SMB 只读验收 7 项通过，含 SAMR）** | 工具说明和 SKILL 已同步；能力目录 `ad.ldap_enum` / `ad.kerberos_enum` 为 `available` 并指向 `redteam_ad_readonly`；engagement 报告包含 AD/SMB 只读覆盖汇总（不等于 Finding/verified）；`run_p2_readonly.py` 新增 `--smb-samr`，在 v0.7.3 + 最小 worker 上实测能力目录、越界拒绝、实时 AD、SMB 签名、共享、共享根目录 ACL、SAMR（域/本地用户与 Builtin 组别名）共 **7 项全部通过**，产物 `acceptance/p2-readonly-minimal-samr.json` |

已知环境事实：`WIN_IP` 的 445/135 等端口会随 VM/防火墙状态变化；2026-12-31 复测时 445 已恢复并完成上述 ACL 读取与本地 SAM 实测。成员机 `LocalAccountTokenFilterPolicy=1` 已通过 VMware Tools 的本地管理员 `localadmin` 上下文设置（`reg query` 确认 `0x1`）；如需恢复可执行 `reg delete` 删除该值。SAMR 成功后在 `Builtin` 域以 `aliases` 返回本地组，`groups` 仅返回账号域的全局组/占位组。严格未加域工作组差异未覆盖，需另备工作组主机或快照。任何调用前都应重新读取端口/扫描结果，不沿用旧结论；`DC_IP` 本轮测试时可达。`KALI_IP`（Kali）和 `LAB_LINUX_IP`（Metasploitable2）属于同一次整体实验范围，但不属于本 P2 文档的 AD 重点。

## 3. 逐项执行清单

### P2-7 共享/NTFS ACL 只读细节（已完成，保留限制）

**要解决的问题**：当前 `mode=shares` 只能证明某账号能否列出共享或目录，不能说明安全描述符中的属主、DACL、ACE、SID 和访问掩码。需要把“可访问性观察”和“对象安全描述符读取”分开记录。

**实现方案**：

1. 在 `redteam_smb_readonly` 增加 `mode=acl`（worker 对应 `smb-acl`），接受可选的 `share`、`limit`。（已实现）
2. 对每个目标共享，打开共享根目录句柄（只请求 `READ_CONTROL`/属性，不写），用 SMB2 `QUERY_INFO` 的 security information 读取 owner/group/DACL；不调用 Set、不请求写 DACL/改属主。
3. 解析安全描述符头部、owner SID、group SID、DACL 头和 ACE；返回 ACE 类型、继承标志、原始 access mask、可读的权限位标签、SID；常见 well-known SID 可附标签，域/本地 SID 不强行猜名称。
4. 区分并明确标注：
   - `ntfs_share_root_security_descriptor`：共享根目录的对象安全描述符（NTFS/文件系统 ACL）；
   - 若后续能够通过 Server Service RPC 以足够权限读取，才另列 `share_level_security_descriptor`；当前普通测试账号对 `NetrShareGetInfo/Enum` 的 502/503 级别返回 `access_denied`，不能把它和 NTFS ACL 混为一谈。
5. 单个共享的 `access_denied`、空 DACL、无权限读取安全描述符、共享不存在等都要按共享记录为结构化结果；不能因某一共享失败把整个工具包装成远程执行错误。（已实现）
6. 返回 `status`、`observed_count`、`denied_count`，输出有界；默认登记 evidence；不做权限变更、不写文件、不修改属主。
7. 单测：用手工构造的安全描述符覆盖允许/拒绝 ACE、继承标志、已知/未知 SID、空 DACL；用真实 DC 共享和 `WIN_IP` 共享做 CLI/MCP 实测。（已通过）

**验收**：

- DC 上至少一个普通账号可访问的共享返回 owner/group/DACL 和 ACE 摘要，evidence_ref 可回查；
- 无权限共享返回明确的 `access_denied`（或等价结构化状态），不声称读取成功；
- 不把共享根目录的 NTFS ACL 误写成“共享级 ACL”或“有效权限结论”；
- bridge/worker 测试全通过，且密码不出现在输出、审计、证据中。

**当前限制**：Server Service 的共享级安全描述符（例如 `NetrShareGetInfo/Enum` 的 502/503 级别）需要测试账号不具备的权限；当前普通实验账号返回 `access_denied`。因此本项不声称已经读取“共享级 ACL”，也不计算某账号的有效权限；如后续需要，应在有足够权限的独立实验账号和更严格验收下另加模式。

### P2-8 AD/SMB 专用 worker 镜像（已完成）

**问题**：当前 worker 由宿主机 CLI 复制到测试面板容器 `/tmp` 执行，依赖测试面板镜像里的 `ldap3`/`impacket`，镜像内容会随面板版本漂移，且不是最小执行环境。

**当前落地（2026-12-31）**：

- 已新增 `redteam/ad/Dockerfile.worker`、`.dockerignore`、`build-worker.ps1`；v0.7.3 上构建产物为 `artex-redteam-worker:0.2.0`，镜像内固定 `/opt/redteam/ad_readonly.py` 入口（非 root UID 10001），Debian 包固定为 `python3-ldap3=2.9.1-2`、`python3-impacket=0.10.0-4`。
- 宿主机 `run_request(request, image=...)` 通过一次 `docker run --rm -i --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,size=16m` 执行，JSON 请求只经 stdin；旧 `REDTEAM_AD_CONTAINER` 路径保留为显式回退。
- bridge `/health` 现在返回 `ad_worker_mode`（`image`/`container`）和 `ad_worker_image`，工具返回/evidence 记录 `worker_backend=image`、`worker_target`；当前 bridge 已切换到 image 后端。
- 影子实测：`overview` 7 用户/48 组；DC SAMR `LABDOMAIN` 5 用户/15 组；DC `shares` 与 `WIN_IP` `测试` ACL 4 条 ACE，与旧容器关键字段一致。证据：`evidence:ev-20261231-035204-b3e7d2`、`evidence:ev-20261231-035205-381f46`、`evidence:ev-20261231-035209-fe5d1c`。
- 已完成（2027-01-01）：基础镜像改为最小 `debian:bookworm-slim` 并以 digest 固定；`python3`、`python3-ldap3`、`python3-impacket`、`python3-ldapdomaindump` 版本固定；镜像约 241MB。域控上 `overview`、`samr-enum`、`ldapdomaindump` 冒烟通过；停止 ARTEX 面板容器期间 `overview` 与 `NETLOGON` ACL（9 ACE）仍可读，随后恢复面板；`/health` 新增 `ad_worker_image_id`。

**实现方案**：

1. 新增专门的最小 worker 镜像构建文件（固定 Python 基础镜像 digest、固定 `ldap3` 与 `impacket` 版本、固定系统包），只安装读取所需依赖，不放 ARTEX 源码/数据库/凭据。
2. 将 `ad_readonly.py` 作为镜像内固定入口（例如 `/opt/redteam/ad_readonly.py`），不依赖运行时 `docker cp`；宿主机 runner 只通过 stdin 发送 JSON 请求，凭据不进入 `docker run`/`docker exec` 参数、环境变量或容器文件。
3. 容器以非 root、无特权、只读根文件系统、无宿主挂载、受限网络运行；仅允许访问实验 scope 网络。需要写临时文件时使用受限 `tmpfs`。
4. 宿主机 runner 的默认容器配置切换为专用 worker；保留 `REDTEAM_AD_CONTAINER` 显式覆盖，但 health/预检显示 worker 来源和版本。镜像 digest、依赖版本写入 health、工具结果和报告元数据。
5. 操作者构建/检查脚本，包含镜像构建、依赖版本核对、无凭据/无项目挂载检查；不把构建/安装权限交给模型。
6. 先用与当前容器相同的 JSON 请求做影子调用（同一目标、同一只读模式），对比关键字段一致后，再切换为默认 worker；旧面板容器路径保留为显式回退并注明风险。

**验收**：

- 全新机器按文档可构建/启动专用 worker；`/health` 显示实际 worker 名称/镜像 digest；
- `overview`、`smb-shares`、`samr`、`acl` 在同一目标上与旧路径结果一致（允许字段补充但不丢关键字段）；
- 无密码/token 出现在镜像层、容器环境、命令行、输出、审计或 evidence；
- 面板容器停止时 AD/SMB 工具仍可工作。

### P2-9 工作组差异与负结果实测

- `WIN_IP` 445 恢复后：验证逐主机本地凭据（`HOST\user`/`.\user`）、本地 SAM 用户组、SMB 签名、共享列表和共享目录、ACL 读取权限拒绝场景。
- 记录“不可达/拒绝访问/空共享”为负结果与覆盖缺口，不等同于无风险。
- 只用已有 Nmap 结果做 NetBIOS/mDNS/LLMNR/WS-Discovery 等服务暴露映射；不新增广播嗅探或范围外探测。若要主动探测，必须另行明确 scope 与风险层级。
- 只在操作者显式提供凭据时测试本地账号；不做空会话/guest 自动尝试，不做口令喷洒。

### P2-10 验收、报告与目录同步

- 在 `redteam/acceptance/` 增加 P2 只读场景（DC LDAP、DC SMB/SAMR、签名、ACL、`WIN_IP` 不可达负结果、越界 host 拒绝、缺凭据 config_error）。
- 报告生成器汇总每个主机的 AD/SMB 只读覆盖：工具、模式、状态、evidence_ref/hash、失败/拒绝/覆盖缺口；不把 inventory 写成 Finding。
- `capabilities/catalog.json` 仅在对应工具/验收真实可用后更新状态，并保留“需要人工复核”的限制说明。
- 更新 `ENGAGEMENTS.md`、`bridge/README.md`、`ad/README.md`、`skills/redteam-intranet/SKILL.md` 和 `PROGRESS.md`。

## 4. 回滚与安全

- 所有 P2 工具默认只读；任何新增模式先加代码和单测，再通过操作者映射切换。没有自动执行破坏性操作。
- 专用 worker 切换前保留旧容器回退；镜像升级可回退到上一 digest。
- 若发现任何写入、口令喷洒、票据请求或范围外访问行为，立即停用该工具/镜像并在 `PROGRESS.md` 记录失败原因，不以“实验”为由继续。
- 凭据、token、原始敏感 transcript 不进入 Git、文档、报告或工具输出；打包前按 `ENGAGEMENTS.md` 的排除清单检查。

## 5. 立即执行顺序

1. **先做 v0.7.3 基线迁移**：冻结当前改动、备份运行数据、建立 v0.7.3 worktree、移植薄二开；详见 [迁移计划](REDTEAM-UPSTREAM-V073-INTEGRATION-PLAN-20261231.md)；
2. **在 v0.7.3 上重跑 P2**：P2-9 工作组差异（`WIN_IP` 的本地 SAM 需要更高权限凭据；继续补本地凭据/SMB 签名/负结果验收）和 P2-10 验收与报告；
3. **P2-8/P2 收尾**：专用 worker 镜像重建到 v0.7.3 基础、最小化/digest 固定和面板容器停止后的独立验收；
4. 迁移和验收全部通过后，按操作者要求再决定是否提交 Git；不自动提交。
