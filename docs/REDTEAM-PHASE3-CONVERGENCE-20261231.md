# Phase 3 收敛说明：自定义能力/证据入口到上游 v0.7.3 内置体系

本文记录 v0.7.3 升级后阶段 3 的收敛口径、已完成部分和剩余工作。原则是：
**上游已有的 AD 图/路径、证明链、能力账本、端口级 scope 不再自建；bridge 只做上游缺的
实时只读采集、兼容登记和编排。**

## 1. 当前状态

| 主题 | 状态 | 现状 |
|---|---|---|
| AD 图/路径 | **已接通** | `redteam_ad_readonly mode=ldapdomaindump` 输出标准 `ldapdomaindump` JSON；上游 `adgraph` 解析器已验证（56 records、62 nodes、38 edges、0 skipped）；任务 6 中 `ingest_ad_surface` 与 `ad_attack_paths` 已实际调用成功 |
| 能力账本 | **上游已接管（任务 6 实测）** | 任务 6 中 worker 通过上游 `report_finding` / `record_fact` 的 `grants` 写入能力账本，得到 6 个 `held`+`verified=true` 的 capability 节点、1 个 `required` 的 `act_as_admin`；planner 已按账本消费能力（`add_intent` 的 `consumes`）并把未证明的 `act_as_admin` 作为开放目标的证明门槛。bridge 的 `host_capability` / `redteam_record_capability` / `redteam_attack_state` / `confirm_capability.py` 仅作兼容提示 |
| 证据/Finding | **部分收敛** | 非 HTTP 采集（Nmap/SMB/LDAP）继续走 `evidence_registry` / `redteam_register_evidence`；Finding 的 proof、traffic binding、POC bundle、clean-room retest 使用上游。bridge 的 `verified` 只是人工确认，不代表上游证明 |
| 端口级 scope | **已加可选对齐配置** | bridge 的 `allowed_scopes` / tiers / targets 保留；任务端口级 scope、target gate、egress policy 以上游为准。新增可选 `REDTEAM_SCOPE_PORTS`（JSON：IP/CIDR → 端口串/数组/`all`）让 bridge 侧第二道防线也能按目标端口限制 nmap、nuclei 计划和固定端口 AD/SMB 工具；未配置时保持原行为。上游 task egress 仍不覆盖运行在宿主机上的 bridge 工具，因此需要限制端口时必须显式配置并镜像任务端口范围 |
| 旧入口清理 | **未做** | 不自动删除；旧入口先保留兼容，不再扩展为新的 AD 图/路径引擎 |

## 2. 能力词表对照

上游 `grants` 动词（`agent/capability_chain.go` `capabilityKinds`）：
`read_file`、`write_file`、`read_source`、`read_database`、`write_database`、
`request_internal`、`run_script_in_browser`、`read_other_user_data`、`know_credential`、
`know_signing_key`、`act_as_user`、`act_as_admin`、`execute_command`、
`reach_scoped_service`、`access_scoped_service`。

旧 bridge 动词到上游：

| bridge 旧动词（chain） | 上游 grant | 说明 |
|---|---|---|
| `uid0_shell` | `execute_command` | 在目标主机上执行命令的能力；对象写 host/上下文 |
| `execute_command` | `execute_command` | 同上 |
| `valid_credentials` | `know_credential` | 可用的登录；对象写清作用域（host/account/服务），不写密码或 hash 本身 |
| `http_endpoint` | `access_scoped_service` | 可访问的 task scope 内服务；必要时同时用 `reach_scoped_service` |
| `domain_network_access` | `reach_scoped_service` | 能到达 scope 内的另一服务/主机 |

对象（`object`）写清 host/URL 或存储位置；不写密码、token、key 本体。
`report_finding` 的 `grants` 与 `record_fact` 的 `grants` 均由上游服务端根据证明决定是否
入账；agent 不能自行把 claim 变成 verified。

## 3. 新流程（推荐）

1. **采集**：`redteam_ad_readonly` / `redteam_smb_readonly` / `redteam_smb_security`
   对已入 scope 且已在 campaign 内的 host 做只读采集；成功结果自动登记 bridge evidence，
   返回 `evidence_ref=evidence:<id>`。
2. **AD 图**：把 `ldapdomaindump` 导出的 JSON（用户/组/计算机/策略/信任）交给上游
   `ingest_ad_surface`，再用 `ad_attack_paths` 查询路径；不在 bridge 侧另建 AD 图。
3. **能力授权**：worker 在 `report_finding`（或 `record_fact`）里通过 `grants` 声明实际
   观察到、且能证明的能力；由上游证明链验证后入账，planner 从上游账本解锁下一步。
4. **证据**：普通采集观察仍可用 bridge evidence 登记并引用；Finding 的 traffic/proof、
   POC bundle、clean-room retest 全部使用上游，bridge 报告只做确定性汇总。
5. **scope**：任务级端口 scope 与 egress 以上游为准；bridge 继续按操作者配置的范围校验
   作为第二道防线。

## 4. 兼容策略

- `redteam_record_capability` / `redteam_attack_state` / `confirm_capability.py` /
  `attack_rules.json` 保留，但标记为 **bridge 兼容提示**，不参与上游证明判断；
- 不自动把 `host_capability` 迁移进上游账本，也不把两边的能力重复计数；
- `attack_rules.json` 不再扩展为通用路径引擎；新路径规划依赖上游 `capabilityHops` 与
  `unlocked_chains`；
- 旧入口在 v0.7.3 上完成端到端对照验证后再决定是否移除；在此之前保留回退。

## 5. 已做验证

- `ldapdomaindump` 导出经上游 `adgraph` 解析：56 条记录、62 个节点、38 条边、0 跳过；
- 任务 6 中 `ingest_ad_surface` 成功、`ad_attack_paths` 已调用；
- 任务 6 上游能力账本实测（仅记录节点 id/动词/证明关系，不复制凭据）：
  - `held`+`verified=true` 的 capability 节点：160/163 `know_credential`（proving_ids 159/162）、
    232/282 `reach_scoped_service`（proving_ids 231/281）、250 `access_scoped_service`
    （proving_ids 249）、265 `read_file`（proving_ids 264）；
  - `required`+`verified=false` 的 capability 节点 156 `act_as_admin`（precondition 指向有效域凭据）；
  - planner activity 12829 的 `add_intent` 显示 `consumes: [250]` 并 `gains: [{verb: act_as_admin, ...}]`；
    planner activity 8516 的 thinking 显示开放目标 #151 因 `capabilities_required #156 act_as_admin unverified`
    未满足；worker activity 7544 记录其上报了 `reach_scoped_service` grant。
  - 说明：这些 capability 的 `verified=true` 是上游服务端对 proof/provenance 的判定；任务 6 当前 8 条
    finding 的 `verification_status` 仍是 unverified（未绑定 proof traffic），clean-room/流量证明不在本次验证范围内；
- 上游单元级验证：Windows 上 `go test ./agent -run 'Capability|Grant|Provenance'` 28 个顶层用例全部 PASS
  （含 `TestReportFindingRecordsItsGrants`、`TestRecordFactGrantsFollowItsProvenance`、
  `TestChainAdvancesFromGrantToGrant`、`TestCapabilityPathInUnlockedChains` 等）；
- Linux Go 全量回归（`ghcr.io/baarai/artex:0.7.3` 容器 + Linux Go 1.26.12 + 纯 LF 源码归档）：
  56 个有测试的包全部通过（`OTHERS_EXIT=0`、`AGENT_EXIT=0`、`SERVER_EXIT=0`，`FAIL` 0 行）。
  初跑遇到的两个环境性失败已分别复跑通过：`agent` 的 `TestPyExecEnvNamesMatch` 因 Windows
  CRLF 使 `py_exec.py` 出现 `\r` 字段（改用 `git -c core.autocrlf=false archive` 的 LF
  归档后通过）；`server` 的 6 个 root 隔离自测因 `go test` 把测试二进制放在 root-only 的
  `/tmp/go-build...`、降权到 uid 10001 后无法执行（改用
  `go test -c -o /tmp/server.test ./server && chmod 755` 后通过）；
- P2 只读验收脚本 `redteam/acceptance/run_p2_readonly.py` 6 项通过（能力目录、越界拒绝、
  AD 实时导出、SMB 签名、共享列表、共享根目录 ACL）；
- 结论：采集 → AD 图、grants → 能力账本 → planner 消费已在任务 6 实际发生；clean-room retest 与
  流量证明绑定仍未覆盖（finding 仍为 unverified）。

## 6. 剩余工作

1. ~~bridge 工具描述 / `redteam-intranet` 技能同步新流程措辞~~（已完成：
   `redteam_record_capability` / `redteam_attack_state` 描述已标记 legacy compatibility hint，
   `SKILL.md` 已改为优先上游 `record_fact`/`report_finding` grants 并给出旧词对照。8792 bridge
   已在后续重启并加载新描述；本轮验收结束后已停止，需要时重新启动）；
2. ~~用一个可证明的 Finding 在实验域验证上游 `grants` → 能力账本 → `unlocked_chains` 端到端~~
   （已完成门禁/消费级验证：任务 6 产生 6 个 held+verified 能力节点与 1 个 required `act_as_admin`，
   planner `add_intent consumes [250]`、开放目标 #151 以 `#156 act_as_admin unverified` 为门槛；
   上游单元测试 28 个 PASS；Linux 容器全量 Go 回归 56 个测试包通过。未做的是绑定 proof traffic 的
   clean-room/流量证明级 Finding 验证，这属于上游证明链本身的验证，不是 grants 接线问题）；
3. ~~核对 bridge 报告生成器不再把旧 `host_capability verified` 表述为上游证明型能力~~
   （已改：报告第 4 节改为“Bridge 兼容能力提示（host_capability）”，列名
   `operator_confirmed` / `legacy_unlocked_chains`，并注明不是上游 grant/proof/finding/scope）
4. ~~核对任务端口级 scope 与 bridge scope 的一致性（bridge 仅第二道防线）~~
   （已加可选 `REDTEAM_SCOPE_PORTS` 配置与强制校验：`redteam_nmap_scan` 受限目标必须显式
   `ports` 且全部在允许集合，`profile=discovery` 在受限目标上被拒绝；`redteam_ad_readonly`
   按 389/445、`redteam_smb_readonly` / `redteam_smb_security` 按 445 校验；
   `redteam_plan_nuclei` / `redteam_run_nuclei` 校验计划目标 host:port；`/health` 返回
   `scope_ports` 摘要。语义：任意匹配的 IP/CIDR 条目允许该端口，`all` 表示该条目无限制；
   没有匹配条目的主机不限制。覆盖范围与限制见 ENGAGEMENTS.md “端口级 scope”一节）；
5. 视需要给旧 `host_capability` 做只读对照查询，**不自动迁移、不重复计数**。

> 端口级 scope 的限制：`REDTEAM_SCOPE_PORTS` 是操作者显式镜像的 bridge 第二道防线，不是
> 从上游任务自动同步；上游 task egress 只管沙箱内 worker，不管宿主机上的 bridge 工具。
> `redteam_windows_services` 只读已有扫描结果；L2 隔离/nping 与端口无关；已存在的扫描
> 结果在配置变更后不会自动收紧。未配置该变量时 bridge 行为与之前一致。
>
> 单元验证：bridge 测试新增 `test_scope_ports_configuration` 与
> `test_scope_ports_restrict_nmap_fixed_ports_and_plans`，覆盖解析、叠加语义、配置校验、
> nmap 端口拒绝/隐式端口拒绝/discovery 拒绝、固定端口校验、nuclei 计划 host:port 校验与
> 越界目标拒绝；bridge 单测 27 个通过，全量 Python 回归 **72 个 unittest PASS**。

## 7. 非目标

- 不在 bridge 侧实现 AD 利用、密码喷洒、Kerberos 票据请求或横向移动；
- 不修改上游 v0.7.3 的证明链、能力账本或 scope 判定逻辑；
- 不因本次收敛删除旧 worktree、旧镜像、备份或回滚引用。
