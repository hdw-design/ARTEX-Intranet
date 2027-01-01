# ARTEX Redteam 升级到上游 v0.7.3 的迁移计划

日期：2026-12-31  
当前分支：`redteam/nuclei-first`（HEAD `72e42b1`）  
目标基线：上游 `BaaRai/ARTEX` **v0.7.3**（tag commit `13afe834033e8f46014b60936cf97fd27581476d`，2026-12-30）  
上游本地克隆：`ARTEX-BaaRai`（本地 `main` 仍停在 `b4b54b59`，不要用本地 main 当基线）

## 1. 结论

**应该升级到 v0.7.3，再继续补 P2。** 上游 v0.7.3 已经包含我们正在自建的 AD 图/路径分析、证明型 Finding、能力账本、端口级 scope 等能力；继续在 v0.7.2 上扩展会增加重复实现和未来迁移成本。

升级采用“**v0.7.3 基线 + 薄二开移植**”，不做两个不相干历史的盲目 merge，也不把 v0.7.3 的一小部分 commit cherry-pick 到当前基线。

## 2. 当前状况（2026-12-31）

### 2.1 我们的工作树

- HEAD：`72e42b1 feat(redteam): complete P0/P1 trust baseline and AD read-only framework`。
- 当前基线：`739f3bf baseline: ARTEX v0.7.2 intranet-offense snapshot`；本仓库与上游历史不共享，是独立孤儿基线。
- 未提交改动：P2 执行计划、AD/SMB ACL、专用 worker 镜像、文档和 IP 占位符清理等；不要把这些改动丢掉。
- 当前 bridge（运行时实例）：`tools=16`、`ad_worker_mode=image`、`ad_worker_image=artex-redteam-worker:0.1.0`、`ad_readonly_enabled=true`、`smb_readonly_enabled=true`、`audit_ok=true`。
- 当前测试：11 个 Python 套件共 **66 个 unittest PASS**（ad 7、bridge 24、campaign 3、capabilities 4、chain 7、engagement 3、evidence 3、nuclei 3、report 1、scan-node 5、vulnkb 6）。
- 本地官方镜像只有 v0.7.2 系列；专用 worker 镜像基于 `artex-worker-intranet:0.7.2`，大小约 807MB，尚未切换基础镜像 digest。

### 2.2 相对 v0.7.2 的核心改动

核心（`redteam/` 和 `docs/` 之外）改动只有：

| 文件 | 改动 |
|---|---|
| `.gitignore` | 曾增加 `.env.itest`；上游 v0.7.3 已用 `.env.*` + `!.env.example` 覆盖，迁移时以新版为准并去掉冗余行 |
| `Dockerfile.worker.intranet` | 增加 `skills/redteam-intranet` 拷贝和可读性校验；基础镜像 pin 仍是 0.7.2 |
| `docker-compose.intranet-offense.yml` | 增加 `redteam-intranet` 技能 seed；镜像标签和 `ARTEX_VERSION` 仍是 0.7.2 |
| `skills/redteam-intranet/SKILL.md` | 我们自己的工具使用说明；上游另有 `ad-network-audit` 等技能，需避免重复/冲突 |

其余主要是新增 `redteam/` 目录及文档。**移植面小，主要风险在镜像、数据库迁移和 API/MCP 回归。**

### 2.3 上游 v0.7.3 中直接相关的升级

| 上游能力 | 对应我们现有/计划的重复实现 | 迁移决策 |
|---|---|---|
| `ad-network-audit` 技能 | 我们的 AD 检查清单/技能说明 | 复用上游检查清单和边界，`redteam-intranet` 只保留 bridge 入口与补充说明 |
| `adgraph`、`ingest_ad_surface`、`ad_attack_paths`、`docs/ad-graph.md` | `redteam/ad` 后续想做的 AD 图/路径/报告分析 | 上游只读离线消费 BloodHound/certipy/ldapdomaindump；我们保留实时只读采集器，把采集结果导出后交给上游，不再自建图引擎 |
| capability ledger、`report_finding`/`record_fact` 的 `grants`、`attack_state`、`unlocked_chains` | `redteam/chain/attack_chain.py`、`confirm_capability.py`、`redteam_attack_state` | 以平台内置账本和证明规则为主；自定义 chain 工具逐步降为兼容层/退役 |
| proof-carrying PoC bundles、traffic evidence 校验、clean-room retest、detached export signatures | `evidence_registry`、手工确认、engagement 报告里的复核逻辑 | Finding 的证明链用上游；`evidence_registry` 只保留 Nmap/SMB/LDAP 等非 HTTP 证据的登记 |
| port-level task scope、target gate、egress policy | bridge 自己的 scope 校验 | scope 主策略用上游；bridge 侧继续保留范围校验作为第二道防线 |
| `oob_check`、`py_exec`、`AuthMatrix`、`task_mode=ctf` 等 | P2/P3 后续计划中的相关项 | 直接复用，不再排自研 |

### 2.4 版本/环境耦合点

迁移前必须处理的 0.7.2 硬编码，至少包括：

- `Dockerfile.worker.intranet` 的 `ARTEX_WORKER_BASE` / `ARTEX_TOOLBOX_IMAGE` 基础镜像 pin；
- `docker-compose.intranet-offense.yml` 的 panel/worker/runner/image tag、`ARTEX_VERSION`、worker image 环境变量；
- `redteam/bridge/server.py` 的 `nuclei_image` 默认值，`redteam/bridge/start-bridge.ps1` 的 `-NucleiImage` 默认值；
- `redteam/nuclei/run_nuclei.py` 的 `DEFAULT_DOCKER_IMAGE`；
- `redteam/preflight.py` 的默认镜像与修复提示；
- `redteam/ad/Dockerfile.worker`、`redteam/ad/build-worker.ps1` 的专用 worker 基础镜像；
- 测试 fixture 和当前文档里的版本号。历史验收记录保留原始版本标注，不改写历史结果。

建议把“当前 ARTEX 镜像标签”收敛到一个共享配置/环境变量（例如 `ARTEX_IMAGE_TAG`），由 compose、bridge、preflight 和 worker 构建脚本读取，避免下一次升级再次散落修改。

### 2.5 工具链与镜像风险

- 上游 v0.7.3 `go.mod` 要求 Go `1.26.12`；本机当前 `go version` 是 `1.26.4`，需要确认工具链自动下载或升级 Go，否则 Go 测试/构建可能受阻。
- 本机有 Node `24.14.0`、pnpm `10.30.2`；如果做前端/完整镜像构建，需要按上游要求核对。
- 本机目前只有 0.7.2 官方镜像。v0.7.3 的 panel/worker/runner/egress-proxy 需要拉取或从 v0.7.3 源码构建；镜像源不可用时准备离线 tar/构建方案。
- 上游 v0.7.3 含大量数据库迁移。升级前必须备份现有测试栈数据库/volume；迁移后不回退到旧数据库，仅通过备份恢复。

## 3. 迁移原则

1. **锁定 tag，不追 main**：以 `v0.7.3` tag 为唯一上游基线，升级完成并验收后再评估后续 tag/main。
2. **薄二开**：继续只保留 `redteam/`、`skills/redteam-intranet`、少量 Docker/compose 扩展；不改上游 Go 核心，除非回归证明必须改。
3. **不重复实现**：上游已有的 AD 图、证明链、能力账本、端口 scope 不再自建；我们的桥只做上游缺的实时采集和编排。
4. **先跑通再替换**：先让 v0.7.3 + 我们的桥跑通，再逐步把自定义 chain/evidence 入口映射到上游工具；不要一次性删旧入口。
5. **旧基线和旧镜像保留**：升级分支、旧 `redteam/nuclei-first`、旧 0.7.2 镜像和数据库备份保留到验收通过。
6. **不泄露运行凭据/测试地址**：计划和文档使用 `DC_IP`、`WIN_IP` 等占位符；凭据、token、真实运行证据不进 Git/计划文档。

## 4. 分阶段执行计划

### 阶段 0：冻结与备份

**已完成（2026-12-31）**：备份位于 `_backup\ARTEX-Intranet-Offense-pre-v073-20261231`，包含完整 `source/` 工作树（含 `.git` 和未提交 P2 改动）、`worktree.patch`、`worktree-status.txt`、`repo.bundle`、`postgres-artex.dump`、bridge/VulnKB 数据副本、`docker-images.txt`、镜像归档 `docker-images-0.7.2.tar`、volume 清单和 `SHA256SUMS.txt`；Postgres dump 已用 `pg_restore -l` 校验。已建立 Git 分支 `backup/pre-v073-20261231` 和标签 `backup-pre-v073-20261231`，均指向 `72e42b1`。恢复步骤见 `docs/REDTEAM-PRE-V073-BACKUP-20261231.md`。

1. 保存当前未提交改动的 patch/备份，确认 P2 的 ACL、专用 worker 镜像和 IP 占位符清理不会丢失。
2. 由操作者决定是否提交当前工作；若暂不提交，至少保留 `git diff` 和未跟踪文件副本。
3. 备份当前测试面板数据库/volume、bridge `state`（含 token/证据，不提交）、当前 0.7.2 镜像列表。
4. 记录现有验收结果（66 个 Python 测试、bridge health、MCP 工具列表）作为迁移前基线。

### 阶段 1：v0.7.3 基线移植

1. 在本仓库获取上游 `v0.7.3` tag（可从本地上游克隆 fetch，或使用独立 clone），新建独立集成 worktree/分支；不要直接在当前 `redteam/nuclei-first` 上 merge。
2. 从当前工作树移植：
   - `redteam/` 整个目录（包括 P2 AD/SMB 工具、bridge、scan-node、证据/报告/验收代码）；
   - `skills/redteam-intranet/SKILL.md`；
   - `Dockerfile.worker.intranet` 与 `docker-compose.intranet-offense.yml` 的薄二开部分；
   - 需要的 `.gitignore`/本地忽略项；以 v0.7.3 的 `.gitignore` 为基础，`.env.itest` 不再重复添加。
3. 更新 0.7.2 硬编码为 0.7.3，并尽量把镜像 tag 收敛到共享变量；基础镜像 pin 用 0.7.3 对应 digest（构建/拉取后记录）。
4. 专用 worker 镜像改名/重构建（例如新 tag），以 v0.7.3 worker 为基础或按既定最小 Python 方案构建；保留旧 `artex-redteam-worker:0.1.0` 作为回退。
5. 不把上游新技能和我们的 `redteam-intranet` 指令相互覆盖；明确 `ad-network-audit` 与 `redteam-intranet` 的职责边界。

### 阶段 2：构建与兼容性回归

1. 构建/加载 v0.7.3 panel、worker、runner、egress-proxy；构建自定义 intranet worker/runner 镜像。
2. 跑上游标准 Go 测试和需要的前端构建/检查；先处理 Go 1.26.12 工具链差异。
3. 用备份恢复出的测试数据库启动隔离的 v0.7.3 栈，确认迁移成功、`/api/health` 正常、target gate 正常。
4. 跑当前 11 个 Python 测试套件（66 个用例）、bridge smoke、`preflight.py`、`register-mcp.ps1` 注册与工具发现。
5. 验证 `/api/mcp`、agent visibility、`/api/health` 等桥接脚本使用的 v0.7.2 API 在 v0.7.3 仍兼容；不兼容就改桥接脚本，不改上游核心。
6. 验证 `start-bridge.ps1`、`start-engagement.ps1`、预检、worker 镜像/启动器全部指向新 tag。

### 阶段 3：复用上游能力，收敛自定义实现

1. **AD**：保留 `redteam_ad_readonly` / `redteam_smb_readonly` 作为实时只读采集器；把输出整理成上游 `ingest_ad_surface` 能读取的导出格式（BloodHound/certipy/ldapdomaindump 中可行的标准格式，或 Nmap/NetExec 签名结果），由 `ad_attack_paths`/`adgraph` 做路径分析。不要继续扩展自建 AD 图/攻击路径引擎。
2. **能力账本**：`redteam_record_capability`、`redteam_attack_state` 先保留兼容；新增流程改用平台 `report_finding`/`record_fact` 的 `grants`、`attack_state`、`unlocked_chains`。对已有 `host_capability` 记录给出一次性迁移/对照说明。
3. **证据/Finding**：保留 `evidence_registry` 登记 Nmap/SMB/LDAP 等非 HTTP 证据；Finding 的证明、复核、POC bundle、clean-room retest 使用上游。engagement 报告只做确定性汇总，不另造一套 proof 判断。
4. **scope**：bridge scope/tiers/targets 继续保留；端口级限制和任务 egress 以 v0.7.3 为准；bridge 不再自行定义一套与其冲突的策略。
5. **技能**：将 `ad-network-audit` 的只读边界和检查清单作为上游方法来源；`redteam-intranet` 只保留桥工具选择、证据引用边界和上游未覆盖的操作说明。

### 阶段 4：P2 收尾与验收

1. 在 v0.7.3 基线上重跑 P2-9 的采集器测试（本地 SAM 仍需足够权限凭据）；把可离线分析的部分交给上游 AD 工具验收。
2. 重做 P2-10 验收：上游 proof/能力/scope 与 bridge 证据引用各测一遍，更新能力目录和报告汇总。
3. 通过后再决定是否把 `redteam/chain` 中与上游重复的入口标为 deprecated/移除；旧入口至少在迁移版本中保留回退。
4. 更新 `UPSTREAM.md`（注明实际迁移后的基线）、`README.md`、`PROGRESS.md`、P2 计划和运行手册；历史记录保留当时版本，不篡改。

## 5. 验收标准

- v0.7.3 源码可构建，上游 Go 测试/前端检查通过；Go 工具链差异已解决。
- v0.7.3 panel/worker/runner/egress-proxy 和自定义 intranet 镜像均可构建/加载；镜像标签、digest、版本写入 health/metadata。
- 备份恢复的数据库迁移成功；`/api/health`、target gate、任务创建/执行正常。
- 当前 66 个 Python 测试通过；bridge smoke、`preflight.py`、MCP 注册/工具发现通过。
- 实时 AD/SMB 只读采集仍然可用；采集导出可被上游 `ingest_ad_surface` 消费，`ad_attack_paths` 能返回路径；不出现重复的 Finding/能力写入。
- 文档、技能和脚本不再把 0.7.2 当作当前运行版本；历史验收记录保留原版本标注。
- 任何迁移失败都能切回旧分支、旧镜像和数据库备份。

## 6. 回滚方案

- 保留 `redteam/nuclei-first` 当前分支、当前未提交 patch/备份、0.7.2 镜像和数据库备份。
- 升级使用独立 worktree/分支；验收失败时停止新栈，恢复旧数据库 volume/备份，用旧镜像重起 0.7.2 栈。
- 自定义 worker 镜像保留旧 tag；切换新 tag 后如失败只需改回 `REDTEAM_AD_WORKER_IMAGE`/compose 变量。
- 不删除旧 bridge token、审计和现有 engagement 产物；迁移只做读取和显式配置切换。

## 7. 下一步顺序

1. 阶段 0：冻结/备份当前 P2 改动——**已完成**；
2. 阶段 1：v0.7.3 worktree + 薄二开移植和版本收敛；
3. 阶段 2：镜像构建、Go/Python/MCP 回归；
4. 阶段 3：AD/能力/证据向 v0.7.3 内置体系收敛；
5. 阶段 4：P2-9/P2-10 验收与文档归档。

## 8. 执行结果（2026-12-31，进行中）

- 已建立 worktree `<REPO_ROOT>`，分支
  `redteam/v073-integration`，基线为 `upstream-v0.7.3`（`13afe834`）；原 v0.7.2 工作树、
  运行栈和备份未动。
- 已移植 `redteam/`、`skills/redteam-intranet`、Docker/compose 扩展和项目文档；
  v0.7.3 已移除上游 `skills/intranet-assessment`，自定义镜像/compose 只保留 `redteam-intranet`。
- 已拉取 v0.7.3 官方 panel/worker/runner/egress-proxy 镜像；构建
  `artex-worker-intranet:0.7.3` 和 `artex-redteam-worker:0.2.0`；runner overlay 使用官方
  `ghcr.io/baarai/artex-runner:0.7.3`。
- 已创建隔离测试项目 `artex-intranet-offense-v073test`（端口 28787/28788）。
  全新库启动正常；恢复升级前 PostgreSQL dump 后，`schema_migrations` 从 36 升到 54，
  旧任务重新加载，`/api/health` 正常。
- 已从新 worktree 启动 bridge（端口 8792），向 v0.7.3 面板注册 `redteam-intranet`，
  发现 16 个工具并绑定 planner/worker；`preflight.py` 10/10 通过。
- 当前 Python 测试：11 个套件 **67 个 unittest PASS**（bridge 25）。
  AD 实时采集经 `artex-redteam-worker:0.2.0` 成功（`overview` 7 用户/48 组）。
- Phase 3 第一步已实现：`redteam_ad_readonly mode=ldapdomaindump` 输出标准
  `ldapdomaindump` JSON（用户/组/计算机/策略/信任）；CLI 与 MCP 实测成功。
  导出文件由上游 `adgraph` 解析器验证通过：56 条记录、62 个节点、38 条边、0 跳过，
  可用于接 `ingest_ad_surface` / `ad_attack_paths`。
- P2-10 验收脚本 `redteam/acceptance/run_p2_readonly.py` 已补 SMB 场景；成员机 445 恢复后
  能力目录、越界拒绝、AD 实时导出、SMB 签名、共享列表、共享根目录 ACL 共 6 项全部通过。
  P2-9 的域账号 SMB 观测通过，但域账号 SAMR 仍被拒绝；本地 SAM 与本地凭据场景待补。
- Go 工具链已通过 `goproxy.cn` 拉取 `go1.26.12`；`adgraph` 测试和 Dockerfile digest
  固定测试通过。全量 `go test ./...` 在 Windows 环境仍有若干平台相关失败（agent、
  cmd/artex-runner、sandbox、server、sourceintel、traffic 等），尚不能记为全绿；
  需在 Linux CI/容器中复跑确认。
- 阶段 3 收敛说明已落盘：`docs/REDTEAM-PHASE3-CONVERGENCE-20261231.md`，
  `redteam/chain/README.md` 增加 v0.7.3 兼容/收敛章节。自定义 `host_capability` /
  `redteam_record_capability` / `redteam_attack_state` 仅作 bridge 兼容提示；新流程走
  上游 `report_finding` / `record_fact` 的 `grants`、服务端证明链与端口级 scope。
  剩余项见该文档第 6 节。

## 9. 2027-01-01 状态更新

- Python：**72 个 unittest PASS**；Linux 容器（LF 源码）全量 Go 回归 **56 个有测试的包通过、FAIL 0**。
- P2-8：worker 改为 `debian:bookworm-slim@sha256:8fc231...` 固定，镜像约 241MB，`/health` 返回
  `ad_worker_image_id`；域控 `overview`/`samr-enum`/`ldapdomaindump` 冒烟通过；停止面板容器后
  `overview` 与 `NETLOGON` ACL 仍可读。
- P2-10：`run_p2_readonly.py` 增加 `--smb-samr`，7 项 AD/SMB 只读验收通过。
- R08：缺失 Nuclei 镜像故障注入（4 批 exit 125）→ 恢复镜像重跑成功；并发 Nmap/ Nuclei
  scan_id 与 run_id 均不冲突；`run_acceptance.py` 增加 `--r08-json`，验收 **10 pass / 0 fail / 0 pending**。
- 仍未完成：严格未加域工作组快照、clean-room/流量证明级 Finding 验证、默认栈切换、Git 提交。
