# 上游基线记录

## 当前迁移基线（2026-12-31）

- 上游仓库：`https://github.com/BaaRai/ARTEX`
- 正式 release tag：`v0.7.3`
- tag commit：`13afe834033e8f46014b60936cf97fd27581476d`
- CHANGELOG 日期：`[0.7.3] - 2026-12-30`
- 当前集成 worktree：`<REPO_ROOT>`
- 当前集成分支：`redteam/v073-integration`，以本地导入的 `upstream-v0.7.3` tag 为基线
- 迁移计划：`docs/REDTEAM-UPSTREAM-V073-INTEGRATION-PLAN-20261231.md`

迁移结果（2027-01-01）：

- v0.7.3 Go 工具链、panel/worker/runner/egress-proxy 镜像、Python 测试、迁移数据库和 MCP 注册已在隔离环境验证；
- Python **72 个 unittest PASS**；Linux 容器（纯 LF 源码）全量 Go 回归 **56 个有测试的包通过、FAIL 0**；
- `redteam/` 桥和实时只读采集器保留；AD 图/能力账本/证明链已收敛到上游（旧 chain 入口仅作兼容提示）；
- P2-1..P2-10 已完成（P2-9 严格未加域工作组差异未覆盖）；最小 worker（241MB，Debian slim digest 固定）和面板停止独立验收通过；R08 故障/并发 live 验收通过；
- 尚未完成：严格未加域工作组快照、clean-room/流量证明级 Finding 验证、默认栈切换与 Git 提交。

## 原 v0.7.2 回滚基线（保留）

- 原正式 release tag：`v0.7.2`，tag commit `1418228fc374b9df6bcb2fa1dded695571bf7ceb`。
- 原快照基线：`739f3bf baseline: ARTEX v0.7.2 intranet-offense snapshot`。
- 原开发分支：`redteam/nuclei-first`，HEAD `72e42b1`（含未提交 P2 改动的完整备份）。
- 备份分支/标签：`backup/pre-v073-20261231`、`backup-pre-v073-20261231`。
- 原 v0.7.2 工作树、旧镜像和升级前备份都保留；不要删除旧 tag/镜像，不要清理 `_backup`。

## 迁移原则

- 不向上游推送；以 `v0.7.3` tag 为准，不把本地旧 `main` 当新版基线。
- 只保留 `redteam/`、`skills/redteam-intranet` 和必要的 Docker/compose 薄二开。
- 上游已有的 AD 图/路径、能力账本、证明型 Finding 和端口级 scope 优先复用；
  自建的重复入口先保留兼容，再逐步收敛或退役。
