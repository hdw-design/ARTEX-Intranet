# v0.7.3 升级前备份与回滚说明

备份时间：2026-12-31  
备份位置：`_backup\ARTEX-Intranet-Offense-pre-v073-20261231`

该目录不在 Git 仓库内，包含当前工作树、本地状态和数据库，**含有 bridge token、环境文件和运行数据，不能提交、分享或上传**。备份时当前分支为 `redteam/nuclei-first`，HEAD 为 `72e42b1`。

## 备份内容

| 路径 | 内容 |
|---|---|
| `source/` | 完整工作树副本（含 `.git`、未提交 P2 改动、未跟踪文档/测试、专用 worker 文件、VulnKB 数据等） |
| `worktree.patch` | 相对 `72e42b1` 的未提交修改（不含未跟踪文件，未跟踪文件在 `source/` 中） |
| `worktree-status.txt` | 备份时的 `git status --porcelain` 清单 |
| `repo.bundle` | 当前仓库全部 Git refs 的 bundle |
| `postgres-artex.dump` | 测试栈 PostgreSQL 的 custom-format dump（`pg_restore` 校验通过，TOC 731 项） |
| `docker-images.txt` | 本地相关镜像的 tag、image ID 和大小清单 |
| `docker-images-0.7.2.tar` | 旧版本运行镜像归档（panel/worker/runner/egress、两个 intranet 镜像、专用 worker、Postgres 基础镜像），约 2.2GB；可用 `docker load` 恢复 |
| `docker-volumes.txt` | 测试栈相关 volume 名称清单 |
| `SHA256SUMS.txt` | 关键备份文件的 SHA-256 |

另外保留了两个 Git 引用，避免误操作导致 0.7.2 基线丢失：

- 分支：`backup/pre-v073-20261231`（指向 `72e42b1`）
- 标签：`backup-pre-v073-20261231`（指向 `72e42b1`）

注意：分支和标签只保护已提交的 HEAD；当前未提交的 P2 改动保存在 `source/` 和 `worktree.patch` 中。迁移不要直接在原工作树上 `reset` 或覆盖这些改动。

## 恢复方式

### 1. 源码与未提交 P2 改动

- 只需要已提交基线时：切回 `redteam/nuclei-first`（或创建自 `backup/pre-v073-20261231` 的新分支）。
- 需要恢复当前精确源码状态时：使用 `source/` 目录作为回滚工作树，或在干净的 `72e42b1` 上审阅后应用 `worktree.patch`，再把 `source/` 中的未跟踪文件补回。
- 不要在没有确认差异的情况下对新分支执行 `git reset --hard` 或 `git clean -fd`。

### 2. 测试栈 PostgreSQL

先停止写入数据库的新测试栈，再恢复到旧数据库。备份是旧版本（v0.7.2 基线）的 custom-format dump；恢复前建议先复制当前 dump/volume。

```powershell
docker cp <backup>\postgres-artex.dump artex-intranet-offense-test-postgres-1:/tmp/artex-pre-v073.dump
docker exec artex-intranet-offense-test-postgres-1 pg_restore -U artex -d artex --clean --if-exists -Fc /tmp/artex-pre-v073.dump
docker exec artex-intranet-offense-test-postgres-1 rm -f /tmp/artex-pre-v073.dump
```

若担心原地恢复的风险，可先 `createdb` 一个恢复库，把 dump 恢复到该库，验证后再切换应用配置。

### 3. Bridge 状态与 VulnKB SQLite

`source/redteam/vulnkb/data/vulnkb.sqlite` 和 `source/redteam/bridge/state/` 是备份时的副本；SQLite 使用运行中数据库的在线 backup 生成，优先使用该副本。恢复时先停 bridge，再替换对应文件，最后按原配置重新启动；不要覆盖正在运行的 bridge 文件。

### 4. Docker 镜像

本地 0.7.2 系列和 `artex-redteam-worker:0.1.0` 镜像在迁移前没有删除；迁移时不要执行 `docker system prune`、`docker image prune` 或删除旧 tag。镜像清单在 `docker-images.txt`，完整镜像归档在 `docker-images-0.7.2.tar`，可执行 `docker load -i docker-images-0.7.2.tar` 恢复。

若镜像丢失，可从 `source/` 中的 v0.7.2 源码和备份的 Dockerfile 重新构建；需要重新记录新镜像的 digest。

## 最小回滚顺序

1. 停止 v0.7.3 测试栈和 bridge，确认没有写入。
2. 切回 `redteam/nuclei-first` 或 `source/` 工作树，恢复未提交 P2 改动。
3. 恢复测试栈 PostgreSQL dump。
4. 恢复 bridge state 和 VulnKB SQLite。
5. 用本地保留的 0.7.2 镜像重建测试栈，运行 bridge health、Python 测试和 MCP smoke。

升级成功后也保留此备份，直到 v0.7.3 的数据库迁移、MCP、AD/SMB 采集和报告验收全部通过。
