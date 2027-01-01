# ARTEX v0.7.3 内网渗透栈 · 联网审计报告

- 审计时间：2026-12-31 晚（北京时间），对象：`ARTEX-Intranet-Offense-v073` 及其运行中的 v073test 栈（task 6 运行中）
- 方法：运行态检查（Docker 网络/容器 socket/DB 配置/egress 审计日志/主机监听）+ 代码静态扫描（自定义 bridge 与上游 egress 策略）+ 在线核验（DNS/RDAP）
- 结论口径：只陈述可复现证据，未发现"数据已外泄到公网"的成功出站；有 1 条真实公网连接尝试（未建立）、1 条不受 egress 审计管控的大流量外联通道（LLM API）

## 1. 结论摘要

| 级别 | 发现 | 状态 |
|---|---|---|
| P0 | scope 中获批的子域 `win.example.test` 公网解析到 `PUBLIC_IP_A`（测试域名存在公网泛解析），egress 代理按"域名在 scope 内即放行公网 IP"策略，实际向公网发起了 2 次 TCP 连接（445/5985），连接失败（目标端口关闭），未传出数据 | 需立即处理 |
| P1 | 面板容器位于非 internal 的 default bridge，可直连公网；唯一外联是 LLM API `https://api.deepseek.com`（deepseek-flash）。task 6 共 3499 次调用（ok 3495 / error 4），输入 3.41 亿 tokens、输出 638 万 tokens。该通道不经过 egress 代理、不进入 egress 审计日志 | 设计如此，但内网场景需管控 |
| P1 | 自定义 bridge（`redteam/bridge/server.py`）监听 `0.0.0.0:8792`（默认应为 127.0.0.1），本机同时有 LAB_GATEWAY（实验网网关）、HOST_LAN_IP（办公网）。/health 需 Bearer token（实测无 token 401），token 64 位 | 建议收口 |
| P2 | bridge 工具（nmap/SMB/AD 只读）在宿主机直接出网，绕过 task egress 代理，只记 `redteam/bridge/state/audit.jsonl`，不进 egress 审计 | 已知边界，需知晓 |
| P2 | task 6 未启用端口级 scope（scope 行 port=0），对 `DC_IP/32` 的任意端口放行；观测到 3389/5986/88/464/636/3268/3269 等被尝试过（均在 scope IP 内） | 可选收紧 |
| P2 | 官方镜像（artex / runner / egress-proxy）在 compose 中按 tag 引用，未按 digest 固定（仅 postgres 与 Dockerfile.worker.intranet 的 FROM 固定了 digest） | 供应链加固 |
| 通过 | worker 容器网络隔离有效：只有 internal 任务网（无默认路由），实测直连 1.1.1.1 / 8.8.8.8 / api.deepseek.com / DC_IP 全部 Network unreachable 或解析失败 | — |
| 通过 | 公网访问尝试 23 次全部被 egress 代理拒绝（raw.githubusercontent.com 14、pypi.org 3、learn.microsoft.com 2、gitlab.com / git.samba.org / deb.debian.org / archive.ubuntu.com 各 1） | — |
| 通过 | 面板无其他外联配置：通知渠道 0、代理池 0、S3 归档未配置、OTEL 未配置、更新检查关闭（ARTEX_UPDATE_CHECK 为空，默认不请求） | — |
| 通过 | 自定义 `redteam/` 代码静态扫描：无硬编码公网 IP、无混淆/Base64 可执行载荷；外联只有本机面板 API（127.0.0.1:28787）与 docker；能力包同步只接受操作者清单里的 https URL（当前未使用） | — |

## 2. 联网拓扑（实测）

```
worker (172.28.0.2) ── 仅挂 artex-v073test-task-6（internal，无网关）
        │  HTTP_PROXY / ALL_PROXY=socks5h → artex-egress-6
        ▼
egress-proxy (172.28.0.1 / 172.29.0.2)
        ├─ artex-v073test-task-6   internal
        ├─ artex-v073test-capture  internal（流量录制）
        └─ artex-v073test-egress   非 internal → 经宿主机 NAT 出网，按任务 scope 放行/拒绝，写 egress.jsonl

面板 artex (172.24.0.3) ── default bridge（非 internal）→ 有直连公网能力
        ├─ → postgres 172.24.0.2:5432
        ├─ → api.deepseek.com（LLM，不经 egress 代理）
        └─ 面板侧 webfetch / cve_lookup 经任务 egress-proxy 代理，走 scope 策略（已见 panel-webfetch 拒绝记录）

bridge（宿主机 Python，0.0.0.0:8792）── 直连 127.0.0.1:28787 面板、LAB_CIDR 实验网、docker.sock
```

egress-proxy 任务 6 策略（环境变量）：`ARTEX_SCOPE_DOMAINS=dc.example.test,example.test,win.example.test`；`ARTEX_SCOPE_CIDRS=DC_IP/32`；`ARTEX_DENY_RULES` 拒绝 `.edu/.edu.cn/.gov/.gov.cn`；`ARTEX_NEVER_CIDRS` 含回环、链路本地、元数据、全部 Docker 网段与网关。

## 3. egress 审计统计（task 6，2026-12-31 09:52:51Z – 12:01:14Z，共 4440 条）

| 维度 | 数值 |
|---|---|
| allow | 4293（socks5 4204、capture-https-connect 45、http 31、https-connect 13） |
| deny | 23 |
| error | 120（socks5 117、capture-https-connect 3） |
| cancelled | 4 |
| allow 字节合计 | 31,116,455 |

allow 目标全部为 `DC_IP`（域控）。端口 Top：9389×1208、49668×929、49671×580、445×445、593×282、389×269、135×207、53×110、5985×85、636×23、3268×13 等。

deny 明细（23 条，全部公网域名，零字节出站）：
- panel-webfetch：raw.githubusercontent.com×10、learn.microsoft.com×2、git.samba.org×1、gitlab.com×1
- https-connect：raw.githubusercontent.com×4、pypi.org×2
- http：deb.debian.org×1、archive.ubuntu.com×1
- panel-cve_lookup：raw.githubusercontent.com×1

## 4. P0 详情：公网域名解析把 egress 引到公网 IP

证据链：
1. `redteam/bridge/state/audit.jsonl` / 面板 activity #4823–4880：worker 通过域控 DNS 查得 `win.example.test A = WIN_IP`，随后调用 `network_access("win.example.test")` 返回 in_scope（scope 行 #143，`approved_by_operator=t`，来源 auto），再执行 `nmap -sT -Pn -n -p 445,5985 win.example.test`。
2. task_scope：`WIN_IP/32`（id 142）`approved_by_operator=f`，未进入 egress CIDR；只有 `DC_IP/32` 在 CIDR 中。因此按 IP 访问 130 会被拒，但按域名访问走了域名放行路径。
3. egress 代理解析 `win.example.test` 用的是容器系统 DNS（`sandbox/policy.go` `resolve()` → `net.DefaultResolver`，公网解析），得到 `PUBLIC_IP_A`（不是 WIN_IP）。
4. `sandbox/policy.go` `resolveAndCheck()`（约 1592–1615 行）：域名在 scope 内时，解析出的公网 IPv4 满足 `!needsScopeCIDR(addr) && !inNever(addr)` 即 `allowed` → 直接 dial 该公网 IP。
5. egress.jsonl 两条记录（10:06:50Z）：`host=win.example.test port=445/5985 resolved_ip=PUBLIC_IP_A protocol=socks5 decision=error`。

在线核验：
- 公网 DNS 对 `example.test` 做泛解析：`randomtest-9f3a2c.example.test`、`does-not-exist-zzz.example.test` 等任意子域均返回 `PUBLIC_IP_A / PUBLIC_IP_B / PUBLIC_IP_C`（Network Solutions 停放/跳转）。也就是说实验域 `example.test` 与真实互联网域名撞名。
- `PUBLIC_IP_A` 属 ARIN 网段 NET-64-106-231-10-1（Business Edge Internet Design，美国）。本机实测该 IP 的 445 / 5985 / 443 / 80 均不可达，与 egress 记录的 error 一致。

影响判断：
- 这两次是 TCP 连接尝试（nmap -sT），没有建立连接、没有携带凭据或 LDAP 数据，未造成外泄。
- 但只要目标公网 IP 开放 445/5985，worker 的探测/认证流量就会直接发到公网第三方；同时说明"内网任务 + 公网域名入 scope"会系统性绕过 IP 范围约束（任何获批子域都可能在公网 DNS 上解析到任意公网 IP）。

立即处置：
1. 从 task 6 的 test scope 移除 `example.test`、`win.example.test`、`dc.example.test` 三个域名条目，只保留 `DC_IP/32`、`WIN_IP/32` 等 IP/CIDR；暂停任务后刷新 scope/egress 策略。
2. 以后内网靶场域不要用真实注册的公网域名；实验域改用保留域名（如 `lab.internal` / `localadmin.lab` / `.test`），或在 egress 侧禁止"内网任务模式下 scope 域名解析到公网 IP"。
3. 如需在代码层兜底（二开，不动上游核心）：任务标记为内网模式时，对 domain 解析结果要求 `cidrOK`（即解析 IP 必须落在 ARTEX_SCOPE_CIDRS 内）才放行，否则按 deny 记录。

## 5. P1：面板 → DeepSeek API（不受 egress 管控的外联通道）

- `llm_profiles`：id=1，format=openai，base_url=`https://api.deepseek.com`，model=`deepseek-flash`，无 proxy。
- `llm_usage` task 6：3499 次（ok 3495 / error 4），input 340,696,483 tokens，output 6,376,433 tokens，时间 09:40:47Z–12:02:21Z。
- 该流量由面板容器直接出公网，不经过任务 egress-proxy，因此 egress.jsonl 里看不到；本地仅 `llm_usage` 统计（`llm_records` 中 task 6 无 body 记录，0 行）。
- 含义：AD 枚举结果、SMB/ACL 输出、凭据使用上下文（提示词）都会发给第三方 LLM API。对"内网评估不出网"的合规要求，这是最大的数据流出点。
- 建议：需要严格不出网时把 LLM 切到本地/内网模型（如本机已部署的 DeepSeek 量化或内网网关），或在 panel 设 `ARTEX_LLM_PROXY` 指向有审计的代理并把 `ARTEX_LLM_PRIVATE_ENDPOINTS` 配好；任何情况下不要把该栈用于非授权目标。

## 6. P1/P2：宿主机 bridge 暴露面与旁路

- 进程：`redteam\.venv\Scripts\python.exe redteam\bridge\server.py`，监听 `0.0.0.0:8792`；默认 `REDTEAM_BRIDGE_HOST=127.0.0.1`，当前实例用 `--host 0.0.0.0` 启动（为了让面板容器经 host 访问）。
- 鉴权：所有接口 Bearer token（`REDTEAM_BRIDGE_TOKEN`，当前 64 字符，文件 `redteam/bridge/state/bridge-token.txt`）；实测 `GET /health` 无 token 返回 401。
- 风险：0.0.0.0 使 bridge 同时暴露在 LAB_GATEWAY（VMware 实验网网关）与 HOST_LAN_IP（办公网接口）上；token 是唯一防线。建议改为绑定指定地址或用主机防火墙仅放行 Docker/本机。
- bridge 工具在宿主机执行（nmap/nuclei/SMB/AD 只读），不走任务 egress 代理，只写 `redteam/bridge/state/audit.jsonl`（当前 allowed_scopes = DC_IP/32–131/32，快照见 10:58:48Z 的 bridge.start）。audit 日志中 11:40 的 SMB ACL/SAMR 调用即宿主机直连 WIN_IP。审计口径要把"egress.jsonl + bridge audit.jsonl"两份都算上。
- 低敏观察：worker 环境变量里的 egress 代理口令（`artex-call:<token>@artex-egress-6:3128`）被记录进了 activity.detail（tool Bash 输出回显）。只在本地 DB，不影响出网，但说明 worker 能看到代理口令。

## 7. 供应链与镜像

- 运行中镜像：`ghcr.io/baarai/artex:0.7.3`（sha256:a9a5ea8c…）、`artex-runner:0.7.3`（sha256:58af024e…）、`artex-egress-proxy:0.7.3`（sha256:fa55a839…），构建时间 2026-12-30。
- `artex-worker-intranet:0.7.3`（本地构建，FROM 均按 digest 固定：artex@a9a5ea8c、artex-worker@539e1618）；`artex-redteam-worker:0.2.0`（本地，基于 artex-worker-intranet）。
- `docker-compose.ghcr.yml` 三个官方镜像按 tag `0.7.3` 引用，未按 digest 固定；建议把上面三个 digest 写进 `.env`/compose，防止 tag 被重推漂移。
- 运行时无模板/包下载：worker 镜像 `DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true` 且模板离线打进镜像；egress 日志也印证 pypi/deb/raw.githubusercontent 均被拒。

## 8. 代码层静态联网面（全仓库扫描）

- 运行时外部主机：LLM 提供商预设（api.deepseek.com / api.openai.com / api.anthropic.com / api.moonshot.ai / generativelanguage.googleapis.com，仅用户配置后生效）、更新检查 `https://api.github.com/repos/BaaRai/ARTEX/releases/latest`（`ARTEX_UPDATE_CHECK` 未开不下发）、通知 webhook（slack/telegram/line/钉钉等，当前 0 渠道配置）、Brave/Tavily 搜索（未配置）、NVD/CVE（经 egress 代理）。
- 自定义 `redteam/` 30 个运行时脚本：无第三方外联；`sync_capabilities.py` 只从操作者清单里的 https URL 拉能力包（当前未使用）。
- 未发现：硬编码公网 IP、base64/exec 混淆、隐蔽遥测。

## 9. 待办清单

1. [P0] 暂停 task 6 → 删除 scope 里的 3 个公网域名条目 → 保留 DC_IP/130/129/131 等 IP/CIDR → 重新刷新 egress 策略后再继续。
2. [P0] 实验域改名（不用真实公网域名）；或在内网模式启用"scope 域名解析结果必须落在 scope CIDR 内"的兜底校验。
3. [P1] 决定 LLM 走内网模型还是带审计代理；当前 DeepSeek 直连是唯一不受 egress 管控的数据流出通道。
4. [P1] bridge 监听改为指定地址（或防火墙限定），轮换 bridge token。
5. [P2] 为 task 6 配端口级 `REDTEAM_SCOPE_PORTS` / 任务 scope 端口；compose 固定镜像 digest。

## 附：证据位置

- egress 审计：容器 `artex-egress-6` 的 `/audit/egress.jsonl`（宿主机卷 `artex-v073test-data/_data/egress-audit/6/egress.jsonl`）
- 任务 scope：面板库 `task_scope` where task_id=6（id 128/129/130/142/143）
- worker 活动：`activity` 表 id 4809–4880（exploration_id=6）
- bridge 审计：`redteam/bridge/state/audit.jsonl`
- 策略代码：`sandbox/policy.go` resolveAndCheck（行 1517–1632）、resolve（1472–1495）；`cmd/artex-egress-proxy/main.go`
