# 内网红队模块：开源前状态与想讨论的问题（2027-01-01）

这是一个基于 ARTEX v0.7.3 的内网红队测试扩展：上游负责任务图、规划/执行 Agent、能力账本和证明链；
`redteam-intranet` MCP bridge 负责范围受控的内网资产发现、AD/SMB 只读采集、安全模板验证、
证据登记和报告。目标是为内网（尤其是财务/ERP 等较少对外暴露的服务器）提供可复核的
红队视角检查，而不是替代业务系统自己的加固。

## 为什么做这个

最开始是看到不少企业财务、ERP 这类系统被入侵的新闻：很多单位对外网做了比较多的防护，
但内网服务器（尤其是财务、ERP、老旧业务系统）加固往往不足。我想从红队视角模拟内网里的
攻击路径和风险发现，把“外网做了、内网没怎么做”的缺口补起来，所以开始做这个内网红队模块。

这个方向包含大量不同环境、不同业务系统和不同运维习惯，一个人很难想全；因此准备把代码和
当前状态公开到 GitHub，希望大家一起补测试场景、修误报、完善检查配方和加固建议。
当前阶段优先做可复核的只读发现、证据链和受控验证，不把模块定位成无条件自动化利用工具。

## 二开来源与借鉴

- **主要二开基线**：[BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) **v0.7.3**
  （tag `v0.7.3`，commit `13afe834033e8f46014b60936cf97fd27581476d`）。
  ARTEX 是 LLM 驱动的自主渗透测试平台，提供任务图、planner/worker、资产图/探索图、
  Finding 证明链、能力账本、clean-room、审批门禁、端口级 scope、Web 面板和 runner 等核心能力。
  本仓库是对 ARTEX 的**薄二开**：上游核心代码尽量不改，新增能力主要放在 `redteam/`、
  `skills/redteam-intranet/`、专用 worker 镜像和 compose 扩展中。
- 上游许可证为 **AGPL-3.0**（见仓库根 `LICENSE`）；发布和再分发时保留上游 LICENSE 与版权声明，
  并按 AGPL-3.0 提供对应源码。
- **设计借鉴**：`redteam/chain` 早期参考上游的“能力账本 + unlocked chains”思路做过一个
  bridge 侧薄原型；在上游 v0.7.3 已经内置 `grants`、能力账本、proof/clean-room 与 AD 图后，
  本仓库把这些旧入口标记为兼容提示，新的能力/证明流程交给上游。
- **集成/使用的开源工具与数据**：Nmap（含 NSE）、ProjectDiscovery Nuclei 及其模板、
  Impacket、ldap3、ldapdomaindump、离线 VulnKB（来源包括 NVD/EDB/Nuclei 模板元数据）、
  Docker Compose；本地模型路线可选 llama.cpp + Qwen GGUF。以上组件的版权与许可证归各自项目所有，
  本项目不重新发布或改写它们的许可证。

## 已有且已验证的部分

- P2 AD/SMB 只读：LDAP 概览/用户/组/Kerberos 线索、`ldapdomaindump` 导出、
  SMB 签名/共享/共享根目录 ACL、SAMR 本地用户和组（包括 Builtin 本地组别名）。
- 证据与报告：Nmap/VulnKB/Nuclei 流程、bridge evidence registry、engagement 报告；
  Finding 的证明链使用上游，bridge 自定义 `host_capability` 仅保留为兼容提示。
- 端口级 bridge scope（可选 `REDTEAM_SCOPE_PORTS`）和越界拒绝。
- 专用最小 worker：`artex-redteam-worker:0.2.0`（约 241MB，Debian bookworm-slim，
  digest 固定，UID 10001；不依赖面板容器）。
- 回归：Python 80 个 unittest PASS；Linux 容器 Go 回归 56 个有测试的包通过；
  R01–R10 验收 10 pass / 0 fail / 0 pending（R08 为实跑失败注入+并发后接入）。
- 本地模型：OpenAI 兼容的本地 Qwen（llama-server）可配置；ARTEX 可按 agent 绑定模型
  （例如 planner 用强模型、worker/辅助 agent 用本地模型）。

## 想和大家讨论的问题

1. **严格未加域工作组主机**：目前成员机的本地 SAM/SAMR 已在加域主机上验证；真正未加域的
   工作组主机/快照还没有完整实测。工作组场景下 SAMR 需要本地管理员，且非内置管理员默认受
   远程 UAC 过滤；大家如何在不长期放开 `LocalAccountTokenFilterPolicy` 的前提下做只读验收？
2. **内容发现与财务/ERP 等应用层测试**：Nmap + VulnKB + Nuclei 只能覆盖通用服务和模板类问题。
   对财务/ERP 系统需要哪些低噪声、可复核的内容发现、登录面枚举和认证后只读检查？
   哪些检查适合固化成受控配方，而不是开放任意利用？
3. **读取边界与有效权限**：当前 ACL 只覆盖共享根目录对象安全描述符，不包含 Server Service
   共享级 ACL，也不计算某账号的有效权限。社区是否有推荐的只读扩展口径和验证样例？
4. **能力账本/证明链衔接**：bridge 侧 `host_capability` 是迁移前遗留，已标记为兼容提示。
   对非 HTTP 证据（SMB/LDAP/SAMR/命令输出）如何更好接入上游 proof/clean-room 流程？
   旧入口应该在什么时候移除？
5. **范围控制**：bridge 的 host/CIDR scope + 可选端口映射，与上游任务端口级 scope/egress
   目前仍需操作者分别配置。大家更希望自动同步、统一策略源，还是保持两道独立防线？
6. **本地模型路由**：按 agent 绑定后，planner 走强模型、worker 走本地模型能显著降低调用量；
   但本地 35B 模型在 16GB 显存下上下文/并发受限，大家有哪些更稳的模型/量化/压缩策略？
7. **CI 与发布**：Linux 下 Go 回归需要注意 Windows CRLF 对 `py_exec.py` 测试的影响，以及
   以 root 运行 Go 测试时降权 uid 可能无法执行临时测试二进制；社区希望 CI 如何封装这些环境差异？

## 需要社区帮助的方向

- 工作组/WinRM/ADCS 等不同 Windows 环境的只读验收样例和负结果；
- 内网常见财务/ERP/管理系统的低噪声检查脚本与误报基准；
- 上游能力账本、proof、clean-room 与非 HTTP 证据结合的验证案例；
- 多主机对比、保留清理、CI 打包和可复现部署脚本。

欢迎通过 issue / discussion 提交测试环境、失败样例和设计建议；涉及真实内网的数据请先脱敏。
