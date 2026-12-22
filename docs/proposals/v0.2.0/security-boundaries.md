# 安全边界与威胁分析（Security Boundaries）

本文档定义 `dsh-inspector-mcp` v0.2.0 的数据分类、信任边界、**四层安全执行责任矩阵**、主要泄漏路径威胁分析，以及必须在实现阶段完成的操作系统级验证要求。

> [!WARNING]
> **声明**：本文档描述的是**待实现的设计安全契约**，不代表相应防护已在 `src/dsh_inspector/`（v0.1.0）中实现或经过渗透/实机验证。Sanitizer 始终仅作为纵深防御，不得作为唯一安全边界。

---

## 1. 数据三级分类与字段白名单策略

| 级别 | 名称 | 允许范围 | 输出策略 |
| :--- | :--- | :--- | :--- |
| **Tier 1** | 允许输出的架构元数据 | DSH 版本、分发形态、Profile 有序 Bundles、包 Manifest 安全子集（`name`/`version`/`dsh.bundle.patch`/`engines.dsh`/`exports` 子路径/非敏感 `locale` 标题描述）、Loader Row 标识与覆盖链、`JsExpressionRef`（仅分类/长度/哈希前缀）、四维状态机、NPM 与 Cordis 依赖边、无 `argv` 的进程资源统计、结构化日志错误类别与计数 | 默认允许（仍须经 Schema + Output Guard 复检） |
| **Tier 2** | 本地操作者显式授权的诊断数据 | README 脱敏摘录、Prompt 模板脱敏摘要 | **默认关闭**（`diagnostics_policy` 全 `false`）；仅本地操作者在 Collector 配置中显式启用；远程 Agent 无权开启 |
| **Tier 3** | 无条件禁止输出 | 私聊/对话正文、记忆正文、`$DSH_HOME` 角色卡/日程/情绪引擎及插件数据正文、凭据/Token/API Key/JWT/PEM、`.credentials.*`、会话 Cookie（`*cookie*`）、`asr.json`、`.anonymous-user-id`、环境变量、进程 `argv`/`command_hint`、原始 `launchd` `<owner>` Label、原始源码、`!!js` 原文、宿主机绝对路径、`.plugin-manager/**`、`cordis.patch.yml.bak-*`、`dsh-proactive` 的 `prompt`/`defaultPrompt`、`attachments/`、`cache/`、`*.log`/`*.jsonl`、SQLite/DB 文件、任意动态 dict 键名、原始异常堆栈 | **绝对拒绝**（`$DSH_HOME` 结构白名单 + 硬编码黑名单 + Schema 禁令 + Output Guard fail-closed） |

### 1.1 `$DSH_HOME` 默认拒绝结构白名单（Revision 2 新增，源自 Checklist `1.9`）

相较于仅维护逐项黑名单，Revision 2 在 `EvidenceRef` 与 `CollectorProfileConfig.target.dsh_home_policy` 双层实施**结构白名单**：

- **仅允许读取**：`$DSH_HOME/profiles/<name>/` 下的 5 类结构文件（`package.json`、`pnpm-workspace.yaml`、`pnpm-lock.yaml`、`cordis.yml`、`cordis.patch.yml`）。
- **一律默认拒绝**（即便未来新增未知插件数据目录）：`.credentials.yaml`、`*cookie*`、`asr.json`、`.anonymous-user-id`、角色卡/日程/情绪引擎数据目录（含 `wake-schedule.json` 等）、`attachments/`、`cache/`、`*.log`、`*.jsonl`、`.plugin-manager/**` 及 `cordis.patch.yml.bak-*`。
- **`dsh_home_private_unreadable` 红线**：若 Prompt Section 引用的正文源位于 `$DSH_HOME`，Schema 强制 `char_count_estimate`、`token_estimate` 与 `summary_excerpt` 全为 `null`。
- **日志默认关闭**：`collection_policy.enable_log_digest_scan` 默认 `false`（规避 `$DSH_HOME/*.log` 聊天内容泄漏风险）。

---

## 2. 信任边界架构

```mermaid
flowchart TB
    subgraph TB1["Trust Boundary 1: DSH 宿主机域（高敏感）"]
        DSH["$DSH_INSTALL / $DSH_HOME / $DSH_PROFILE / $DSH_WORKSPACE\n含凭据、会话、记忆、pnpm 日志、!!js 配置"]
    end

    subgraph TB2["Trust Boundary 2: 离线 Collector 域（最小只读权限 / 无网络 / 无 LLM）"]
        SR["SafeReader + 非执行 YAML 加载器"]
        COL["Collector + 白名单 Adapter"]
        OG1["Output Guard (发布前)"]
        DSH -->|"只读文件系统 ACL"| SR --> COL --> OG1
    end

    subgraph TB3["Trust Boundary 3: 原子快照存储域（唯一数据交换媒介）"]
        STORE["index.json + snap_*.json (权限 0440)\n仅含 Tier 1 (及显式授权的 Tier 2)"]
        OG1 -->|"同文件系统 tmp + fsync + rename"| STORE
    end

    subgraph TB4["Trust Boundary 4: 网络 MCP Server 域（低权限 OS 用户 / 无 DSH 访问权）"]
        SRV["MCP Server (仅 127.0.0.1 + Bearer Auth)"]
        OG2["Output Guard (响应前)"]
        STORE -->|"只读 ACL"| SRV --> OG2
    end

    subgraph TB5["Trust Boundary 5: 外部不可信消费域"]
        AGENT["外部架构分析 Agent / 云端 LLM"]
        OG2 -->|"Streamable HTTP (<=12,000 chars)"| AGENT
    end
```

---

## 3. 四层安全执行责任矩阵

明确区分哪些约束由 **Schema** 表达，哪些必须由后续实现阶段的 **Output Guard**、**Collector/SafeReader** 或 **OS 隔离** 强制落实：

| 安全约束 | 1. JSON / Pydantic Schema | 2. 统一 Output Guard | 3. Collector / SafeReader | 4. OS / 部署隔离 |
| :--- | :--- | :--- | :--- | :--- |
| 未知字段与任意动态键名拒绝 | `additionalProperties: false` + `SafeConfigKey` | 对最终待序列化树执行二次键名校验 | 未知插件走 `default_deny_unknown_plugin`，不遍历输出原始业务键 | — |
| 凭据、低熵密钥与异常字符串拦截 | `SafeScalarString`/`SafeSummaryText` 正则拒绝已知厂商模式、URL userinfo、`!!js` | 集成 Sanitizer 作为纵深防御复检，命中即 fail-closed 替换或拒出 | 按字段白名单采集，不读取 `.env`/`secrets`/`credentials` | 环境变量隔离：MCP Server 不继承 DSH 凭据 env |
| 禁止 `!!js` 执行与原文泄漏 | `JsExpressionRef.raw_exposed: const false` + `SafeScalarString` 禁 `^\s*!!js\b` | 复检字符串载荷不含 `!!js` 原文 | 使用自定义非执行 YAML `SafeLoader` 构造占位对象 | Collector 不启动 Node 子进程执行插件代码 |
| 禁止进程 `argv` 与环境变量输出 | `ProcessRecord` 闭集合字段（无 `argv`/`command_hint`） | Schema 校验阻断额外字段 | 仅按可信 PID 文件或服务单元核对 PID/名称/RSS/运行时长 | 最小进程观测权限（非 root） |
| 禁止宿主机绝对路径与原始异常 | `RootAlias` 枚举 + `SafeRelativePosixPath` + `SafeSummaryText` + 闭合 `ErrorCode` | 捕获所有未预期异常，仅返回 `ERR_*` 与安全描述 | 采集期即把所有物理路径归一化为逻辑别名+相对路径 | — |
| 硬编码不可覆盖文件/目录黑名单 | `SafeRelativePosixPath` 阻断敏感路径段、`.plugin-manager/**`、`*.bak-*`/`*.log`/`*.jsonl` 及 `$DSH_HOME` 结构白名单（`neg-06` 验证） | 拦截 `EvidenceRef` 中的敏感路径 | 解析前后双重检查 + `$DSH_HOME` 结构白名单 + 禁读特殊文件（FIFO/设备） | 文件权限最小化，拒绝给 Collector 不必要的私密目录读权限 |
| TOCTOU 竞争与软链接逃逸 | —（Schema 无法感知文件系统竞争） | — | 实现期采用 `open(O_NOFOLLOW)` / fd 校验（或等价跨平台句柄校验）与扫描配额 | 独立目录布局与非特权账号 |
| 响应体积硬上限（防二次转义越界） | `TruncationMeta.serialized_chars <= max_chars` | **序列化后再测长度**，按整项边界丢弃或返回最小错误包络 | 单文件字节、总字节、深度、数量与超时硬上限 | — |
| Default Snapshot 模式下零原始访问权 | `McpServerConfig` 在 `mode="snapshot"` 时禁止配置 `live_target_config_path` | — | Collector 与 Server 为两个独立进程/入口 | **核心边界**：独立 OS 用户（如 `dsh-collector` vs `dsh-mcp`），`dsh-mcp` 对 DSH 目录及 `.plugin-manager/logs` 无读权限（`EACCES`） |
| 远程 Agent 无法提权或切 Live | 所有 MCP 工具 Input Schema 均无 `mode`/路径/策略开关且 `additionalProperties: false` | — | — | `McpServerConfig` 仅由本地管理员拥有写权限（`0640`/`0440`） |
| 鉴权与回环绑定（Fail-Closed） | `McpServerConfig.auth.fail_closed: const true`、`min_key_length >= 24`、Live 仅 `127.0.0.1`/`::1` | HTTP 401 中间件拒绝未鉴权请求 | — | TLS 反代 / 私有隧道暴露；不裸露公网明文 HTTP |

---

## 4. 主要敏感信息泄漏路径威胁分析

| 威胁 ID | 泄漏路径 | 触发场景 | 设计缓解措施 | 残余风险（待实现期验证） |
| :--- | :--- | :--- | :--- | :--- |
| `T-01` | 未知/第三方插件配置明文泄漏 | 插件使用非典型字段名（如 `upstream_auth_val` 或低熵密码） | 强制 `default_deny_unknown_plugin`，无注册 Adapter 一律不输出业务键；Output Guard 二次校验 | 已注册 Adapter 的维护者若误把自由文本加入白名单，仍需 PR 审查与 canary 测试守住 |
| `T-02` | Cordis `!!js` 内联表达式携带秘密 | `cordis.patch.yml` 中 `!!js` 引用内联 URL/token 或环境变量逻辑 | 非执行 `SafeLoader` + `JsExpressionRef`（不保存原文、仅存分类/长度/哈希前缀） | 哈希前缀（12 hex）可能对极短可猜文本存在离线猜测风险，后续评审确认是否保留（见 `OQ-02`） |
| `T-03` | Whole-config `override` 回显敏感键 | `cordis.patch.yml` 整块覆盖时包含旧配置中的敏感键名 | `dropped_config_keys_hint` 强制过 `SafeConfigKey`，敏感键名只计入 `omitted_key_count` 不回显名称 | — |
| `T-04` | `.plugin-manager/**`、`.credentials.*`、备份与 `$DSH_HOME` 数据目录泄漏 | pnpm/连接日志含 `argv` 与代理信息；`cordis.patch.yml.bak-*` 残留旧 patch；角色卡/日程/Cookie 位于 `$DSH_HOME` | `EvidenceRef` 强制 `$DSH_HOME` 结构白名单；`SafeRelativePosixPath` 阻断 `.plugin-manager/**`、`*cookie*`、`.bak-*`、`*.log`、`*.jsonl` 等；`neg-06`/`neg-07` 验证 | 仍需在实现期通过真实 `SafeReader` 单元测试覆盖 |
| `T-05` | 动态字典键名夹带秘密 | 某些插件以 token/用户 ID 作为 YAML mapping 的 key | `AllowedConfigValue` 对所有 object 强制 `propertyNames: SafeConfigKey`；拒绝键仅计入 `withheld_dynamic_key_count` | 长度 < 32 的无关键词低熵非敏感样式字符串仍需依赖字段路径白名单而非键名正则 |
| `T-06` | 进程命令行 `argv` 泄漏 | 启动参数含 `--api-key=...` 或 token | `ProcessRecord` 彻底移除 `command_hint`/`argv`，改用服务单元/PID 文件核验 | — |
| `T-07` | 软链接/TOCTOU/特殊文件 DoS | 扫描期间文件被替换为指向 `.env` 的 symlink 或 FIFO 管道 | `O_NOFOLLOW` + fd `fstat` 校验常规文件 + 扫描配额与超时 | Windows 句柄与 POSIX `O_NOFOLLOW` 行为差异需在实现期分平台单测 |
| `T-08` | 异常消息与堆栈泄漏路径/数据 | YAML 解析失败或 OS 权限异常将完整路径与行内容写入 `warnings` | 闭合 `ErrorCode` + `SafeSummaryText` + Output Guard 捕获兜底 | 实现期禁止在日志/警告字符串中直接 `f"{exc}"` |
| `T-09` | JSON 截断二次转义越界 | 含大量引号/反斜杠/Unicode 时切片后再序列化导致超过 `12,000` 字符或残缺 JSON | 废弃 `_truncated_json_preview`，改为整项移除 + 最终序列化后校验长度 + 最小错误包络兜底 | — |
| `T-10` | 远程 Agent 借参数越权 | 攻击者诱导外部 Agent 传 `mode="live"` 或 `../.env` | 所有工具 `additionalProperties: false` 且无模式/路径参数；MCP Server 无权读 DSH | Prompt Injection 若影响分析结论仅限信息解读层，无法突破权限边界 |

---

## 5. 实现阶段必须执行的 OS 级隔离验证要求

在 v0.2.0 实现 PR（PR-2 / PR-3）合并并接入外部 Agent 前，必须补齐并真实运行以下验证：

1. **低权限读取拒绝测试（POSIX `EACCES` / Windows ACL）**：以 MCP Server 运行用户身份直接尝试读取 `$DSH_PROFILE/.env`、`cordis.patch.yml`、`cordis.patch.yml.bak-*`、`$DSH_HOME/.credentials.yaml` 与 `.plugin-manager/logs/`，确认操作系统返回拒绝访问。
2. **环境污染隔离测试**：启动 MCP Server 前在父环境注入虚构 `DSH_API_KEY`、`OPENAI_API_KEY` canary，校验服务进程环境白名单剥离后不包含目标 DSH 凭据变量。
3. **TOCTOU 与特殊文件测试**：构造 symlink 切换竞争测试与 FIFO 命名管道诱饵，确认 Collector 不会挂起也不会越界读取。
4. **快照原子性测试**：模拟写入中断（或磁盘满）场景，确认 `index.json` 与原 LKG `snap_*.json` 未被破坏，且 MCP 正确返回 `stale_due_to_failed_refresh`。
5. **异常路径与转义膨胀端到端测试**：通过真实 Streamable HTTP 客户端触发 `ERR_SNAPSHOT_CORRUPTED`、未知 `target`、含极端反斜杠/Unicode 的大响应，验证最终字节/字符长度严格 `<= max_chars` 且零 canary 泄漏。
