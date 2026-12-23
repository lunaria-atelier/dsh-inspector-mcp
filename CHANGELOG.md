# 变更日志 (Changelog)

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 规范，版本号遵循 [语义化版本 (SemVer)](https://semver.org/lang/zh-CN/)。

## [0.2.0] - 2026-12-23

Snapshot-first 正式发布版本：MCP Server 默认仅消费离线采集的安全快照，7 个冻结只读工具的全部响应统一经 `OutputGuard` 输出。已于 2026-12-23 通过实机集成验收并发版审批；OS 级多身份隔离等宿主机部署验证项移交部署阶段执行（见下文「验收状态」与「已知限制」）。

### 新增 (Added)
- **契约与守卫基座（PR #4）**：落地 6 份冻结 Draft 2020-12 Schema 对应的 Pydantic v2 契约包（`src/dsh_inspector/contracts/`）、`schema_export --check` 三方一致性校验、拆分配置加载器（`CollectorProfileConfig` / `McpServerConfig`）与统一 `OutputGuard`（整项游标分页、精确 `serialized_chars` 不动点、移除 `_truncated_json_preview`）。
- **安全采集与原子快照存储（PR #5）**：加固 `SafeReader`（POSIX `dir_fd`+`O_NOFOLLOW`+`O_NONBLOCK`、Windows 句柄最终路径校验、Checklist `1.9` 黑名单、`$DSH_HOME` 结构白名单、5 类配额）、非执行 `CordisSafeYamlLoader`（6 类 `JsExpressionRef`）、`allowlist.py`、`process_probe.py`、`native_collector.py`、`SnapshotStore`、`dsh-inspector snapshot` CLI 与虚构 `mock_dsh_v2` 夹具。
- **Snapshot-first MCP Server 与 7 工具正式接入（PR #6）**：
  - 将 `server.py` 升级为 `GuardedFastMCP`，默认 `mode="snapshot"`，严禁隐式回退 Live 或通过工具参数切换模式。
  - 正式接入 `get_dsh_topology`、`get_sanitized_config`（默认 `scope="summary"`）、`get_prompt_pipeline`、`get_runtime_health`、`get_plugin_summary`、`list_snapshots` 与 `compare_snapshots`；全部响应（含错误、分页、截断）统一经 `OutputGuard` 校验。
  - 新增纯元数据级 `src/dsh_inspector/snapshot_diff.py` 与只读查询层 `src/dsh_inspector/snapshot_queries.py`（严格 `(snapshot_id, tool, scope)` 三元游标绑定）。
  - 新增纯只读 `SnapshotReader`（零 `mkdir`/`chmod`/写锁/修复副作用），明确隔离于写入管理侧 `SnapshotStore`。
  - 新增 `collector_profile.example.yaml`、`mcp_server.example.yaml` 及通用占位的 `deploy/launchd/`、`deploy/systemd/` 分离部署模板。
- **Phase 2 遗留可靠性收敛（PR #6）**：
  - `R-A`：区分 `verified_intact` / `unreadable` / `confirmed_corrupt` / `unsupported_schema`；不凭 `errno` 隔离或删除不可读快照；管理侧晋升最新已验证完好快照作为 LKG，只读侧无副作用安全降级并允许权限恢复，全不可读时 fail-closed（`ERR_SNAPSHOT_UNAVAILABLE`）。
  - `N-C`：备份改用 `.recover_bak_*` / `.recover_*` 命名（免疫 `.tmp_*` 清理），双重故障下保留备份并支持 `recover_pending_backups()` 自愈恢复。
  - `N-F`：读路径脱离写锁；写锁加入线程本地重入检测（`SnapshotStoreLockError`）、有界超时（`SnapshotStoreLockTimeoutError`）及 POSIX `LOCK_NB` 轮询；CLI 捕获锁错误后不重入写锁。
  - `N-D`：保留完整读取与 SHA-256 校验的前提下，增加实例级已验证摘要缓存（上限 256）并对已解析 JSON dict 直接审计，避免冗余遍历并附基准数据。
  - `R-D`：同步更新 Phase 2 追溯文档并新增 `docs/implementation/v0.2.0-phase3-traceability.md`（含 Ruriko 实机集成验收清单）。

### 变更与破坏性更新 (Changed / Breaking)
- `dsh-inspector serve` 改用 `--config <mcp_server.yaml|json>`（或 `INSPECTOR_SERVER_CONFIG`）；传入遗留 `--dsh-root`/`--data-dir`/`--profile` 或 v0.1.0 配置时 fail-closed 报错并提示迁移。
- `INSPECTOR_API_KEY` 最小长度要求提升为 `>= 24` 字符；`serve` 启动时按 `SERVER_ALLOWED_ENV_KEYS` 剥离全部 DSH/LLM 凭据环境变量及 `PROMPT_MODE`。
- 7 个只读工具统一返回 `ResponseEnvelopeBase`（`envelope_version: "0.2.0"`）；`get_sanitized_config` 默认 `scope` 改为 `"summary"`；`get_runtime_health` 移除原始日志行与 `command_hint`；`get_plugin_summary` 参数改为 `target`。

### 验收状态 (Acceptance Status)

v0.2.0 于 2026-12-23 完成实机集成验收并通过发版审批（以下为脱敏结论，不含宿主机信息）：

- macOS 完整 `pytest` 回归：**`153 passed, 1 skipped`**（Windows 为 `141 passed, 13 skipped`，跳过项均为平台专属用例）。
- Frozen Schema 校验与导出一致性检查通过（`validate_proposal.py`、`schema_export --check`）。
- 真实 DSH 布局实采验证通过（快照 `completeness: full`，路径均以 `$DSH_*` 别名呈现）。
- 7 个冻结 MCP 工具集成验收通过：`tools/list` 恰为 7 个只读工具（`readOnlyHint` 全为 `true`）；未鉴权请求返回 `401`；注入 `{"mode": "live"}` 或非法参数类型返回 `ERR_INVALID_PARAMETER` 且不回显输入值；路径穿越 target 与未知包均返回 `ERR_UNKNOWN_TARGET_ENTITY`。
- 鉴权、安全输出及 LKG 降级恢复验收通过：最新快照不可读时自动回退至已验证完好的旧快照（`stale_due_to_failed_refresh` + `WARN_SNAPSHOT_STALE_REFRESH_FAILED`），`index.json` 零写入，权限恢复后自动切回最新快照。
- 无 Schema Change Request：6 份冻结 Draft 2020-12 Schema 与 Pydantic 契约自设计合并以来零改动。

### 已知限制与部署阶段待完成事项 (Known Limitations & Deployment Handover)

以下事项**尚未验证**，不阻塞本版本软件发布，已按批准决策移交部署阶段在生产宿主机执行并归档证据；**生产环境远程接入前必须完成相应安全检查**：

- 真实多 UID OS 权限隔离（Collector 与 MCP Server 独立系统账号间的 `EACCES` 矩阵）。
- 原生 macOS `LaunchDaemons` / Linux `systemd` 分离部署的实托管与调度（plist / unit 语法已由自动化测试覆盖）。
- 宿主机卸载及回滚演练。
- 真实 DSH 主进程停止场景的字面测试（未执行；以 Snapshot-only 架构、进程隔离证据及快照消费全链路实测覆盖其意图，不视为已验证）。

执行清单见 [Phase 3 追溯文档 §6 / §7](docs/implementation/v0.2.0-phase3-traceability.md) 与[部署指南](docs/deployment-and-kelivo.md)。

非阻塞验收发现，记入 **v0.3.0 Backlog**（本版本未实现，原有 v0.3.0 延期能力保持不变）：

- `F-1`：安全黑名单（`*credential*` / `*secret*`）按名称误伤官方 shipped package（`WARN_BUNDLE_SKIPPED`，宁少采不越界）。
- `F-2`：Group 嵌套 Loader Row 的 Override 静态匹配假阳性（`WARN_UNMATCHED_PATCH_TARGET`）。
- `F-3`：默认拒绝警告（`WARN_UNKNOWN_PLUGIN_DEFAULT_DENY`）的上下文预算占用与噪音治理。

### 升级指南 (Upgrade Guide)

1. **拆分配置**：v0.1.0 的 `.env` + `dsh_profile.yaml` 不再被 `serve` 接受（fail-closed 报错并提示迁移，原文件不被修改）。按 [collector_profile.example.yaml](collector_profile.example.yaml) 与 [mcp_server.example.yaml](mcp_server.example.yaml) 拆分为两份独立配置，字段映射见 [compatibility.md §2](docs/proposals/v0.2.0/compatibility.md)。
2. **重新生成 API Key**：`INSPECTOR_API_KEY` 长度须 `>= 24` 字符（`python -c "import secrets; print(secrets.token_urlsafe(32))"`）。
3. **先采集后启动**：先执行 `dsh-inspector snapshot --config collector_profile.yaml` 生成快照，再执行 `dsh-inspector serve --config mcp_server.yaml`；无有效快照时 MCP Server 返回 `ERR_SNAPSHOT_UNAVAILABLE`，不会回退至 Live 模式。
4. **客户端适配**：统一响应改为 `ResponseEnvelopeBase`（`envelope_version: "0.2.0"`）；`get_sanitized_config` 默认 `scope="summary"`；`get_plugin_summary` 改用 `target` 参数（`<pkg>` / `<pkg>#<subpath>` / `row:<path>`）；`get_runtime_health` 不再返回原始日志行。
5. **回滚**：重新安装 v0.1.0 并恢复其原有 `.env` + `dsh_profile.yaml` 即可（v0.2.0 迁移过程不修改原文件，v0.1.0 不读取快照）；v0.2.0 快照目录可按需保留或归档。卸载与回滚步骤见[部署指南 §6](docs/deployment-and-kelivo.md)。

## [0.1.0] - 2026-12-21

首个可独立部署、经过 Mock DSH 夹具与 Streamable HTTP 端到端联调验证的只读发布版本。

### 新增 (Added)
- **5 个高语义只读 MCP 工具**：
  - `get_dsh_topology()`：采集 DSH 核心版本、只读 Git 状态（仅分支/短 commit/`is_dirty` 及修改文件列表，无 diff 内容）与内置/外部插件拓扑。
  - `get_sanitized_config(scope="all")`：核心配置按 Schema 白名单提取（`base_url` 归一化为 host），插件配置递归脱敏，并严格校验 `scope`。
  - `get_prompt_pipeline()`：静态 AST/正则扫描 Prompt 注入 Hook 与模板区块 Token 占比，遵守 `PROMPT_MODE`（`metadata` / `summary`，支持运行时切换），动态拼装显式标记 `static_inferred`。
  - `get_runtime_health(lines=50, level="WARN")`：观测进程存活（POSIX 使用 `ps`，Windows 使用纯内存态 Win32 `CreateToolhelp32Snapshot` 避免 WMI/`tasklist` 挂起）、心跳状态摘要（剥离聊天/消息键）与限幅 `1..200` 行的强脱敏日志。
  - `get_plugin_summary(plugin_name)`：按需查看单个已发现插件的脱敏 Manifest、最多 2 层精简目录树、上限 `3,000` 字符的脱敏 `README` 与 AST/正则导出签名（不输出默认参数字面量）。
- **声明式适配层与只读 CLI (`dsh-inspector`)**：
  - 新增 `dsh_profile.yaml` Pydantic Schema 与 `dsh_profile.example.yaml` 模板，实现与宿主机目录结构解耦。
  - 提供 `discover`（只读探测目录并生成草稿 Profile、自动排除敏感路径）、`dryrun`（本地运行全部 5 个工具并执行正则泄漏审计）与 `serve`（启动 Streamable HTTP 服务）三个子命令。
- **Streamable HTTP 服务端与统一包络**：
  - 基于 `mcp>=1.25.0,<2.0.0`（`FastMCP`）实现 `stateless_http=True` 的 Streamable HTTP 端点 `/mcp`。
  - 统一返回 JSON 包络 `{"collected_at", "truncated", "warnings", "data"}` 并强制执行 `12,000` 字符硬上限截断。

### 安全 (Security)
- **`SafeReader` 物理只读与路径隔离**：强制 `Path.resolve()` 包含在 `DSH_ROOT` 或 `DSH_DATA_DIR` 内，阻断 `../` 路径穿越与软链接逃逸，限制单文件最大读取字节数（默认 `512 KiB`）。
- **硬编码不可覆盖黑名单**：解析前后双重拦截 `.env*`、`*secret*`、`*credential*`、`*private*`、`*.pem`、`*.key`、`*.p12`、`*.sqlite*`、`*.db` 等敏感文件及 `memory`、`chat_history`、`conversations`、`certs`、`keys` 等目录，Profile 配置无法绕过。
- **多层脱敏引擎 (`sanitizer.py`)**：
  - 支持敏感键名子串匹配与防误杀例外白名单（`max_tokens`、`token_budget`、`auth_mode`、`hotkey` 等，若值命中敏感正则仍强制脱敏）。
  - 识别厂商 API Token（`sk-`、`gh[pousr]_`、`github_pat_`、`AIza`、`xox[baprs]-`、`AKIA`/`ASIA`、`whsec_`、Telegram Bot Token）、JWT、PEM 私钥块、带账密 URL、敏感 query 参数、常见 Webhook 路径（飞书/Discord/Slack/Telegram）及高熵长字符串兜底（排除 UUID、40 位 Git SHA、文件路径、小写标识符）。
  - 支持幂等二次脱敏与结构化占位符（`[REDACTED:configured, len=<N>]`、`[EMPTY]`、`[REDACTED_URL:...]`、`[REDACTED:high_entropy, len=<N>]`）。
  - 日志专用脱敏器强制剥离 HTTP Auth/Cookie Header、全部带参数 URL 与疑似聊天请求/响应 Body。
- **Fail-Closed 鉴权与零入侵保证**：
  - `serve` 未配置 `INSPECTOR_API_KEY` 时拒绝启动；纯 ASGI `BearerAuthMiddleware` 使用 `hmac.compare_digest` 校验 Bearer Token，失败返回 `401 Unauthorized`。
  - 拒绝加载位于 `DSH_ROOT`/`DSH_DATA_DIR` 内的 `.env` 文件；`discover --out` 拒绝写入受保护目录；Git 调用强制携带 `--no-optional-locks` 且绝不读取 diff。

### 测试与文档 (Testing & Docs)
- 构建 `tests/fixtures/mock_dsh/` 多插件模拟夹具（含核心配置、3 个插件、Prompt Hook/模板、心跳状态、多行敏感日志及 `.env`/`secrets.yaml`/`server.key`/`memory.sqlite`/`memory/`/`chat_history/` 诱饵文件）。
- 新增完整测试套件（`test_sanitizer.py`、`test_security.py`、`test_discover.py`、`test_collectors.py`），覆盖脱敏、路径隔离、黑名单防绕过、`401`/无 Key 拒启、`discover`/`dryrun` 闭环及 Streamable HTTP 端到端联调（当前 Windows 环境验证 `28 passed, 1 skipped`）。
- 完善中文 [README.md](README.md)、[架构设计与安全规范](docs/architecture-and-security.md)、[部署与 Kelivo 接入指南](docs/deployment-and-kelivo.md) 及中文注释模板文件。
