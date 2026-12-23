# 变更日志 (Changelog)

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 规范，版本号遵循 [语义化版本 (SemVer)](https://semver.org/lang/zh-CN/)。

## [Unreleased] - v0.2.0（开发评审中，包版本保持 `0.1.0`）

### 新增 (Added)
- **契约与守卫基座（PR #4）**：落地 6 份冻结 Draft 2020-12 Schema 对应的 Pydantic v2 契约包（`src/dsh_inspector/contracts/`）、`schema_export --check` 三方一致性校验、拆分配置加载器（`CollectorProfileConfig` / `McpServerConfig`）与统一 `OutputGuard`（整项游标分页、精确 `serialized_chars` 不动点、移除 `_truncated_json_preview`）。
- **安全采集与原子快照存储（PR #5）**：加固 `SafeReader`（POSIX `dir_fd`+`O_NOFOLLOW`+`O_NONBLOCK`、Windows 句柄最终路径校验、Checklist `1.9` 黑名单、`$DSH_HOME` 结构白名单、5 类配额）、非执行 `CordisSafeYamlLoader`（6 类 `JsExpressionRef`）、`allowlist.py`、`process_probe.py`、`native_collector.py`、`SnapshotStore`、`dsh-inspector snapshot` CLI 与虚构 `mock_dsh_v2` 夹具。
- **Snapshot-first MCP Server 与 7 工具正式接入（Phase 3）**：
  - 将 `server.py` 升级为 `GuardedFastMCP`，默认 `mode="snapshot"`，严禁隐式回退 Live 或通过工具参数切换模式。
  - 正式接入 `get_dsh_topology`、`get_sanitized_config`（默认 `scope="summary"`）、`get_prompt_pipeline`、`get_runtime_health`、`get_plugin_summary`、`list_snapshots` 与 `compare_snapshots`；全部响应（含错误、分页、截断）统一经 `OutputGuard` 校验。
  - 新增纯元数据级 `src/dsh_inspector/snapshot_diff.py` 与只读查询层 `src/dsh_inspector/snapshot_queries.py`（严格 `(snapshot_id, tool, scope)` 三元游标绑定）。
  - 新增纯只读 `SnapshotReader`（零 `mkdir`/`chmod`/写锁/修复副作用），明确隔离于写入管理侧 `SnapshotStore`。
  - 新增 `collector_profile.example.yaml`、`mcp_server.example.yaml` 及通用占位的 `deploy/launchd/`、`deploy/systemd/` 分离部署模板。
- **Phase 2 遗留可靠性收敛（Phase 3）**：
  - `R-A`：区分 `verified_intact` / `unreadable` / `confirmed_corrupt` / `unsupported_schema`；不凭 `errno` 隔离或删除不可读快照；管理侧晋升最新已验证完好快照作为 LKG，只读侧无副作用安全降级并允许权限恢复，全不可读时 fail-closed（`ERR_SNAPSHOT_UNAVAILABLE`）。
  - `N-C`：备份改用 `.recover_bak_*` / `.recover_*` 命名（免疫 `.tmp_*` 清理），双重故障下保留备份并支持 `recover_pending_backups()` 自愈恢复。
  - `N-F`：读路径脱离写锁；写锁加入线程本地重入检测（`SnapshotStoreLockError`）、有界超时（`SnapshotStoreLockTimeoutError`）及 POSIX `LOCK_NB` 轮询；CLI 捕获锁错误后不重入写锁。
  - `N-D`：保留完整读取与 SHA-256 校验的前提下，增加实例级已验证摘要缓存（上限 256）并对已解析 JSON dict 直接审计，避免冗余遍历并附基准数据。
  - `R-D`：同步更新 Phase 2 追溯文档并新增 `docs/implementation/v0.2.0-phase3-traceability.md`（含 Ruriko 实机集成验收清单）。

### 变更与破坏性更新 (Changed / Breaking)
- `dsh-inspector serve` 改用 `--config <mcp_server.yaml|json>`（或 `INSPECTOR_SERVER_CONFIG`）；传入遗留 `--dsh-root`/`--data-dir`/`--profile` 或 v0.1.0 配置时 fail-closed 报错并提示迁移。
- `INSPECTOR_API_KEY` 最小长度要求提升为 `>= 24` 字符；`serve` 启动时按 `SERVER_ALLOWED_ENV_KEYS` 剥离全部 DSH/LLM 凭据环境变量及 `PROMPT_MODE`。
- 7 个只读工具统一返回 `ResponseEnvelopeBase`（`envelope_version: "0.2.0"`）；`get_sanitized_config` 默认 `scope` 改为 `"summary"`；`get_runtime_health` 移除原始日志行与 `command_hint`；`get_plugin_summary` 参数改为 `target`。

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
