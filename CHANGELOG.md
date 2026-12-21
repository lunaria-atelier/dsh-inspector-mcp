# 变更日志 (Changelog)

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 规范，版本号遵循 [语义化版本 (SemVer)](https://semver.org/lang/zh-CN/)。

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
