# 架构设计与安全规范

本文档说明 `dsh-inspector-mcp` 的模块分层、物理隔离策略、`SafeReader` 硬编码黑名单、`sanitizer` 多层脱敏规则以及 5 个只读 MCP 工具的完整契约。

---

## 1. 模块分层设计

```mermaid
flowchart TD
    Client["Kelivo / 外部架构分析 Agent"] -->|"Streamable HTTP + Bearer Token"| Auth["BearerAuthMiddleware (纯 ASGI)"]
    Auth -->|"hmac.compare_digest 通过"| MCP["FastMCP (stateless_http=True, 仅 5 个工具)"]
    Auth -->|"缺失/错误"| R401["401 Unauthorized"]
    MCP --> Config["config.py + profile.py"]
    MCP --> Collectors["collectors/ (5 个只读采集器 + 12,000 字符包络)"]
    Collectors --> Sanitizer["sanitizer.py (白名单提取 + 多层脱敏)"]
    Collectors --> Reader["SafeReader (路径隔离 + 硬编码黑名单 + 大小上限)"]
    Reader --> DSH["DSH_ROOT / DSH_DATA_DIR (严格只读)"]
```

- **配置层 ([config.py](../src/dsh_inspector/config.py))**：加载环境变量及可选 `.env`（拒绝读取位于 `DSH_ROOT`/`DSH_DATA_DIR` 内的 `.env`），并在 `serve` 启动前执行 `INSPECTOR_API_KEY` 非空校验（fail-closed）；`PROMPT_MODE` 可在运行时通过环境变量动态切换。
- **声明式适配层 ([profile.py](../src/dsh_inspector/profile.py))**：通过 Pydantic v2 校验 `dsh_profile.yaml`，禁止 `plugins.roots[].path` 包含绝对路径、盘符前缀、空字节或 `..`。
- **受控只读 IO 层 ([safe_reader.py](../src/dsh_inspector/safe_reader.py))**：所有 DSH 文件读取、目录遍历与 Glob 展开的唯一入口。
- **多层脱敏引擎 ([sanitizer.py](../src/dsh_inspector/sanitizer.py))**：同时支持结构化对象（dict/list）和纯文本/日志行两种脱敏模式，保障响应发往外部云端 LLM 前完成清洗。
- **只读采集层 ([collectors/](../src/dsh_inspector/collectors/))**：仅暴露 5 个高语义密度工具，不提供任何通用文件或命令执行接口。
- **服务与鉴权层 ([server.py](../src/dsh_inspector/server.py))**：采用纯 ASGI `BearerAuthMiddleware`（而非 Starlette `BaseHTTPMiddleware`），避免干扰 SSE / Streamable HTTP 流式响应与 `anyio` 任务组；`lifespan` 事件透传给内层 Starlette 应用。

---

## 2. `SafeReader` 物理只读与硬编码黑名单

### 路径校验流程（三步防御）
1. **解析前检查**：拦截含空字节的路径，并基于原始相对路径段比对黑名单（防止命名本身为 `.env` 的软链接）。
2. **解析后边界 Containment 检查**：执行 `Path.resolve()`，强制要求结果位于 `DSH_ROOT` 或 `DSH_DATA_DIR` 内，阻断 `../` 穿越、外部绝对路径及指向外部的软链接逃逸。
3. **解析后黑名单检查**：使用相对于所属根目录的规范 POSIX 路径再次比对黑名单（防止 `config/safe.yaml -> ../.env` 软链接别名绕过）。

同时限制单文件最大读取字节数为 `512 KiB`（日志尾部读取默认最多 `256 KiB`）。

### 硬编码不可覆盖文件名模式
无论 `dsh_profile.yaml` 如何配置，以下模式均被无条件拒绝：

```text
.env, .env*, *.env, *secret*, *credential*, *private*, *passwd*,
*.pem, *.key, *.p12, *.pfx, *.jks, *.keystore, *.kdbx,
*.sqlite, *.sqlite*, *.db, *.db-*, *.wal, *.shm, *.ldb,
id_rsa*, id_ed25519*
```

### 硬编码不可覆盖目录名
```text
memory, memories, chat_history, chats, conversations, messages, sessions,
im_cache, chat_cache, dialogues, transcripts, user_data,
vector_store, chromadb, lancedb, qdrant, faiss,
secrets, credentials, private, certs, keys, .ssh, .aws, .gnupg
```

> `extra_blacklist` 仅用于追加部署环境的额外排除项，**无法**解除上述硬编码规则。

---

## 3. `sanitizer.py` 多层脱敏规则

### 结构化占位符
- 敏感键有值：`[REDACTED:configured, len=<N>]`
- 敏感键为空 / `None`：`[EMPTY]`
- 敏感 URL / Webhook / DSN：`[REDACTED_URL:scheme://host/path/<masked>]`
- 高熵疑似密钥：`[REDACTED:high_entropy, len=<N>]`
- 已脱敏占位符在二次防御扫描中保持幂等，不会被重复包裹。

### 键名匹配与防误杀白名单
- **敏感键名子串（大小写不敏感）**：
  `authorization`, `credential`, `signature`, `password`, `signing`, `webhook`, `session`, `private`, `api_key`, `apikey`, `passwd`, `secret`, `cookie`, `bearer`, `token`, `auth`, `pass`, `cert`, `key`, `dsn`
- **例外白名单（归一化小写并将 `-` 转为 `_`）**：
  `max_tokens`, `prompt_tokens`, `completion_tokens`, `total_tokens`, `token_budget`, `token_limit`, `key_name`, `hotkey`, `keyboard`, `auth_mode`, `auth_type`, `author`
  - 仅在值为数字、布尔、`None`、空串或长度 `<= 32` 且不命中敏感特征正则的安全枚举串时放行；若值本身包含密钥特征（例如 `auth_mode: "sk-..."`），仍强制脱敏。

### 值特征、URL 与日志正则
- **HTTP Header**：`Authorization` / `Proxy-Authorization`（`Bearer`/`Basic`/`Token`/`Digest`/`ApiKey`）、`X-API-Key`、`X-Auth-Token`、`X-Access-Token`、`Cookie`、`Set-Cookie`。
- **厂商凭据前缀**：`sk-...`、`gh[pousr]_...`、`github_pat_...`、`AIza...`、`xox[baprs]-...`、`AKIA`/`ASIA...`、`whsec_...`、Telegram Bot Token、JWT、PEM 私钥块。
- **URL 与 Webhook**：带账密 `scheme://user:pass@host`、含敏感 query 参数（`key`/`token`/`secret`/`auth`/`sig`/`signature`/`access_token` 等）的 URL，以及飞书/Lark、Discord、Slack、Telegram 与通用 `/webhook(s)/<tok>`、`/hook(s)/<tok>` 路径尾部 token 段。
- **高熵长字符串兜底**：长度 `>= 32`、无空白、香农熵高（混合字符类 `>= 2` 且 `H >= 4.0`，或纯 hex 且 `H >= 3.65`），同时排除标准 UUID、40 位 hex Git Commit SHA、常规文件路径、URL 与纯小写标识符。
- **日志行强脱敏 (`sanitize_log_line`)**：额外剥离 `messages`、`chat_history`、`conversation`、`request_body`、`response_body`、`prompt_body`、`content` 等疑似聊天载荷，并对日志中出现的所有带 query 参数 URL 统一掩码。

---

## 4. MCP 工具接口契约（v1）

所有工具统一返回以下 JSON 包络，序列化长度严格不超过 `12,000` 字符（超出时设 `truncated: true` 并附加提示）：

```json
{
  "collected_at": "2026-12-21T02:56:16.179631+00:00",
  "truncated": false,
  "warnings": [],
  "data": {}
}
```

### 1) `get_dsh_topology()`
- **返回**：核心 `version`、只读 Git 元数据（仅当目标目录自身含 `.git` 时执行 `git --no-optional-locks`，含 `branch`/`commit`/`is_dirty`/`dirty_files`，绝不输出 diff），以及已发现插件列表（名称、来源 `builtin`/`external`、启停状态、版本、优先级、依赖、插件独立 Git 状态）。

### 2) `get_sanitized_config(scope: str = "all")`
- **参数校验**：`scope` 必须为 `"all"`、`"core"` 或已发现的合法插件名，含路径分隔符或 `..` 直接拒绝。
- **返回**：核心配置仅提取 `core_configs.whitelist_keys`（`base_url` 归一化为 `scheme://host[:port]`，其余键记录在 `omitted_keys`）；插件配置执行递归全量脱敏。

### 3) `get_prompt_pipeline()`
- **返回**：静态扫描到的 Prompt 注入 Hook（插件名、Hook 名、阶段、优先级、相对路径、行号、`is_dynamic`、`confidence`）与模板区块字符数/估算 Token/占比。
- **`PROMPT_MODE` 策略**：
  - `metadata`（默认）：仅输出结构与统计信息，不输出任何模板正文或摘要。
  - `summary`：每区块附加截断至 `160` 字符并脱敏的 `summary`。
- 若存在动态拼接或无法静态确定顺序，顶层标注 `"confidence": "static_inferred"` 并在 `warnings` 说明局限。

### 4) `get_runtime_health(lines: int = 50, level: str = "WARN")`
- **参数限制**：`lines` 硬限幅 `1..200`；`level` 仅允许 `ERROR`、`WARN`/`WARNING`、`INFO`。
- **返回**：
  - `process`：POSIX 使用 `ps -axo pid,etime,rss,command`；Windows 使用纯内存态 Win32 `CreateToolhelp32Snapshot`（`ctypes`）枚举，避免 WMI/`tasklist` 挂起；不可观测或无匹配时返回 `"status": "unknown"`。
  - `heartbeats`：心跳/调度状态摘要，自动剥离含 `message`/`chat`/`conversation`/`prompt`/`content`/`body` 等关键字的字段并递归脱敏。
  - `logs`：按严重级别过滤的多行堆栈归组日志，逐行经 `sanitize_log_line` 清洗。

### 5) `get_plugin_summary(plugin_name: str)`
- **参数校验**：严格校验合法插件标识且存在于 `get_dsh_topology` 发现列表中，否则返回结构化参数错误。
- **返回**：安全字段 Manifest、最多 **2 层** 精简目录树（忽略 `node_modules`/`.venv`/`.git`/`__pycache__` 及黑名单文件）、脱敏且截断至 **`3,000` 字符** 的 `README`、入口文件 AST/正则导出签名（Python 省略默认参数字面量以防硬编码秘密泄漏）。
