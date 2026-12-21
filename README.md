# dsh-inspector-mcp

面向 **DeepSeek Harness (DSH)** 的**完全独立、非侵入式、只读**架构分析 MCP Server，通过 **Streamable HTTP**（`stateless_http=True`）暴露 5 个高语义密度的观测工具，供 Kelivo 等外部客户端挂载给“架构分析 Agent”使用，在不干扰主会话、不污染主 Agent 上下文的前提下随时诊断与总结 DSH 的架构状态。

---

## 核心安全边界（P0 红线）

- **物理只读与零入侵**：部署在 `DSH_ROOT` 之外的独立目录；绝不修改、写入或格式化 `DSH_ROOT` / `DSH_DATA_DIR` 下任何文件；`discover --out` 拒绝写入受保护目录；Git 状态探测强制携带 `--no-optional-locks` 且绝不返回 diff 内容。
- **路径隔离与硬编码不可覆盖黑名单**：所有文件访问统一经由 `SafeReader`，强制校验 `Path.resolve()` 位于 `DSH_ROOT` 或 `DSH_DATA_DIR` 内（防 `../` 穿越与软链接逃逸），并在解析前后双重拦截 `.env*`、`*secret*`、`*credential*`、`*private*`、`*.pem`、`*.key`、`*.p12`、`*.sqlite*`、`*.db` 以及聊天历史/私密记忆目录——即使 `dsh_profile.yaml` 错误填入也无法绕过。
- **零通用工具**：仅注册固定的 **5** 个高语义只读工具，严禁暴露 `read_file`、`list_dir`、`search_files`、`run_shell` 或任何写操作/运维动作。
- **服务端前置多层脱敏与结构化占位符**：所有响应在离开 MCP 服务端前完成白名单提取、敏感键名匹配、值特征正则、URL/Webhook 掩码、高熵字符串兜底与日志聊天 Body 剥离：
  - 已配置敏感值：`[REDACTED:configured, len=<N>]`
  - 空值：`[EMPTY]`
  - 敏感 URL / Webhook / DSN：`[REDACTED_URL:scheme://host/path/<masked>]`
  - 高熵疑似密钥（`>= 32` 字符）：`[REDACTED:high_entropy, len=<N>]`
- **Fail-Closed Bearer 鉴权**：默认仅绑定 `127.0.0.1:8765`；未配置 `INSPECTOR_API_KEY` 时服务拒绝启动；所有 HTTP 请求通过纯 ASGI 中间件执行 `hmac.compare_digest` 常量时间校验，缺失或错误直接返回 `401 Unauthorized`。

---

## 文档导航

- [架构设计与安全规范](docs/architecture-and-security.md) — 分层设计、硬编码黑名单明细、脱敏引擎规则与 5 个工具详细契约
- [宿主机部署与 Kelivo 接入指南](docs/deployment-and-kelivo.md) — `dsh_profile.yaml` 全字段说明、四步上线 SOP、`launchd`/`systemd` 常驻模板与故障排查
- [变更日志 (CHANGELOG.md)](CHANGELOG.md) — 版本发布与变更记录

---

## 目录结构概览

```text
dsh-inspector-mcp/
├── pyproject.toml                   # 依赖与 CLI 入口 dsh-inspector
├── .env.example                     # 环境变量模板（含全部运行时配置项）
├── dsh_profile.example.yaml         # 声明式 DSH 目录映射模板
├── CHANGELOG.md                     # 独立中文变更日志
├── docs/
│   ├── architecture-and-security.md # 架构设计与安全规范
│   └── deployment-and-kelivo.md     # 部署、常驻进程与 Kelivo 接入指南
├── src/dsh_inspector/
│   ├── config.py                    # 环境变量加载与 fail-closed 校验
│   ├── profile.py                   # dsh_profile.yaml Pydantic Schema
│   ├── safe_reader.py               # 受控只读 IO、软链接隔离与硬编码黑名单
│   ├── sanitizer.py                 # 白名单提取 + 多层密钥/URL/日志脱敏引擎
│   ├── discover.py                  # 只读目录探测与草稿 Profile 生成
│   ├── collectors/                  # 5 个只读 Collector 与统一截断包络
│   ├── server.py                    # FastMCP 服务与纯 ASGI Bearer 鉴权中间件
│   └── cli.py                       # CLI 入口：discover / dryrun / serve
└── tests/                           # 脱敏、安全边界、探测与 Streamable HTTP 联调测试
```

---

## 环境变量说明

复制 `.env.example` 为 `.env`（请放置在 `dsh-inspector-mcp` 目录内，**严禁**放入 `DSH_ROOT`）：

| 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `DSH_ROOT` | 无（`serve` 启动时校验） | 目标 DSH 根目录 |
| `DSH_DATA_DIR` | 空（默认同 `DSH_ROOT`） | 可选独立数据/日志目录 |
| `DSH_PROFILE_PATH` | `./dsh_profile.yaml` | 声明式路径映射文件 |
| `PROMPT_MODE` | `metadata` | `metadata`（仅结构/长度/占比）或 `summary`（允许脱敏摘要），运行时可切换 |
| `INSPECTOR_HOST` | `127.0.0.1` | 监听地址（默认仅本机回环） |
| `INSPECTOR_PORT` | `8765` | 监听端口 |
| `INSPECTOR_API_KEY` | 无（未设置拒绝启动） | Streamable HTTP Bearer 鉴权密钥（fail-closed） |

---

## 5 个只读 MCP 工具

所有工具均返回统一紧凑 JSON 包络 `{"collected_at": "<ISO8601>", "truncated": bool, "warnings": list[str], "data": ...}`，并执行单次响应 **`12,000` 字符** 硬上限截断。

| 工具名 | 参数 | 核心用途 |
| :--- | :--- | :--- |
| `get_dsh_topology` | 无 | 获取 DSH 核心版本、只读 Git 状态（无 diff）与插件启停拓扑 |
| `get_sanitized_config` | `scope: str = "all"` | 提取核心配置白名单与指定/全部插件递归脱敏配置 |
| `get_prompt_pipeline` | 无 | 静态分析 Prompt 注入 Hook 与模板区块 Token 占比（遵守 `PROMPT_MODE`） |
| `get_runtime_health` | `lines: int = 50, level: str = "WARN"` | 观测进程存活、心跳状态摘要及经强脱敏的最近日志（`lines` 限幅 `1..200`） |
| `get_plugin_summary` | `plugin_name: str` | 按需查看单个插件的 Manifest、最多 2 层目录树、3,000 字符 README 与导出签名 |

---

## 宿主机上线四步速查

```bash
# 1. 安装依赖并创建独立 .env
uv sync
cp .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(32))"
# 编辑 .env，填写 DSH_ROOT（及可选 DSH_DATA_DIR）与 INSPECTOR_API_KEY

# 2. 只读探测真实 DSH 目录，生成并人工复核 dsh_profile.yaml（重点检查自动黑名单）
uv run dsh-inspector discover --dsh-root /path/to/dsh --out ./dsh_profile.yaml

# 3. 离线审计全部 5 个工具的脱敏输出，确认零密钥泄漏
uv run dsh-inspector dryrun --env-file ./.env

# 4. 启动带 Bearer 鉴权的 Streamable HTTP MCP 服务（默认 http://127.0.0.1:8765/mcp）
uv run dsh-inspector serve --env-file ./.env
```

---

## Kelivo Streamable HTTP 接入配置

```json
{
  "mcpServers": {
    "dsh-inspector": {
      "type": "streamable-http",
      "url": "http://127.0.0.1:8765/mcp",
      "headers": {
        "Authorization": "Bearer <INSPECTOR_API_KEY>"
      }
    }
  }
}
```

> 若从移动端或远端连接，请保持服务仅绑定 `127.0.0.1`，并通过 TLS 反向代理或私有隧道（如 Tailscale / Cloudflare Access）暴露，勿将明文 HTTP 直接暴露至公网。

---

## 开发与测试

```bash
uv run pytest -v
```
