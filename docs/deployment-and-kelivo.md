# 宿主机部署与 Kelivo 接入指南

本文档面向宿主机部署运维，介绍如何从零完成 `dsh-inspector-mcp` 的配置、只读探测、离线审计、常驻运行以及 Kelivo Streamable HTTP 接入。

---

## 1. 部署前置要求

- Python **3.11+**
- 包管理器 **uv**
- 独立于 `DSH_ROOT` 的部署目录（**切勿**将本仓库克隆或放置到 DSH 目录内部）

---

## 2. `dsh_profile.yaml` 字段说明

参考模板：[dsh_profile.example.yaml](../dsh_profile.example.yaml)

| 顶层段 | 关键子字段 | 说明 |
| :--- | :--- | :--- |
| `schema_version` | — | Profile 模板版本，当前为 `"1.0"` |
| `core_configs` | `globs` | 相对于 `DSH_ROOT`（及适用 `DSH_DATA_DIR`）的核心配置文件匹配模式 |
| `core_configs` | `whitelist_keys` | 核心配置允许提取的白名单键名（如 `version`/`model`/`providers`/`base_url`/`heartbeat`） |
| `plugins` | `roots` | 插件根目录列表，每项含 `path`（仅允许相对路径）与 `source`（`builtin` / `external`） |
| `plugins` | `manifest_files` | 插件清单元数据文件名（如 `plugin.yaml`、`plugin.json`、`package.json`、`pyproject.toml`） |
| `plugins` | `config_globs` | 相对于各插件目录的配置文件匹配规则 |
| `plugins` | `entry_globs` | 相对于各插件目录的入口源码匹配规则，用于提取导出签名 |
| `prompt_pipeline` | `hook_globs` / `template_globs` / `hook_patterns` | 静态 Prompt Hook 源码扫描规则、模板文件路径与关键字提示 |
| `runtime` | `process_keywords` / `pid_files` | 进程存活观测使用的关键字与可选 PID 文件规则 |
| `runtime` | `log_globs` / `heartbeat_globs` | 日志文件规则（优先检索 `DSH_DATA_DIR`）与心跳/调度状态文件规则 |
| `extra_blacklist` | — | 部署环境额外黑名单 glob（仅追加，绝不能覆盖 `SafeReader` 硬编码黑名单） |

---

## 3. 四步上线标准操作规程（SOP）

### 第 1 步：准备独立环境与 `.env`
```bash
uv sync
cp .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(32))"
```
编辑 `.env`（**务必确保该文件位于 `dsh-inspector-mcp` 目录而非 `DSH_ROOT` 内**）：
- `DSH_ROOT`：真实 DSH 代码根目录
- `DSH_DATA_DIR`：若数据/日志与代码目录分离，在此补充；否则留空
- `DSH_PROFILE_PATH`：默认 `./dsh_profile.yaml`
- `PROMPT_MODE`：推荐先保持 `metadata`；仅在确认脱敏结果安全后再按需切换为 `summary`
- `INSPECTOR_API_KEY`：填入上方生成的强随机密钥

### 第 2 步：运行 `discover` 并人工复核 `dsh_profile.yaml`
```bash
uv run dsh-inspector discover --dsh-root /path/to/dsh --out ./dsh_profile.yaml
# 若存在独立数据目录：
uv run dsh-inspector discover --dsh-root /path/to/dsh --data-dir /path/to/dsh-data --out ./dsh_profile.yaml
```
人工重点复核生成的 `dsh_profile.yaml`：
- 顶部注释列出的 `Auto-blacklisted sensitive paths` 是否覆盖了宿主机所有敏感文件/目录；若有业务自定义敏感目录（如导出报表、私有缓存），追加到 `extra_blacklist`。
- `core_configs.whitelist_keys` 是否仅保留分析架构所需的非敏感键。
- `plugins.roots` 是否准确区分 `builtin` 与 `external`。

### 第 3 步：运行 `dryrun` 离线零泄漏审计
```bash
uv run dsh-inspector dryrun --env-file ./.env
# 或输出 JSON 便于脚本检查：
uv run dsh-inspector dryrun --env-file ./.env --json
```
人工抽查清单：
- 顶部 `LEAK CHECK` 必须显示 `PASS (0 patterns matched)`。
- 逐段肉眼抽查 5 个工具输出中是否出现任何真实 API Key、代理账密、Webhook Token、私密人设正文或聊天记录片段。
- 确认 `DSH_ROOT` 下执行 `git status` 无任何新增或修改。

### 第 4 步：启动 `serve`
```bash
uv run dsh-inspector serve --env-file ./.env
```
服务默认监听 `http://127.0.0.1:8765/mcp`（采用 `stateless_http=True`，对移动端/桌面端断线重连友好）。

---

## 4. 常驻守护进程模板

### macOS `launchd`
保存至 `~/Library/LaunchAgents/com.local.dsh-inspector-mcp.plist`：

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.local.dsh-inspector-mcp</string>
  <key>WorkingDirectory</key>
  <string>/ABS/PATH/TO/dsh-inspector-mcp</string>
  <key>ProgramArguments</key>
  <array>
    <string>/ABS/PATH/TO/uv</string>
    <string>run</string>
    <string>dsh-inspector</string>
    <string>serve</string>
    <string>--env-file</string>
    <string>/ABS/PATH/TO/dsh-inspector-mcp/.env</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/tmp/dsh-inspector-mcp.out.log</string>
  <key>StandardErrorPath</key>
  <string>/tmp/dsh-inspector-mcp.err.log</string>
</dict>
</plist>
```

加载与管理：
```bash
launchctl load -w ~/Library/LaunchAgents/com.local.dsh-inspector-mcp.plist
launchctl unload ~/Library/LaunchAgents/com.local.dsh-inspector-mcp.plist
```

### Linux `systemd`（用户级示例）
保存至 `~/.config/systemd/user/dsh-inspector-mcp.service`：

```ini
[Unit]
Description=DSH Read-Only Inspector MCP Server
After=network.target

[Service]
WorkingDirectory=/ABS/PATH/TO/dsh-inspector-mcp
ExecStart=/ABS/PATH/TO/uv run dsh-inspector serve --env-file /ABS/PATH/TO/dsh-inspector-mcp/.env
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
```

启用与查看日志：
```bash
systemctl --user daemon-reload
systemctl --user enable --now dsh-inspector-mcp
journalctl --user -u dsh-inspector-mcp -f
```

---

## 5. Kelivo 接入配置与故障排查

### Kelivo JSON 配置片段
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

### 远程 / 移动端访问建议
- 保持 `INSPECTOR_HOST=127.0.0.1`，切勿直接将未加密 HTTP 暴露到公网。
- 通过 Tailscale、WireGuard、SSH 隧道或带 TLS 的反向代理（如 Caddy/Nginx）转发 `/mcp` 到本机 `127.0.0.1:8765/mcp`，并保留 `Authorization` 请求头透传。

### 常见故障排查
- **启动报错 `INSPECTOR_API_KEY is required and cannot be empty (fail-closed)`**：确认 `.env` 已配置非空 `INSPECTOR_API_KEY` 且已传入 `--env-file` 或导出到进程环境变量。
- **启动报错 `Refusing to load .env file inside protected DSH directory`**：请将 `.env` 移至 `dsh-inspector-mcp` 独立目录。
- **请求返回 `401 Unauthorized`**：检查 Kelivo 请求头格式是否为精确的 `Authorization: Bearer <KEY>`，以及反代是否剥离了 `Authorization` Header。
- **临时切换 `PROMPT_MODE`**：将环境变量 `PROMPT_MODE` 在 `metadata` 与 `summary` 间切换即可（CLI 模式下重新传入 `--prompt-mode`）；建议默认保持 `metadata`。
