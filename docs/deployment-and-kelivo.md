# 宿主机部署与 Kelivo 接入指南（v0.2.0 OS 权限隔离）

本文档介绍 `dsh-inspector-mcp` v0.2.0 的 **Collector / MCP Server 分离部署架构**、独立身份与目录权限矩阵、macOS `launchd` 与 Linux `systemd` 模板使用方式、Kelivo 接入以及卸载回滚流程。

> 所有模板均使用通用占位符（如 `<DSH_INSTALL_DIR>`、`<DSH_HOME_DIR>`、`<DSH_WORKSPACE_DIR>`、`<PROFILE_NAME>`），不包含任何真实宿主机路径、用户名或凭据。

> **v0.2.0 发布状态（2026-12-23）**：软件版本已通过实机集成验收并正式发布。以下部署验证项**尚未在真实宿主机执行**，已移交部署阶段，须在正式接入生产环境（尤其是远程接入）前按 [Phase 3 追溯文档 §6](implementation/v0.2.0-phase3-traceability.md) 清单执行并归档证据：
>
> 1. 原生 `launchd` `LaunchDaemons` / `systemd` 单元的实托管与调度（§6.1）。
> 2. 独立运行身份与真实多 UID `EACCES` 隔离矩阵（§6.2 / §6.8）。
> 3. 真实 DSH 主进程停止场景（§6.6）。
> 4. 卸载与回滚演练（§6.9）。
>
> 其中 §6.3 / §6.4 / §6.5 / §6.7 已在验收时通过（脱敏结论见该文档 §7）；正式部署时仍建议按清单原样复跑并归档证据。

---

## 1. 身份、文件所有权与权限矩阵

| 资源 / 路径 | 所有者:组 | 权限 | Collector (`dsh-collector` / `_dsh_collector`) | MCP Server (`dsh-mcp` / `_dsh_mcp`) |
| :--- | :--- | :--- | :--- | :--- |
| `<DSH_INSTALL_DIR>` | `<dsh_owner>:<dsh_group>` | 按 DSH 默认 | 只读（`r-x` / `r--`） | **禁止访问（`EACCES`）** |
| `<DSH_HOME_DIR>/profiles/<PROFILE_NAME>/{package.json,pnpm-*,cordis*.yml}` | `<dsh_owner>:<dsh_group>` | 按 DSH 默认 | 仅结构白名单只读 | **禁止访问（`EACCES`）** |
| `<DSH_HOME_DIR>/{.credentials.yaml,personas,character_cards,attachments,cache,*.log,*.jsonl}` | `<dsh_owner>:<dsh_group>` | `0600`/`0700` | **禁止读取（OS + `SafeReader` 双重拒绝）** | **禁止访问（`EACCES`）** |
| `/etc/dsh-inspector/collector_profile.yaml` | `root:dsh-collector`（macOS `root:_dsh_collector`） | `0640` | 只读 | **禁止访问（`EACCES`）** |
| `/etc/dsh-inspector/mcp_server.yaml` | `root:dsh-mcp`（macOS `root:_dsh_mcp`） | `0640` | 无须访问 | 只读 |
| `/etc/dsh-inspector/mcp_server.env`（仅含 `INSPECTOR_API_KEY`） | `root:dsh-mcp`（macOS `root:_dsh_mcp`） | `0440` | **禁止访问（`EACCES`）** | 只读 |
| `/var/lib/dsh-inspector/snapshots/` | `dsh-collector:dsh-snapshots` | `2750`（setgid） | 读写（原子写入与清理，新建文件自动归属 `dsh-snapshots`） | **只读遍历（`r-x`，无写/建锁权）** |
| `/var/lib/dsh-inspector/snapshots/{index.json,snap_*.json}` | `dsh-collector:dsh-snapshots` | `0440` | 原子替换 | **只读（`r--`）** |
| `/opt/dsh-inspector-mcp/` | `root:root`（macOS `root:wheel`） | `0755` | 只读执行 | 只读执行 |

### 环境变量隔离原则
- **Collector**：仅注入 `PATH`、`LC_ALL=C`、`PYTHONDONTWRITEBYTECODE=1`；不得注入 `INSPECTOR_API_KEY` 或任何 DSH/LLM API Key。
- **MCP Server**：仅通过独立 `0440` `mcp_server.env` 提供 `INSPECTOR_API_KEY`（长度 `>= 24` 字符，fail-closed）；`systemd` 使用 `UnsetEnvironment=` 显式清除 `DSH_*`/`OPENAI_*`/`DEEPSEEK_*`/`ANTHROPIC_*`/`PROMPT_MODE`；服务进程启动时 `scrub_server_environ()` 再次按白名单剥离。

---

## 2. 配置文件说明

- Collector：[collector_profile.example.yaml](../collector_profile.example.yaml)（`schema_version: "0.2.0"`, `config_kind: "collector_profile"`）
  - 必查项：`dsh_home_policy.access_mode: "structural_allowlist_only"`、`read_plugin_data_dirs: false`、`enable_log_digest_scan: false`、`forbid_dsh_home_content_reads: true`、`file_mode_octal: "0440"`。
  - 若使用 `launchd`/`systemd` 服务探测，在 `process_service_targets` 中将原始 Label 映射为无隐私标识的 `service_alias`。
- MCP Server：[mcp_server.example.yaml](../mcp_server.example.yaml)（`schema_version: "0.2.0"`, `config_kind: "mcp_server"`）
  - 默认 `mode: "snapshot"`、`allow_live_mode: false`、`reject_corrupted: true`、`auth.fail_closed: true`、`auth.min_key_length: 24`。
  - **切勿**在 `mode: "snapshot"` 下填入 `live_target_config_path`（Schema 直接拒绝）。
- 环境变量模板：[.env.example](../.env.example) → 部署至 `/etc/dsh-inspector/mcp_server.env`（`0440`）。
  - 生成强随机密钥：`python3 -c "import secrets; print(secrets.token_urlsafe(32))"`。

---

## 3. Linux `systemd` 分离部署模板

模板文件位于 [deploy/systemd/](../deploy/systemd/)：
- `dsh-inspector-collector.service`（`Type=oneshot`，`PrivateNetwork=yes`，`IPAddressDeny=any`，`ReadWritePaths=/var/lib/dsh-inspector/snapshots`）
- `dsh-inspector-collector.timer`（每 5 分钟触发一次，`RandomizedDelaySec=15s`，`Persistent=true`）
- `dsh-inspector-mcp.service`（`Type=simple`，**零 `ReadWritePaths`**，`ReadOnlyPaths=/var/lib/dsh-inspector/snapshots`，`InaccessiblePaths` 屏蔽 DSH 全部原始目录，且**不依赖** Collector 或 DSH 主进程运行）

部署步骤（替换全部 `<PLACEHOLDER>` 后执行）：
```bash
# 显式创建共享快照组与两个独立配置组（避免不同发行版 useradd 组默认行为差异）
sudo groupadd --system dsh-snapshots
sudo groupadd --system dsh-collector
sudo groupadd --system dsh-mcp
sudo useradd --system --no-create-home --shell /usr/sbin/nologin --gid dsh-collector --groups dsh-snapshots dsh-collector
sudo useradd --system --no-create-home --shell /usr/sbin/nologin --gid dsh-mcp --groups dsh-snapshots dsh-mcp

sudo install -d -m 2750 -o dsh-collector -g dsh-snapshots /var/lib/dsh-inspector/snapshots
sudo install -d -m 0755 -o root -g root /etc/dsh-inspector
sudo install -m 0640 -o root -g dsh-collector collector_profile.example.yaml /etc/dsh-inspector/collector_profile.yaml
sudo install -m 0640 -o root -g dsh-mcp mcp_server.example.yaml /etc/dsh-inspector/mcp_server.yaml
sudo install -m 0440 -o root -g dsh-mcp .env.example /etc/dsh-inspector/mcp_server.env
# 编辑以上配置文件填入真实路径与强随机 INSPECTOR_API_KEY

# 安装并校验 unit 文件
sudo cp deploy/systemd/dsh-inspector-* /etc/systemd/system/
# 编辑 unit 中的 <DSH_INSTALL_DIR> / <DSH_HOME_DIR> / <PROFILE_NAME> / <DSH_WORKSPACE_DIR>
# 注意：若真实 <DSH_HOME_DIR> 位于普通用户家目录下，dsh-inspector-collector.service 中
# ProtectHome=yes 可能会先于 ReadOnlyPaths 屏蔽家目录，请按宿主机 systemd 版本调整为
# ProtectHome=read-only 并在实机验证。
sudo systemd-analyze verify /etc/systemd/system/dsh-inspector-*
sudo systemctl daemon-reload

# 先手动跑一次采集，再启用定时器和 MCP Server
sudo systemctl start dsh-inspector-collector.service
sudo systemctl enable --now dsh-inspector-collector.timer
sudo systemctl enable --now dsh-inspector-mcp.service
```

---

## 4. macOS `launchd` 分离部署模板

模板文件位于 [deploy/launchd/](../deploy/launchd/)：
- `com.lunaria-atelier.dsh-inspector.collector.plist`（`_dsh_collector:_dsh_snapshots`，`Umask=23` 即 `027`，`StartInterval=300`）
- `com.lunaria-atelier.dsh-inspector.mcp.plist`（`_dsh_mcp:_dsh_snapshots`，`Umask=63` 即 `077`，通过 `0440` `--env-file` 注入 `INSPECTOR_API_KEY`，plist 本身不含任何密钥）

部署要点（需宿主机管理员按 macOS `dscl` / `dseditgroup` 显式创建 `_dsh_snapshots`、`_dsh_collector`、`_dsh_mcp` 三个组及对应低权限账号，将 `_dsh_collector` 同时加入 `_dsh_collector` 与 `_dsh_snapshots`，将 `_dsh_mcp` 同时加入 `_dsh_mcp` 与 `_dsh_snapshots`，详见 [Phase 3 实机验收清单](implementation/v0.2.0-phase3-traceability.md)）：
```bash
sudo install -d -m 2750 -o _dsh_collector -g _dsh_snapshots /var/lib/dsh-inspector/snapshots
sudo install -d -m 0755 -o root -g wheel /var/log/dsh-inspector /etc/dsh-inspector
sudo install -m 0640 -o root -g _dsh_collector collector_profile.example.yaml /etc/dsh-inspector/collector_profile.yaml
sudo install -m 0640 -o root -g _dsh_mcp mcp_server.example.yaml /etc/dsh-inspector/mcp_server.yaml
sudo install -m 0440 -o root -g _dsh_mcp .env.example /etc/dsh-inspector/mcp_server.env
sudo install -m 0644 -o root -g wheel deploy/launchd/com.lunaria-atelier.dsh-inspector.*.plist /Library/LaunchDaemons/
sudo plutil -lint /Library/LaunchDaemons/com.lunaria-atelier.dsh-inspector.*.plist

# 加载前实机核验 launchd 组初始化（确保各自可读对应 0640/0440 配置且不触发 EACCES）
sudo -u _dsh_collector id -Gn
sudo -u _dsh_mcp id -Gn

sudo launchctl bootstrap system /Library/LaunchDaemons/com.lunaria-atelier.dsh-inspector.collector.plist
sudo launchctl bootstrap system /Library/LaunchDaemons/com.lunaria-atelier.dsh-inspector.mcp.plist
```

> 请确认 `_dsh_mcp` **不在**拥有 DSH 原始目录的组中；`_dsh_snapshots` 组仅用于共享只读快照目录。

---

## 5. Kelivo Streamable HTTP 接入配置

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

> 若从远端/移动端连接，请保持服务绑定 `127.0.0.1`，并通过 TLS 反向代理或私有隧道转发 `/mcp`，勿将明文 HTTP 直接暴露至公网。远程接入前须先完成文首「v0.2.0 发布状态」列出的部署阶段安全检查（尤其多 UID 隔离）。

---

## 6. 故障排查与卸载回滚

### 常见错误码
- `ERR_SNAPSHOT_UNAVAILABLE`：尚无有效快照索引或全部历史快照暂时不可读；不会回退至 Live 模式。先执行 `dsh-inspector snapshot --config ... --json` 排查采集器。
- `ERR_SNAPSHOT_CORRUPTED`：索引或载荷校验失败（篡改/大小或 SHA-256 不匹配/Schema 或安全审计失败）；保持 fail-closed。
- `ERR_SNAPSHOT_SCHEMA_UNSUPPORTED`：遇到非 `0.2.0` 快照或索引版本；拒绝读取。
- `LegacyConfigMigrationError`（CLI 退出码 `1`）：使用了 v0.1.0 `--dsh-root`/`--profile` 参数或 `schema_version: "1.0"` 配置；请拆分为 v0.2.0 两个配置文件。
- `401 Unauthorized`：检查 `Authorization: Bearer <INSPECTOR_API_KEY>`（长度 `>= 24`）。

### 卸载与回滚（不触碰 DSH 原始目录）
- **Linux `systemd`**：`sudo systemctl disable --now dsh-inspector-mcp.service dsh-inspector-collector.timer dsh-inspector-collector.service && sudo rm -f /etc/systemd/system/dsh-inspector-* && sudo systemctl daemon-reload`
- **macOS `launchd`**：`sudo launchctl bootout system/com.lunaria-atelier.dsh-inspector.mcp && sudo launchctl bootout system/com.lunaria-atelier.dsh-inspector.collector && sudo rm -f /Library/LaunchDaemons/com.lunaria-atelier.dsh-inspector.*.plist`
- 按需保留或归档 `/var/lib/dsh-inspector/snapshots` 与 `/etc/dsh-inspector/`；**绝不要**修改或删除 DSH 原始目录。
