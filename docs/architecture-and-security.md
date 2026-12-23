# 架构设计与安全规范

本文档说明 `dsh-inspector-mcp` v0.2.0 的 **Snapshot-first** 模块分层、读写职责隔离、可靠性收敛机制、`OutputGuard`、7 个只读 MCP 工具契约及 OS 级权限边界。

> 详细冻结契约见 [docs/proposals/v0.2.0/](proposals/v0.2.0/)。

---

## 1. Snapshot-first 分层与信任边界

```mermaid
flowchart LR
    DSH["DSH 3-Tier + $DSH_HOME\n(高敏感原始目录)"] -->|"最小只读权限"| SR["SafeReader + CordisSafeYamlLoader\n(O_NOFOLLOW/TOCTOU/结构白名单/禁 !!js)"]
    SR --> COL["native_collector.py\n(离线 CLI / 无网络 / 无 LLM)"]
    COL --> OG1["OutputGuard\n(发布前 Schema + 深度安全审计)"]
    OG1 -->|"原子 rename + fsync + 0440"| STORE["SnapshotStore\nindex.json + snap_*.json"]
    STORE -->|"只读挂载 / 零写锁"| RDR["SnapshotReader\n(纯只读 / 4 态验证 / R-A 降级)"]
    RDR --> SRV["GuardedFastMCP Server\n(低权限 UID / 127.0.0.1 / Bearer Auth)"]
    SRV --> OG2["OutputGuard\n(响应前预算控制 + 游标校验 + Fail-Closed)"]
    OG2 -->|"Streamable HTTP <= max_chars"| CLIENT["外部架构分析 Agent\n(如 Kelivo)"]
```

### 关键模块职责
- **契约层 (`src/dsh_inspector/contracts/`)**：由冻结 Draft 2020-12 Schema 对应的 Pydantic v2 严格模型（`extra="forbid"`、`strict=True`）构成，并由 `schema_export --check` 保证 3-way 等价。
- **配置与环境隔离层 (`src/dsh_inspector/config.py`)**：
  - 物理拆分 `CollectorProfileConfig`（仅离线采集侧读取）与 `McpServerConfig`（仅服务侧读取）；拒绝 v0.1.0 单文件配置并提示迁移（不修改原文件）。
  - `resolve_server_api_key` 强制 `INSPECTOR_API_KEY` 非空且长度 `>= 24`。
  - `scrub_server_environ` 在 `dsh-inspector serve` 启动时按 `SERVER_ALLOWED_ENV_KEYS` 白名单清除全部 DSH/LLM 凭据环境变量、`PROMPT_MODE` 以及已加载至内存的 `INSPECTOR_API_KEY`。
- **受控采集层 (`safe_reader.py` / `cordis_yaml.py` / `allowlist.py` / `process_probe.py` / `native_collector.py`)**：
  - POSIX 使用 `dir_fd` + `O_NOFOLLOW` + `O_NONBLOCK` + `fstat` 校验常规文件；Windows 逐段 `lstat` reparse-point 校验与句柄最终路径复检；阻断保留设备名与 Checklist `1.9` 黑名单。
  - `$DSH_HOME` 默认拒绝结构白名单（仅允许 `profiles/<name>/{package.json,pnpm-workspace.yaml,pnpm-lock.yaml,cordis.yml,cordis.patch.yml}`）。
  - 非执行 `CordisSafeYamlLoader` 将 `!!js` 转为 6 类 `JsExpressionRef`（`raw_exposed: false`）并立即丢弃原文。
  - 进程探测严禁输出 `argv`/`command_hint`/环境变量，仅映射本地配置的 `launchd`/`systemd` 安全别名或可信 PID 文件。
- **快照读写隔离层 (`src/dsh_inspector/snapshot_store.py`)**：
  - **`SnapshotReader`（纯只读消费侧）**：MCP Server 仅依赖此类；绝不执行 `mkdir`、`chmod`、`os.open(O_CREAT|O_RDWR)`、`.snapshot_store.lock` 创建、索引修改、隔离或删除。
  - **`SnapshotStore`（写入/修复/清理管理侧）**：仅由离线 `dsh-inspector snapshot` CLI 调用，封装原子替换（Windows 下对瞬时 `WinError 5/32` 有界重试）、`fsync`、`0440` 权限、恢复备份保护（`.recover_*`）、非重入有界超时文件锁及有界保留裁剪。
- **查询与 Diff 层 (`snapshot_diff.py` / `snapshot_queries.py`)**：
  - `compute_snapshot_diff` 仅输出元数据差异与安全键名（`SafeConfigKey`），绝不输出配置值差异。
  - 7 个查询投影全部强制游标与 `(snapshot_id, tool, scope)` 三元绑定（`list_snapshots` 绑定 `("store_index", "list_snapshots", "snapshots")`）。
- **服务与鉴权层 (`src/dsh_inspector/server.py`)**：
  - `GuardedFastMCP` 仅注册冻结的 7 个只读工具（`readOnlyHint=True`、`additionalProperties: false` 自包含 `inputSchema`）。
  - 严格拦截额外参数（如 `mode="live"`）、类型不匹配与未注册工具，绝不回显原始攻击输入或 Pydantic `input_value`。
  - 默认 `mode="snapshot"` 绝不加载 `CollectorProfileConfig`、绝不调用 Collector、绝不隐式回退至 Live 模式。`mode="live"` 仅允许本地操作者显式配置 `allow_live_mode: true` + 回环监听（`127.0.0.1` / `::1`）+ `live_target_config_path`，且使用有界内存态缓存（零写盘）。

---

## 2. 可靠性与故障恢复机制（PR-2 遗留收敛）

1. **四态校验与 `R-A` LKG 降级选择**：
   - 快照载荷校验区分 `verified_intact`、`unreadable`（如 `EACCES`/`EPERM`/`EIO`/共享冲突，绝不仅凭 `errno` 判定为损坏）、`confirmed_corrupt`（缺失/非常规/大小或 SHA-256 不匹配/JSON/Schema/安全审计失败）与 `unsupported_schema`。
   - 管理侧 `SnapshotStore.record_failed_attempt` 保留 `unreadable` 条目在 `history` 中供后续恢复，同时将 `latest_valid_snapshot_id` 提升为最新的 `verified_intact` 条目；无任何已验证完好快照时置 `latest_valid_snapshot_id=None`（`failed_no_valid_snapshot`）。
   - 只读侧 `SnapshotReader.load_snapshot(None)` 绝不修改 `index.json`：当 `latest_valid_snapshot_id` 为 `unreadable` 时安全回退至较旧的 `verified_intact` 快照并标记 `stale_due_to_failed_refresh` + `WARN_SNAPSHOT_STALE_REFRESH_FAILED`；权限恢复后自动优先加载较新的 `verified_intact` 条目；显式 `snapshot_id` 请求绝不静默替换为其他快照；全部不可读时 fail-closed 返回 `ERR_SNAPSHOT_UNAVAILABLE`。
2. **`N-C` 双重故障备份保护**：
   - 同一 `snapshot_id` 重试覆盖前，优先以 `.recover_bak_<id>_<pid>_<hex>.json` 硬链接（或原子副本）备份旧载荷，免疫 `.tmp_*` 清理。
   - 若索引写入失败且旧载荷恢复亦失败，备份文件保留为 `.recover_<id>.json`（绝不删除），并在后续 `persist_snapshot`、`record_failed_attempt` 或 `cleanup_unreferenced_snapshots`（`recover_pending_backups()`）中通过 SHA-256 与契约校验后自动恢复；无有效索引时保持 fail-safe 不删备份。
3. **`N-F` 锁层次与防死锁约束**：
   - **读路径（`SnapshotReader` / MCP Server）绝不获取写锁**。
   - 写锁仅由 `SnapshotStore` 内部持有，采用线程本地集合拦截同线程重入（立即抛 `SnapshotStoreLockError`），并在 POSIX 使用 `fcntl.flock(LOCK_EX | LOCK_NB)`、Windows 使用 `msvcrt.locking(LK_NBLCK)` 配合有界超时（`SnapshotStoreLockTimeoutError`）。`cli.py` 捕获锁错误后绝不再次重入失败记录写锁。
4. **`N-D` 完整性不降级性能优化**：
   - 每次检查仍读取磁盘字节并执行完整 `byte_size` 与 `SHA-256` 校验；仅对 `need_model=False` 且本实例内曾通过完整 Pydantic + 安全审计的 `(sha256, byte_size)` 缓存（上限 256 条）跳过重复反序列化；冷路径直接对已解析 JSON dict 执行 `audit_payload_safety(parsed)` 避免冗余 `model_dump` 遍历。

---

## 3. 统一响应包络与 `OutputGuard`

所有 7 个工具（含成功、错误、分页、截断）统一返回紧凑 JSON `ResponseEnvelopeBase`：

- `envelope_version: "0.2.0"`、`tool`、`ok`、`snapshot`、`pagination`、`truncation`、`warnings`、`error`、`data`。
- 永久移除 v0.1.0 `_truncated_json_preview`；超预算时按整项列表边界丢弃末尾条目并重算 `next_cursor` 与 `serialized_chars`。
- 即使最小元数据也无法装入 `max_chars` 时 fail-closed 返回 `ERR_RESPONSE_BUDGET_EXCEEDED`。
- `OutputGuard` 深度审计拒绝宿主机绝对路径、凭据模式、高熵未标记密钥、原始异常堆栈、原始 `!!js` 标签、进程 `argv`/`command_hint`/`environ`、非默认拒绝未知插件字段以及伪造游标载荷。

---

## 4. OS 级隔离与已知未验证边界

- **模板隔离策略**：详见 [部署指南](deployment-and-kelivo.md) 与 `deploy/launchd/`、`deploy/systemd/`。
- **发布状态（v0.2.0，2026-12-23）**：软件版本已通过实机集成验收并正式发布。应用层安全边界（`SafeReader`、非执行 YAML 解析、`OutputGuard`、Bearer 鉴权、环境剥离、LKG 降级恢复）及真实 DSH 布局实采已在真实宿主机验证通过。
- **移交部署阶段、尚未在真实宿主机验证的边界**（不阻塞软件发布；生产环境远程接入前必须完成）：
  - 原生 macOS `launchd` `LaunchDaemons` 与 Linux `systemd` 的实托管与调度（plist / unit 语法已由自动化测试覆盖）。
  - 真实多 UID（`_dsh_collector` / `dsh-collector` vs `_dsh_mcp` / `dsh-mcp`）`EACCES` 隔离运行（WSL2 已验证非 root `0o550`/`0o440`、FIFO、symlink、TOCTOU、`flock` 与 `systemd-analyze` 模板语法；POSIX 专属用例已在实机 `pytest` 通过）。
  - 宿主机卸载与回滚演练。
  - 真实 DSH 主进程停止场景的字面测试。
- **已知限制（v0.3.0 Backlog，本版本未实现）**：安全黑名单对官方 shipped package 的误伤（`WARN_BUNDLE_SKIPPED`）、Group 嵌套 Loader Row 的 Override 静态匹配假阳性（`WARN_UNMATCHED_PATCH_TARGET`）、默认拒绝警告（`WARN_UNKNOWN_PLUGIN_DEFAULT_DENY`）的上下文预算与噪音治理。详见 [Phase 3 追溯文档](implementation/v0.2.0-phase3-traceability.md)。
