# 兼容性与迁移方案（Compatibility & Migration）

本文档说明 v0.2.0 提案与 v0.1.0 基线之间的兼容性、每项 Breaking Change 的理由、用户与客户端迁移路径、旧快照策略、建议的 v0.2.0 实现 PR 拆分，以及面向 v0.3.0 原生能力的演进路线。

---

## 1. v0.1.0 → v0.2.0 兼容性总览

> **设计原则**：并非所有历史接口都必须盲目向后兼容。凡是存在安全泄漏风险、运行态误导风险或上下文爆破风险的 v0.1.0 行为，在 v0.2.0 中予以显式破坏性修正，并给出清晰理由与迁移路径。

| 变更项 | 兼容性 | 理由 | 迁移方式 |
| :--- | :--- | :--- | :--- |
| **统一响应包络**（`collected_at`/`truncated`/`warnings`/`data` → `envelope_version`/`tool`/`ok`/`snapshot`/`pagination`/`truncation`/`warnings`/`error`/`data`） | **Breaking Change** | P0-4 统一 Output Guard、P1 快照新鲜度语义、P2 分页与消除 `_truncated_json_preview` 切片漏洞均需要强类型包络 | 更新外部客户端解析逻辑；优先读取 `ok`、`snapshot.freshness`、`pagination.next_cursor` 与 `error.code` |
| **`get_sanitized_config` 默认 `scope`**（`"all"` → `"summary"`）且配置体改为默认拒绝 `WhitelistedConfigBlock` | **Breaking Change** | 避免 P2 默认大范围查询爆破上下文，落实 P0-1 递归字段级白名单与未知插件默认拒绝 | 需要全量视图时显式传 `scope="all"` 并按 `next_cursor` 翻页；`"core"` 暂时保留为兼容别名并触发 `WARN_DEPRECATED_SCOPE_ALIAS` |
| **`get_runtime_health` 输入输出**（移除 `lines` 原文日志与 `command_hint`，改为 `min_level`/`limit` + `error_groups` + `ProcessRecord`） | **Breaking Change** | P0-3 禁止输出进程 `argv`，P0-5 默认禁止输出原始日志行 | 改用 `min_level`（`INFO`/`WARN`/`ERROR`/`CRITICAL`）与 `limit`（`1..50`）读取聚合错误类别与可信 PID 元数据 |
| **`get_plugin_summary` 参数与 README**（`plugin_name` → `target`；`readme_excerpt` 默认 `redacted_by_policy`） | **Breaking Change** | 原生 DSH 支持 scoped 包名（`@scope/pkg`）、子路径插件（`#subpath`）及按行号（`row:<path>`）检索多实例；P0-5 要求默认关闭自由文本 | 将原 `plugin_name` 替换为包名或 `row:<canonical_row_path>`；如需 README 摘要须由本地操作者修改 Collector `diagnostics_policy` |
| **`PROMPT_MODE` 环境变量热切换** → Collector 静态 `diagnostics_policy.allow_prompt_summaries` | **Breaking Change** | Snapshot-first 模式下 MCP Server 不得在运行时切换采集或脱敏策略，消除热切换与快照不可重现的冲突 | 在 `CollectorProfileConfig.diagnostics_policy` 中显式配置（默认 `false`） |
| **配置文件未知字段策略**（`extra="ignore"` → `additionalProperties: false` / `extra="forbid"`） | **Breaking Change** | 防止运维人员拼错安全键名（如 `extra_blacklists`）被静默忽略而产生安全盲区 | 校验并移除所有未声明字段；未来非安全扩展统一放入 `x_` 前缀的 `x_extensions` |
| **新增工具** `list_snapshots`、`compare_snapshots` | **Additive** | 支持快照历史检索、陈旧状态诊断与元数据级架构 Diff | 客户端按需调用，不破坏现有 5 个工具名 |
| **CLI** 新增离线 `dsh-inspector snapshot`；保留 `discover` / `dryrun` / `serve` | **Additive / Evolved** | 拆分 Collector 与 Server 运行边界；`serve` 默认切换为 `snapshot` 模式 | 部署模板拆分为定时 Collector 任务 + 低权限常驻 MCP Server |

---

## 2. 配置迁移映射（v0.1.0 → v0.2.0）

v0.1.0 使用单一 `.env` + `dsh_profile.yaml`（`schema_version: "1.0"`）；v0.2.0 拆分为 **`CollectorProfileConfig`** 与 **`McpServerConfig`**（均为 `schema_version: "0.2.0"`）：

| v0.1.0 配置项 | v0.2.0 归属与字段 | 迁移说明 |
| :--- | :--- | :--- |
| `DSH_ROOT` | `CollectorProfileConfig.target.{dsh_install_path, profile_dir_path}` | 真实 DSH 下需拆分为安装目录、`$DSH_HOME` 与具体 Profile 目录；遗留布局可设 `layout_kind: "legacy_v1_compat"` |
| `DSH_DATA_DIR` | `CollectorProfileConfig.target.{dsh_home_path, workspace_paths}` | 独立工作区挂载的 `@local/*` 填入 `workspace_paths[]` |
| `extra_blacklist` | `CollectorProfileConfig.target.extra_blacklist` | 语义不变：仅追加，不可弱化硬编码黑名单 |
| `PROMPT_MODE=metadata` | `CollectorProfileConfig.diagnostics_policy.allow_prompt_summaries: false` | 默认关闭自由文本摘要 |
| `INSPECTOR_HOST` / `INSPECTOR_PORT` | `McpServerConfig.{host, port}` | Live 模式强制限定 `127.0.0.1` 或 `::1` |
| `INSPECTOR_API_KEY` | `McpServerConfig.auth`（环境变量 `INSPECTOR_API_KEY`） | 保持 fail-closed，新增 `min_key_length: 24` |
| `INSPECTOR_MAX_RESPONSE_CHARS` | `McpServerConfig.snapshot_reader.max_response_chars` | 默认 `12000`，范围 `500..24000` |
| *(新增)* | `CollectorProfileConfig.target.dsh_home_policy` | Revision 2 新增：`$DSH_HOME` 默认拒绝结构白名单（仅允许 Profile 5 类结构文件，`read_plugin_data_dirs: false`） |
| *(新增)* | `CollectorProfileConfig.collection_policy.{enable_log_digest_scan, process_service_targets}` | 日志摘要扫描默认 `false`；本地映射 `launchd`/`systemd` Label 至安全别名（不暴露 `<owner>`） |
| *(新增)* | `CollectorProfileConfig.diagnostics_policy.forbid_dsh_home_content_reads` | 强制 `true`，禁止读取 `$DSH_HOME` 下的角色卡、日程、情绪引擎等插件数据正文 |
| *(新增)* | `CollectorProfileConfig.snapshot_store` | 指定 `output_dir`、`ttl_seconds`、`max_snapshots`、`max_age_days`、`file_mode_octal`（默认 `0440`） |
| *(新增)* | `McpServerConfig.{mode, allow_live_mode}` | 默认 `mode: "snapshot"`, `allow_live_mode: false`；禁止放入 `live_target_config_path` |
| *(废弃)* | `plugins.manifest_files` 中的 `plugin.yaml`/`pyproject.toml`、`hook_patterns` | 原生 `dsh_native_v2` 布局以 `package.json` + `cordis.patch.yml` 为准；仅 `legacy_v1_compat` 模式按需保留兼容 |

> **自动迁移建议（留待实现期）**：v0.2.0 实现 CLI 可提供只读校验与引导提示（检测到 `schema_version: "1.0"` 时拒绝直接启动并输出迁移提示，**不自动覆盖**用户原有配置文件）。

---

## 3. 快照版本升级与旧快照读取策略

遵循 SemVer 契约（`ArchitectureSnapshot.schema_version`）：

| 快照版本关系 | 读取策略 | 行为说明 |
| :--- | :--- | :--- |
| `0.2.0` ↔ 同主次版本（`0.2.x`） | **允许向后兼容读取** | `0.2.x` 仅允许新增可选字段（默认值语义明确）或新增枚举处理文档；`index.json` 校验 `sha256` 完整 |
| `0.1.x` 或无 `schema_version` | **拒绝读取（Fail-Closed）** | v0.1.0 不存在快照文件；若遇到伪造/遗留 JSON，返回 `ERR_SNAPSHOT_SCHEMA_UNSUPPORTED` |
| `>= 0.3.0` 或未来不兼容主版本 | **拒绝读取（Fail-Closed）** | 旧版 Server 不得静默忽略未知主版本结构，返回 `ERR_SNAPSHOT_SCHEMA_UNSUPPORTED` |
| 损坏 / 哈希不匹配 / 未通过 Schema | **拒绝读取（Fail-Closed）** | 返回 `ERR_SNAPSHOT_CORRUPTED`，不得回退为“空架构” |
| 跨版本 Diff（如 `0.2.0` vs `0.2.1`） | **允许** | 仅比较共同支持的元数据字段，并在警告中标记差异（如实现期需要） |

---

## 4. 向 v0.3.0 原生适配的零破坏演进路径

本提案刻意将以下字段固定在 `0.2.0` Schema 中，确保 v0.3.0 可以**只升级采集器与 Adapter，不破坏快照主结构**：

1. **`prompt_pipeline`**：从 `availability: "uncollected" (deferred_v0_3)` 切换为 `present`，填充 `sections`、`contexts`、`variables`（来自 ESM JS AST，不含代码正文）。
2. **`runtime_health.schedules_and_heartbeats`**：从 `uncollected (deferred_v0_3)` 切换为 `present`，对接 `dsh-proactive` 结构化调度状态。
3. **`packages[].adapter_support` & `whitelisted_config`**：将高频插件从 `unknown_default_deny` 升级为 `native_adapter` + `adapter_allowlist`（按 `version_range` 匹配）。
4. **`plugin_instances[].{runtime_entry_id, runtime_application_state}`**：未来若本地操作者显式启用只读 Cordis Inspect 桥接（`collection_mode: "static_plus_cordis_inspect"`），即可直接填充 `runtime_evidence_present: true` 与真实 `runtime_verified`，无需修改顶层 Schema。
5. **多 Profile 演进（`OQ-01`）**：v0.2.0 维持单 `active_profile`，未来若需单快照覆盖多 Profile，可在次主版本中以 `profiles[]` 作为超集扩展并保持既有字段可读。
6. **新插件安全预检（`check_new_plugin_candidate`）**：在 v0.3.0 设计独立的候选包信任边界（如通过 CLI 预采集候选快照而非 MCP Server 读盘），并复用现有 `PackageManifestSummary`、`PatchOperationRecord` 与 `SnapshotDiff`。

---

## 5. 建议的后续 v0.2.0 实现 PR 拆分

待 `@Ruriko-dev` 复核 Revision 2 并由项目负责人正式批准 Schema Freeze 后，建议按以下 **3 个隔离的 Implementation PR** 推进：

| PR | 范围 | 关键交付与门禁 |
| :--- | :--- | :--- |
| **PR-1：契约与守卫基座** | `src/dsh_inspector/contracts/`、`output_guard.py`、`config.py` 拆分 | 按冻结 Schema 实现 Pydantic v2 模型（自动导出 JSON Schema 并与冻结基线 CI diff）、`OutputGuard`、整项游标分页、移除 `_truncated_json_preview`、全量单元测试 |
| **PR-2：P0 加固、原生静态采集器与夹具** | `safe_reader.py`（TOCTOU/配额/`O_NOFOLLOW`/`$DSH_HOME` 结构白名单/禁 `.plugin-manager/**` 与 `*.bak-*`）、非执行 `!!js` YAML 解析、Collector CLI `snapshot`、`tests/fixtures/mock_dsh_v2/` | 落实 P0-1..P0-6 与 LKG 原子 `SnapshotStore`；夹具覆盖 canary、`!!js`（含 `builtin_module_accessor`）、`dsh.client`、Preset strip/shadow、整块覆盖丢键、`cordis.patch.yml.bak-*` 与 `$DSH_HOME` 隐私诱饵回归测试 |
| **PR-3：Snapshot-first MCP Server 与部署模板** | `server.py` 切换为默认只读快照模式、7 工具注册（含 `list_snapshots`/`compare_snapshots`）、`launchd`/`systemd` 分离部署模板与文档更新 | 通过 OS 权限隔离测试（低权限 Server 账号读取 DSH 原始目录必须返回 `EACCES`）、Streamable HTTP 端到端联调与本地实机验收 |
