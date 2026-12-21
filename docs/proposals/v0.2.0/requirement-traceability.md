# 需求追溯矩阵（Requirement Traceability Matrix）

本文档将 Issue #1、Issue #2 及上游 `deepseek-ai/deepseek-harness` 公开代码核对出的每一项需求，逐项映射到 v0.2.0 设计变更、Schema 字段、目标实现版本与评审状态。

状态图例：
- `Pending Review`：设计已完成，待领域/维护者评审
- `Blocked on OQ-xx`：设计已提出假设，需 Ruriko 回复指定 Open Question 后方可 Schema Freeze
- `Deferred → v0.3.0`：数据结构已按需预留，分析器或工具实现延后至 v0.3.0
- `Out of Scope`：明确不在本项目职责范围内

---

## 1. Issue #1 追溯矩阵（安全加固、快照隔离、原生适配、上下文治理、演进）

| Req ID | 来源 | v0.1.0 状态 | v0.2.0 设计变更 | 涉及 Schema / 字段 | 计划实现版本 | 评审状态 | 验收条件 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `I1-P0-1` | #1 P0-1 递归字段级白名单 | 未完成（插件配置走 `sanitize_data`，核心仅顶层键） | 改为默认拒绝的 `WhitelistedConfigBlock` + 递归 `AllowedConfigValue` + `SafeConfigKey` + 未知插件 `default_deny` | `common.schema.json#/$defs/{SafeConfigKey,AllowedConfigValue,WhitelistedConfigBlock}`, `profile-and-config.schema.json#/$defs/CollectorProfileConfig.config_allowlists` | `v0.2.0` | `Pending Review` | 未登记插件配置不输出任何业务键；嵌套键及敏感名动态键被 Schema 与 Output Guard 双重拒绝 |
| `I1-P0-2` | #1 P0-2 修复 metadata 源码泄漏 | 未完成（JS fallback 输出 `line.strip()[:80]`） | 禁止源码片段及原始 `!!js`；引入 `JsExpressionRef`；默认 `prompt_mode_effective="metadata"` 且 `summary_excerpt=null` | `common.schema.json#/$defs/{JsExpressionRef,SafeScalarString}`, `architecture-snapshot.schema.json#/$defs/PromptPipelineSection` | `v0.2.0` | `Pending Review` | `metadata` 模式下响应不含任何模板正文、内联参数或 `!!js` 原文 |
| `I1-P0-3` | #1 P0-3 移除进程启动参数 | 未完成（输出 `command_hint` 截取完整命令） | `ProcessRecord` 仅允许 `pid`/`process_name`/`service_unit`/`uptime_seconds`/`rss_mb`/`identity_confidence`，严禁 `argv`/`command_hint`；区分 `verified_running`/`not_matched`/`unverifiable` | `architecture-snapshot.schema.json#/$defs/{ProcessRecord,RuntimeHealthSection.processes}` | `v0.2.0` | `Pending Review` | 最终输出不含任何命令行参数或环境变量；`neg-02` 被 Schema 拒绝 |
| `I1-P0-4` | #1 P0-4 统一 Output Guard | 未完成（直接序列化 Collector dict + 原始异常字符串） | 统一 `ResponseEnvelopeBase` + 闭合 `ErrorCode`/`WarningCode` + `SafeSummaryText` + fail-closed | `response-envelope.schema.json`, `common.schema.json#/$defs/{ErrorCode,WarningCode,SafeSummaryText,SafeDiagnostic}` | `v0.2.0` | `Pending Review` | 所有工具（含错误与截断路径）均经 Output Guard 校验；`neg-03` 被拒绝 |
| `I1-P0-5` | #1 P0-5 限制自由文本 | 未完成（README 默认 3,000 字符；日志返回原文行） | `diagnostics_policy` 默认全部关闭自由文本；`log_digest.raw_logs_exposed: false` 仅聚合错误类别；`readme_excerpt` 默认 `redacted_by_policy` | `profile-and-config.schema.json#/$defs/CollectorProfileConfig.diagnostics_policy`, `architecture-snapshot.schema.json#/$defs/RuntimeHealthSection.log_digest`, `mcp-tools.schema.json#/$defs/GetPluginSummaryData` | `v0.2.0` | `Pending Review` | 默认配置下不返回 README 正文、日志原文或 Prompt 摘录；远程参数无法开启 |
| `I1-P0-6` | #1 P0-6 安全回归测试 | 部分（仅基础正则 canary，缺嵌套/异常/最终序列回归） | 设计期提供 `examples/negative/neg-01..05`（7 份）与离线校验脚本；实现期结合 `mock_dsh_v2` 构造全链路回归 | `examples/negative/*`, `scripts/validate_proposal.py` | `v0.2.0` | `Pending Review` | 全部负面样例在 Schema/静态审计下 100% 被拦截；实现期新增低熵/动态键/最终 JSON 回归测试 |
| `I1-P1-SNAP` | #1 P1 Snapshot Isolation | 未实现（Server 每次调用直读 DSH） | 新增离线 Collector → 原子 `SnapshotStoreIndex` + `snap_*.json`（`0440`）→ 低权限 MCP Server 架构；保留 LKG 与陈旧语义 | `architecture-snapshot.schema.json#/$defs/{ArchitectureSnapshot,SnapshotHeader,SnapshotStoreIndex,RefreshAttemptRecord}`, `response-envelope.schema.json#/$defs/SnapshotEnvelopeMeta`, `profile-and-config.schema.json#/$defs/McpServerConfig` | `v0.2.0` | `Pending Review` | 默认 `snapshot` 模式下 MCP Server 在 OS 层无法读取 DSH 目录；刷新失败保留 LKG 并标 `stale_due_to_failed_refresh` |
| `I1-P1-SR` | #1 P1 SafeReader 与子进程加固 | 部分（缺 TOCTOU、扫描配额、Git 禁用开关） | 配置增加 `max_files_scanned`/`max_scan_depth`/`max_total_bytes`/`max_duration_seconds` 与 `enable_git_probe=false`；明确 TOCTOU、`O_NOFOLLOW` 与特殊文件检查为实现要求 | `profile-and-config.schema.json#/$defs/CollectorProfileConfig.collection_policy` | `v0.2.0` | `Pending Review` | 实现期通过软链接竞争、超大目录、FIFO/设备文件及 OS ACL `EACCES` 测试（见 [security-boundaries.md](security-boundaries.md)） |
| `I1-P1-NAT` | #1 P1 DSH Native Architecture | 未实现（通用 Python 假设） | 数据模型全面支持 npm scoped package、多实例、版本约束、Bundle/Patch 覆盖来源、npm vs Cordis 依赖与四维状态机 | `architecture-snapshot.schema.json#/$defs/{PackageRecord,BundleLayerRecord,CompositionLayerRecord,LoaderRowRecord,PluginInstanceStateRecord,DependenciesSection}` | Schema: `v0.2.0`；深度分析器: `v0.3.0` | `Blocked on OQ-01, OQ-03, OQ-04` | 静态推断不冒充运行态；`neg-04b` 被拒绝 |
| `I1-P2-BUD` | #1 P2 Context Budget | 未完成（存在 `_truncated_json_preview` 切片漏洞） | 废弃切片预览；引入整项游标分页、紧凑 `scope="summary"` 默认值、`truncation.serialized_chars <= max_chars` 后验校验与跨工具 `snapshot_id` 锁定 | `response-envelope.schema.json#/$defs/{PaginationMeta,TruncationMeta}`, `mcp-tools.schema.json` | `v0.2.0` | `Pending Review` | 含引号/反斜杠/Unicode/长警告时最终序列化仍 `<= max_chars` 且为合法 JSON |
| `I1-P2-DIFF` | #1 P2 Architecture Evolution | 未实现 | 新增 `list_snapshots` 与 `compare_snapshots` 及仅元数据 `SnapshotDiff`（不含配置值 Diff） | `snapshot-diff.schema.json`, `mcp-tools.schema.json#/$defs/{ListSnapshots*,CompareSnapshots*}` | `v0.2.0` | `Pending Review` | 能识别版本、`engines.dsh`、Bundle 顺序、Row 启停/覆盖层、Preset 策略及服务依赖变化且无敏感值 |
| `I1-P2-HANDOFF` | #1 P2 面向 Coding Agent 的架构交接摘要 | 未实现 | 由 `get_dsh_topology` + `compare_snapshots` 提供结构化素材；独立报告生成器延后 | 复用现有 7 工具输出 | `Deferred → v0.3.0` | `Pending Review` | v0.3.0 可在不改 Snapshot Schema 的前提下派生交接摘要 |
| `I1-NG` | #1 非目标（非运维控制台） | 符合 | 禁止写操作、安装插件、重启、主 Agent 调度及通用读写/Shell 工具 | 全量 `mcp-tools.schema.json`（闭集合 7 工具） | `Out of Scope` | `Pending Review` | MCP 工具清单严格限定为只读观测集合 |

---

## 2. Issue #2 追溯矩阵（Ruriko 用户故事、真实布局与 Cordis 语义）

| Req ID | 来源 | v0.1.0 状态 | v0.2.0 设计变更 | 涉及 Schema / 字段 | 计划实现版本 | 评审状态 | 验收条件 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `I2-A1` | #2 A1 三层目录体系（+ Git 低价值） | 未实现（假设单一 `DSH_ROOT` + Git） | 建模 `$DSH_INSTALL` / `$DSH_HOME` / `$DSH_PROFILE` / `$DSH_WORKSPACE` 四别名；`enable_git_probe` 默认 `false` | `common.schema.json#/$defs/RootAlias`, `architecture-snapshot.schema.json#/$defs/EnvironmentSection` | `v0.2.0` | `Blocked on OQ-01` | 不暴露宿主机绝对路径；准确表达安装目录、Profile、Home 全局层与 Workspace 链接关系 |
| `I2-A2` | #2 A2 `package.json` manifest、`dsh.bundle.patch`、`exports`、`engines.dsh`、`locale` | 未实现（优先 `plugin.yaml`/`plugin.py`） | `PackageManifestSummary` 原生建模 `package_json`、`bundle_patches[]`、`exports_map`（含 `subpath_plugin`）、`engines_dsh`、`version_compatibility`、`locale_meta` | `architecture-snapshot.schema.json#/$defs/PackageManifestSummary` | Schema: `v0.2.0`；完整静态解析: `v0.2.0`/`v0.3.0` | `Blocked on OQ-03` | 支持 subpath plugin（如 `@org/pkg/tools`）与 `dsh.bundle.patch` 数组形式 |
| `I2-A3` | #2 A3 Loader patch 方言、`insert`、`!!js`、整块替换 `override`、3 类 ID | 未实现 | 完整建模 `PatchOperationRecord`（`replaces_whole_config` + `dropped_config_keys_hint`）、`JsExpressionRef` 与 `canonical_row_path`/`raw_row_id` | `architecture-snapshot.schema.json#/$defs/{CompositionLayerRecord,PatchOperationRecord,LoaderRowRecord}` | `v0.2.0` | `Blocked on OQ-02` | 能区分 Package / Bundle / Loader Row / Instance / Preset 且告警整块覆盖丢键 |
| `I2-A4` | #2 A4 状态机（静态 vs 运行态） | 未实现（仅 `enabled: bool \| None`） | 四维正交 `lifecycle` + `effective_stage` + `runtime_application_state`；无运行态证据时强制 `unknown` | `architecture-snapshot.schema.json#/$defs/PluginInstanceStateRecord` | 静态部分: `v0.2.0`；运行态桥接: `v0.3.0` | `Pending Review` | `runtime_evidence_present=false` 时禁止标为 `runtime_verified="true"` 或 `"applied"` |
| `I2-A5` | #2 A5 Preset 语义、scoped plugins、工具屏蔽 | 未实现 | 新增 `PresetRecord` 与 `PresetToolPolicy`（`denied_global_tools`、`allowed_global_tools`、`include_sources`、`tool_order`、`disabled_subcapabilities`） | `architecture-snapshot.schema.json#/$defs/{PresetRecord,PresetToolPolicy}` | Schema: `v0.2.0`；深度解析: `v0.3.0` | `Blocked on OQ-04` | 完整表达 `preset-<id>`、order、scoped rows 及工具限制策略（待核实精确配置键） |
| `I2-A6` | #2 A6 `ctx.systemPrompt` section/context 注入 | 未实现（扫描 Python Hook hints） | 替换模型为 `PromptPipelineSection`（`sections`/`contexts`/`variables`/`system_prompt_service_config`）；JS AST 提取延至 v0.3.0 | `architecture-snapshot.schema.json#/$defs/PromptPipelineSection` | Schema: `v0.2.0`；JS AST 扫描: `Deferred → v0.3.0` | `Blocked on OQ-06` | `metadata` 模式下无正文泄漏；未实现前标记 `uncollected_reason: "deferred_v0_3"` |
| `I2-A7` | #2 A7 `launchd`/`systemd` node 进程、对齐 `--dump-config`、`runtime-only` | 部分（进程靠关键字；无 dump-config 对齐） | `process_service_units` + `pid_file_globs`；`CompositionLayerRecord` 对齐 `--dump-config` 分层；`static_exports.runtime_registrations_status: "runtime_only"` | `architecture-snapshot.schema.json#/$defs/{ProcessRecord,CompositionLayerRecord,PackageManifestSummary.static_exports}` | `v0.2.0`（`dsh-proactive` schedule 延至 `v0.3.0`） | `Blocked on OQ-05, OQ-07` | 无需执行 `dsh` 命令；可与 `--dump-config` 输出逐层交叉核对 |
| `I2-B` | #2 Part B 现有 5 工具适配评估 | v0.1.0 通用结构 | 逐一重构 5 工具输入输出契约并保留高语义职责 | `mcp-tools.schema.json` | `v0.2.0` | `Pending Review` | 见 [schema-design.md](schema-design.md) §5.5 与 [compatibility.md](compatibility.md) |
| `I2-C1` | #2 Part C P1 原生结构并入 v0.2.0 | 未实现 | 已并入 v0.2.0 Snapshot Schema | `architecture-snapshot.schema.json` | `v0.2.0` | `Pending Review` | v0.3.0 实现原生分析器无需迁移 Snapshot Schema 主版本 |
| `I2-C2` | #2 Part C P1.5 新插件安全预检 | 未实现 | 延至 v0.3.0（需先设计候选目录信任边界，避免打破 MCP Server 无权读工作区的隔离原则） | 复用 `PackageManifestSummary` + `PatchOperationRecord` + `SnapshotDiff` | `Deferred → v0.3.0` | `Blocked on OQ-08` | v0.3.0 明确选择“离线预采集候选快照”或“纯内存虚拟 manifest 校验” |
| `I2-C3` | #2 Part C P2 preset 依赖契约查询 | 未实现 | 可直接由 `get_sanitized_config(scope="preset:<id>")` 与 `get_prompt_pipeline(preset_id="<id>")` 支撑 | `mcp-tools.schema.json` | `v0.2.0`（基础）/ `v0.3.0`（深度） | `Pending Review` | 无需新增额外专用工具即可查询指定 Preset 的 scoped plugins 与工具策略 |
| `I2-C4` | #2 Part C P2 Diff 叠加 `engines.dsh` 与版本变化 | 未实现 | `SnapshotDiff.version_diff` 显式包含 `dsh_version_from`/`to` 与 `newly_incompatible[]` | `snapshot-diff.schema.json#/$defs/SnapshotDiff.version_diff` | `v0.2.0` | `Pending Review` | `examples/06-snapshot-diff-response.json` 通过校验 |
| `I2-D` | #2 Part D `mock_dsh_v2` 脱敏夹具建议 | 未实现（当前仅 `mock_dsh`） | 计划在 v0.2.0 实现 PR 中新增 `tests/fixtures/mock_dsh_v2/`（虚构数据，含 `!!js`、`override`、`.plugin-manager/`、`@local` link） | 不属于本设计 PR 变更范围（见 [compatibility.md](compatibility.md) §5） | `v0.2.0`（实现 PR） | `Pending Review` | 覆盖 canary、`!!js`、整块覆盖丢键、黑名单绕过回归 |

---

## 3. 上游公开源码交叉核对发现（UP-1..UP-5）

| ID | 上游核对来源（`deepseek-ai/deepseek-harness`） | 关键事实 | Schema 反映 |
| :--- | :--- | :--- | :--- |
| `UP-1` | `apps/cli/src/profile-boot.ts` & `dump-config.ts` | 存在第 3 个补丁覆盖层 `$DSH_HOME/cordis.patch.yml`，其优先级**高于** `$DSH_PROFILE/cordis.patch.yml`；`prepareProfile` 会重写 `cordis.yml` 为 `[]` | 新增 `RootAlias: "$DSH_HOME"`、`layer_kind: "home_patch"`、`root_cordis_yml_state` |
| `UP-2` | `packages/boot/app-boot/src/profile.ts` & `dsh-version.md` | `dsh.bundle.patch` 可为 `string` 或 `string[]`；存在 `dsh.bundle.platforms`；`engines.dsh` 存在时覆盖 DSH `peerDependencies`；`linkedRoots` 表示指向外部的 symlink | `bundle_patches: string[]`、`supported_platforms`、`version_compatibility`、`workspaces[].linked_packages` |
| `UP-3` | `packages/boot/app-boot/src/profile-compatibility.ts` | 存在 `$DSH_PROFILE/compatibility.json`（`0600`），记录精确 `pkg@ver -> [dshVersion]` 兼容豁免 | `ActiveProfileInfo.compatibility_exemptions[]` 与 `WARN_VERSION_EXEMPTION_ACTIVE` |
| `UP-4` | `packages/boot/plugin-manager/src/operations.ts` & `types.ts` | `$DSH_PROFILE/.plugin-manager/run.json` 存运行状态；`.plugin-manager/logs/pnpm.log`（`0600`）含执行命令输出与 argv | `plugin_manager_state.pnpm_logs_policy: "hardcoded_blacklisted"` + `SafeRelativePosixPath` 硬编码阻断 `.plugin-manager/logs` |
| `UP-5` | `packages/core/tools/src/index.ts` | 公开代码中确认 `tools.restrict`（`CompiledToolRestriction { allow, deny }`），未检索到字面键 `denyGlobalTools` | 保留通用字段 `denied_global_tools` / `allowed_global_tools` 并将精确来源列入 `OQ-04` 供 Ruriko 核实 |

---

## 4. 已识别的需求冲突、歧义与裁决记录

| 冲突 ID | 冲突 / 歧义描述 | 涉及来源 | 裁决方案与理由 |
| :--- | :--- | :--- | :--- |
| `C-1` | Issue #1 建议 `0.1.1 安全 → 0.2.0 快照 → 0.3.0 原生`，但仓库目前无 `0.1.1` 发布且 Issue #2 强烈建议 v0.2.0 快照 Schema 提前纳入原生模型 | #1 路线图 vs #2 Part C | **合并基线**：v0.2.0 设计一次性冻结 P0 安全 + P1 快照 + DSH 原生数据结构；深度分析器仍延至 v0.3.0 |
| `C-2` | Issue #1 P1 提及 `dsh-inspector` 应保留 Git 元数据探测，Issue #2 A1 指出真实 DSH npm 安装并非 Git 仓库 | #1 P1 vs #2 A1 | **默认关闭、按需可选**：`enable_git_probe` 默认 `false`；`InstallationInfo.git_metadata` 允许 `null`，仅对 `source_checkout` 形态按需开启 |
| `C-3` | Issue #1 P0-5 要求默认关闭自由文本（README/日志/Prompt 摘录），但 v0.1.0 `get_runtime_health(lines=50)` 与 `PROMPT_MODE=summary` 默认允许输出文本 | #1 P0-5 vs v0.1.0 契约 | **P0 安全优先**：默认关闭一切自由文本，改为 `error_groups` 聚合计数与 `metadata` 模式；`summary` 须由本地操作者在 Collector 配置中显式开启 |
| `C-4` | Issue #2 建议 `get_plugin_summary` 扩展或新增第 6 工具 `check_new_plugin_candidate`，但 Issue #1 P1 要求 MCP Server 无权访问 DSH/工作区原始文件 | #2 Part C vs #1 P1 隔离 | **延至 v0.3.0（OQ-08）**：v0.2.0 仅新增读取快照的 `list_snapshots` 与 `compare_snapshots`（共 7 工具），不打破隔离边界 |
| `C-5` | v0.1.0 `dsh_profile.yaml` 使用 `PROMPT_MODE` 环境变量支持运行时热切换，与 Snapshot-first 离线采集语义冲突 | v0.1.0 `config.py` vs #1 P1 | **迁移至 Collector 静态配置**：`diagnostics_policy.allow_prompt_summaries` 仅控制采集期行为；MCP Server 不得在运行时绕过快照策略切换模式 |
| `C-6` | Issue #2 A5 提及 `denyGlobalTools` 屏蔽清单，但公开源码 `packages/core/tools/src/index.ts` 使用 `tools.restrict({ allow, deny })` | #2 A5 vs `UP-5` | **抽象表达 + Open Question**：Schema 采用语义中立的 `denied_global_tools` / `allowed_global_tools` 与 `disabled_subcapabilities`，不假设单一私有插件键名，待 `OQ-04` 核实 |
