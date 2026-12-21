# Ruriko 领域评审检查清单与 Open Questions

本清单专用于 **Ruriko（`@Ruriko-dev`）** 对 `dsh-inspector-mcp` v0.2.0 Schema 提案进行 DSH 领域核对与实机架构验证。

> [!NOTE]
> 以下所有问题均基于仓库基线（`69dfc8d`）、Issue #1/#2 与公开仓库 `deepseek-ai/deepseek-harness` 的静态核对整理。**本提案未在真实 DSH 宿主机上执行任何验证，也不代替 Ruriko 作出任何领域结论。**

---

## 1. DSH 领域评审检查清单（9 个维度）

请在评审 Draft PR 时逐项勾选或批注：

### 1.1 实体与字段是否符合真实 DSH 架构
- [ ] `PackageRecord`、`BundleLayerRecord`、`CompositionLayerRecord`、`LoaderRowRecord`、`PluginInstanceStateRecord`、`PresetRecord` 六类对象是否准确对应真实 DSH 模型，有无混淆或遗漏？
- [ ] `PackageManifestSummary` 中的 `dsh.bundle.patch`（数组）、`dsh.bundle.platforms`、`exports`（`subpath_plugin`）、`engines.dsh`、`locale` `meta` 是否覆盖实际常见形态？

### 1.2 安装目录、`$DSH_HOME`、Profile 与 Workspace 关系是否准确
- [ ] 新增的 `$DSH_HOME` 层级（特别是全局 `$DSH_HOME/cordis.patch.yml` 优先级高于 Profile `cordis.patch.yml`）是否与你实机运行的版本一致？
- [ ] Desktop（`app.asar`）分发形态与 `npm_global` / `source_checkout` 是否存在额外目录差异需要纳入 `distribution_form` 或 `RootAlias`？
- [ ] `$DSH_PROFILE/compatibility.json` 与 `.plugin-manager/run.json` 在你的实机中是否存在，且字段假设是否准确？

### 1.3 Bundle、Loader Row、Plugin Instance、Preset 标识符语义是否正确
- [ ] 以 `canonical_row_path`（如 `preset-standard/compaction/tool-result-pruner`）区分嵌套 `raw_row_id` 的设计是否能无歧义覆盖真实层级？
- [ ] `static_instance_key`（`inst:<canonical_row_path>`）与运行态 `runtime_entry_id`（`PluginEntryId`）的映射是否合理？
- [ ] `get_plugin_summary(target)` 接受 `<pkg>`、`<pkg>#<subpath>`、`row:<canonical_row_path>` 是否足以解决同名包多实例查询？

### 1.4 Cordis Patch、Override 与顺序敏感行为是否表达充分
- [ ] `PatchOperationRecord`（`insert` / `insert_into_group` / `override` / `disable_toggle`）是否涵盖实机 `cordis.patch.yml` 的全部常用写法？
- [ ] `replaces_whole_config: true` + `dropped_config_keys_hint` 是否足以预警“覆盖 Preset 漏列 `plugins` 导致插件消失”的高频 boom？
- [ ] `root_cordis_yml_state: "non_empty_writeback"` 对 Loader 写回异常的建模是否准确？
- [ ] `JsExpressionRef` 仅保留 `expression_class`、`byte_length` 与 `sha256_prefix`（不存原文），是否影响日常排障？

### 1.5 静态可观测信息与 Runtime-only 信息是否正确区分
- [ ] 四维正交 `lifecycle`（`installed` / `configured` / `enabled` / `runtime_verified`）+ `runtime_application_state` 是否清晰准确？
- [ ] 对 `HMR applied` / `restart-required` / `overridden` / `failed` 在无运行时证据时统一标 `unknown` 是否符合预期？
- [ ] `static_exports.runtime_registrations_status: "runtime_only"` 是否准确反映工具/服务 Schema 仅运行时可得的边界？

### 1.6 Snapshot 是否足以支持主 Agent 离线时的外部架构分析
- [ ] 当主 Agent 离线时，通过这 7 个工具读取快照，是否已覆盖你列出的高频 boom（命名/顺序冲突、`engines.dsh` 不兼容、override 丢键、状态误判、解析路径错误）？
- [ ] `get_sanitized_config` 默认 `scope="summary"` 是否满足外部 Agent 首轮探索需求，有无遗漏高频字段？

### 1.7 Schema 是否存在不必要的抽象或缺失关键字段
- [ ] `components_status`、`composition_layers`、`loader_rows`、`plugin_instances` 等拆分是否过于冗余，或刚好便于分期演进与分页？
- [ ] `PresetToolPolicy` 中是否缺少 `isolate`、`intercept` 或其他关键作用域策略摘要？

### 1.8 v0.3.0 原生适配是否能够在不进行重大 Schema 重构的情况下落地
- [ ] `prompt_pipeline`（`deferred_v0_3`）、`schedules_and_heartbeats`（`deferred_v0_3`）、`adapter_support` 与 `runtime_entry_id` 预留字段是否足够支撑 v0.3.0 无痛升级？
- [ ] `check_new_plugin_candidate` 延至 v0.3.0 并独立解决候选目录信任边界的决策是否可接受？

### 1.9 是否存在潜在隐私或安全风险
- [ ] `locale_meta.{title, description}`、`preset.{name, description}`、`process_service_units` 与 `dropped_config_keys_hint` 是否在实机中可能包含私人信息或敏感业务词？
- [ ] `.plugin-manager/logs/**` 硬编码黑名单以外，真实 `$DSH_PROFILE` 或 `$DSH_HOME` 下是否还有其他需新增硬编码阻断的敏感目录/文件（例如凭据库、缓存、审批记录）？

---

## 2. Open Questions 台账（OQ-01..OQ-08）

| 问题 ID | 相关文件及字段 | 当前设计假设 | 需要 Ruriko 核实的具体事实 | 假设错误时的设计影响 | 是否阻塞 Schema Freeze |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`OQ-01`** | `common.schema.json#/$defs/RootAlias`, `architecture-snapshot.schema.json#/$defs/{EnvironmentSection,ActiveProfileInfo}` | 实机同时存在 `$DSH_INSTALL`、`$DSH_HOME`（含高优先级全局 `cordis.patch.yml`）、`$DSH_PROFILE`（含 `compatibility.json`、`.plugin-manager/run.json`）及 `$DSH_WORKSPACE`（symlink `linkedRoots`）；Desktop 版为 `app.asar` | 确认你实机当前 DSH 版本是否启用 `$DSH_HOME/cordis.patch.yml`、`compatibility.json` 与 `.plugin-manager/run.json`；是否存在多个并存 Profile 需要同一次快照观测（当前假设单 `active_profile`）；`app.asar` 场景下静态 Collector 是否有权限或需要读取内部包 | 若需单快照支持多 Profile，须将 `active_profile` 升级为 `profiles[]` 并为所有 Row/Instance/Preset 增加 `profile_name` 维度（结构性变更） | **是（Blocking）** |
| **`OQ-02`** | `common.schema.json#/$defs/JsExpressionRef`, `architecture-snapshot.schema.json#/$defs/LoaderRowRecord.disabled_directive` | 将 `!!js` 标量归类为 4 类枚举（`platform_check` / `context_check` / `path_helper` / `opaque`），并输出 `byte_length` 与 `sha256_prefix`（12 位 hex），**不输出原文** | 确认实际 `cordis.patch.yml` 中 `!!js` 除了 `process.platform`、`ctx.get(...)` 与路径拼接外还有哪些高频无害模式；确认 `sha256_prefix` 是否足以支撑 Diff 判断条件变化，或是否因短表达式可猜测需改为仅 `has_changed` 布尔 | 仅影响 `expression_class` 枚举增补或移除 `sha256_prefix` 字段，属小幅调整 | 否（Non-blocking） |
| **`OQ-03`** | `architecture-snapshot.schema.json#/$defs/PackageManifestSummary.{exports_map, bundle_patches, version_compatibility}` | 依据上游 `dsh-version.md` 与 `profile.ts`，`dsh.bundle.patch` 可为 `string` 或 `string[]`，且 `engines.dsh` 存在时覆盖 DSH `peerDependencies`；subpath plugin（如 `@org/pkg/tools`）不读自身 `package.json` | 核实你实机安装的三方/自研插件是否还存在非标准 `dsh` manifest 字段（如旧版扁平 `dsh["bundle.patch"]` 或特殊 `exports` 条件分支）；确认 subpath plugin 的 `package_name` 归属规则是否足够 | 若存在旧版扁平 manifest 或无 `package.json` 的本地目录插件，需扩充 `manifest_kind` 与 `PackageRecord` 解析回退字段 | **是（Blocking）** |
| **`OQ-04`** | `architecture-snapshot.schema.json#/$defs/PresetToolPolicy` | Issue #2 提及 `denyGlobalTools`，但上游 `deepseek-ai/deepseek-harness` 公开代码使用 `tools.restrict({ allow, deny })` 而未检索到字面键 `denyGlobalTools`；Schema 暂以 `denied_global_tools` / `allowed_global_tools` / `disabled_subcapabilities` 中立字段表达 | 请核实 `denyGlobalTools` 是来自哪个特定插件/版本（或社区 Preset 扩展）、其配置在 YAML 中的确切层级与字段名，以及是否还有除 `allow`/`deny` 外的工具屏蔽机制（如按正则/标签屏蔽或审批策略关联） | 若真实工具屏蔽存在层级优先级（global → preset → scoped）或通配规则，需调整 `PresetToolPolicy` 为有序规则数组而非扁平字符串数组 | **是（Blocking）** |
| **`OQ-05`** | `architecture-snapshot.schema.json#/$defs/RuntimeHealthSection.processes`, `profile-and-config.schema.json#/$defs/CollectorProfileConfig.collection_policy` | 假设实机进程可由 `launchd`/`systemd` 服务单元名或可信 PID 文件验证身份，无需扫描 `argv` | 核实你实机 DSH 进程是否写入可信 `.pid` 文件、或是否固定挂载在已知 `launchd` label / `systemd` unit 下；若两者均无，请说明允许的最小非 `argv` 识别方式 | 若无 PID 文件且无固定服务单元，v0.2.0 `processes.match_status` 在实机将长期为 `unverifiable`，需调整可观测预期 | 否（Non-blocking，影响实现期） |
| **`OQ-06`** | `architecture-snapshot.schema.json#/$defs/PromptPipelineSection` | 依据上游 `packages/core/system-prompt/src/index.ts`，将 Prompt 管道建模为具名 `sections`、`contexts`、`variables` 及 `system_prompt_service_config`（`includeHarnessIdentity`/`includeRuntimeContext`/`toolOrder`），并支持 `is_complete_override` | 核实实机中是否仍存在独立模板文件（如 Markdown 角色卡）或插件在 `cordis.patch.yml` 中直接内联多段 prompt 文本（如 `persona.prefix`）；确认 `sections` 是否需额外区分 `replacement`/`retirement` 生命周期或作用域覆盖链（`global` vs `preset` vs `agent`） | 若需表达同 Section 名在多层作用域下的阴影覆盖（shadowing），需把 `sections` 的标识模型改为包含 `scope_level` 与 `shadowed_by` | **是（Blocking）** |
| **`OQ-07`** | `architecture-snapshot.schema.json#/$defs/RuntimeHealthSection.schedules_and_heartbeats` | 假设 `dsh-proactive` 或类似调度插件的持久化状态文件可抽象为 `{job_id, kind, enabled, last_run_at, last_status}`（延至 v0.3.0 实现 Adapter） | 提供虚构/脱敏后的 schedule JSON 字段骨架（不含消息/任务正文），以便在 v0.3.0 Adapter 开发前确认枚举 `kind`/`last_status` 是否需要扩充（如 `paused`、`backoff`） | 仅影响 v0.3.0 阶段增量枚举补充 | 否（Non-blocking / v0.3.0） |
| **`OQ-08`** | `mcp-tools.schema.json`、`schema-design.md` 决策 D-2 | 将 `check_new_plugin_candidate` 延至 v0.3.0，以维护“默认 Snapshot 模式下 MCP Server 无权访问宿主机/工作区任意路径”的安全隔离 | 确认 v0.3.0 阶段你更偏好哪种低风险形态：(A) 通过本地 CLI `dsh-inspector preflight --candidate <dir>` 生成预检结果并写入快照供 Agent 读取；还是 (B) MCP Tool 仅接收纯文本精简虚拟 manifest/patch 片段在内存做静态冲突推演（不读磁盘）？ | 不影响 v0.2.0 Schema Freeze；决定 v0.3.0 新工具契约与信任边界 | 否（Non-blocking / v0.3.0） |

---

## 3. Schema Freeze 判定标准

满足以下条件后，由项目负责人宣布进入 **Schema Freeze** 并启动 v0.2.0 Implementation PR：

1. 所有 **Blocking** Open Questions（`OQ-01`、`OQ-03`、`OQ-04`、`OQ-06`）均由 Ruriko 或维护者给出明确核实结论并完成对应 Schema 修订。
2. 对 `security-boundaries.md` 中的 Tier 1/2/3 数据分类与四层责任划分无异议，且确认无新增需硬编码阻断的敏感 DSH 文件/目录。
3. `uv run python docs/proposals/v0.2.0/scripts/validate_proposal.py` 在最终冻结版本上全部通过。
