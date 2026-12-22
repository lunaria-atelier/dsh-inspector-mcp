# Ruriko 领域评审检查清单与 Open Questions

本清单专用于 **Ruriko（`@Ruriko-dev`）** 对 `dsh-inspector-mcp` v0.2.0 Schema 提案进行 DSH 领域核对与实机架构验证。

> [!NOTE]
> **Revision 2 状态更新**：`@Ruriko-dev` 已于 PR #3（`issuecomment-7931934106`）基于 DSH `0.2.2-rc.5`（`npm_global`）完成全部 4 项 Blocking OQ 及 3 项 Non-blocking OQ 的实机核实，并提供 `1.9` 隐私清单。本修订版已逐项完成 Schema 与样例调整，**当前等待项目负责人最终确认 Schema Freeze（本提案不自行宣布 Freeze 通过）**。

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

## 2. Open Questions 台账（OQ-01..OQ-08 — Revision 2 核实结果）

| 问题 ID | 相关文件及字段 | 原设计假设 / 待核实项 | Ruriko 实机核实结论（`0.2.2-rc.5`, `npm_global`） | Rev 2 已执行的修订 | 当前状态 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`OQ-01`** | `common.schema.json#/$defs/{RootAlias,EvidenceRef}`, `architecture-snapshot.schema.json#/$defs/{ActiveProfileInfo,CompositionLayerRecord}` | 假设存在 `$DSH_HOME/cordis.patch.yml`、`compatibility.json`、`.plugin-manager/run.json`；单 `active_profile` | **部分不成立**：三文件在实机均**不存在**（`.plugin-manager/` 下仅 `logs/`）；单 Profile 成立（未来可演进 `profiles[]`）；`app.asar` 留枚举 | 移除 `home_patch`、`has_home_patch`、`compatibility_exemptions`、`run.json` 及 `WARN_VERSION_EXEMPTION_ACTIVE`；新增 `plugin_manager_dir.{present, logs_policy}` 与 `$DSH_HOME` 结构白名单 | **已核实并修订（原 Blocking 已解除）** |
| **`OQ-02`** | `common.schema.json#/$defs/JsExpressionRef` | 4 类 `expression_class` + `sha256_prefix`（无原文） | 实机高频含 `process.getBuiltinModule(...)`、`os.homedir()` 拼接与 `ctx.get('profileContext')`；`sha256_prefix` 保留即可 | `expression_class` 增补 `builtin_module_accessor` 与 `homedir_path_helper`；保留 `sha256_prefix` | **已核实并修订（Non-blocking）** |
| **`OQ-03`** | `architecture-snapshot.schema.json#/$defs/PackageManifestSummary`, `DependenciesSection` | 核实 `dsh.bundle.patch`、subpath plugin 及非标准 manifest 字段 | 标准形态成立（`bundle.patch` 全为字符串，subpath exports 实锤）；**缺失 `dsh.client`** | 新增 `PackageManifestSummary.client_extension`、`cordis_service_edges[].plane`（`host`/`client`）与 `source: "manifest_client_inject"` | **已核实并修订（原 Blocking 已解除）** |
| **`OQ-04`** | `architecture-snapshot.schema.json#/$defs/PresetToolPolicy`, `common.schema.json#/$defs/ToolPatternIdentifier` | 核实 `denyGlobalTools` 来源与工具屏蔽机制 | 澄清 `denyGlobalTools` 属自研插件配置键而非 DSH 核心机制；实机为**挂载层 / `ctx.tools.restrict` / shadow 三层** | 扩充 `mounted_tool_rows`、`evidence_source`、`restriction_enforcement`、`shadowed_tools` 与 `ToolPatternIdentifier` | **已核实并修订（原 Blocking 已解除）** |
| **`OQ-05`** | `architecture-snapshot.schema.json#/$defs/ProcessRecord`, `profile-and-config.schema.json` | 核实进程是否具备 `.pid` 或固定服务单元 | 实机由 **launchd 常驻管理**（无 `.pid` 文件），支持 `launchd` Label + `launchctl` 探测 | `ProcessRecord` 支持 `launchd_label_verified`；新增 `process_service_targets` 本地映射安全别名（不泄漏 `<owner>`） | **已核实并修订（Non-blocking）** |
| **`OQ-06`** | `architecture-snapshot.schema.json#/$defs/PromptPipelineSection` | 核实独立模板文件、内联文本与作用域覆盖链 | `$DSH_HOME` 存在角色卡/日程隐私正文（不可读红线）；`config.prefix` 存在；存在 Preset 作用域 strip/shadow | 新增 `scope_level`（强绑 `preset_id`）、`data_origin`、`stripped_by`、`shadowed_by` 及 `dsh_home_private_unreadable` 全 `null` 不变量 | **已核实并修订（原 Blocking 已解除）** |
| **`OQ-07`** | `architecture-snapshot.schema.json#/$defs/RuntimeHealthSection.schedules_and_heartbeats` | 提供 `dsh-proactive` 脱敏骨架（v0.3.0） | 实测 `alarms.json`/`config.json`/`state.json`/`runs.jsonl`；活动告警状态为 `scheduled`/`overdue`/`in-flight`/`completed`；`prompt`/`defaultPrompt` 属隐私 | 扩充 `scheduler_config_summary` 与 4 态枚举，强制 `prompt_payload_policy: "redacted_by_policy"`；`runs.jsonl` 扩展名硬编码阻断 | **已核实并修订（Non-blocking / v0.3.0）** |
| **`OQ-08`** | `mcp-tools.schema.json`, `schema-design.md` 决策 D-2 | v0.3.0 `check_new_plugin_candidate` 信任边界选型（A: CLI 预采集 / B: 纯内存虚拟校验） | 本轮评审未涉及 | 保持延至 v0.3.0 阶段定夺，不阻塞 v0.2.0 Schema Freeze | **Pending v0.3.0（Non-blocking）** |

### 2.1 Checklist 1.9 隐私清单合入摘要

- `$DSH_HOME` 升级为**默认拒绝结构白名单**（仅允许 `profiles/<name>/{package.json,pnpm-workspace.yaml,pnpm-lock.yaml,cordis.yml,cordis.patch.yml}`）。
- `SafeRelativePosixPath` 新增阻断：`.plugin-manager/**`、`*cookie*`、`asr.json`、`.anonymous-user-id`、`wake-schedule.json`、`attachments/`、`cache/`、`personas/`、`character_cards/`、`characters/`、`*.bak-*`、`*.orig`/`*.old`/`*.tmp`/`*~`、`*.log`、`*.jsonl`。
- 新增负面回归样例 `neg-06`（隐私与备份路径）与 `neg-07`（`$DSH_HOME` Prompt 正文泄漏与 `scope_level` 不一致）。
- `CollectorProfileConfig.collection_policy.enable_log_digest_scan` 默认设为 `false`；`diagnostics_policy.forbid_dsh_home_content_reads` 强制 `const: true`。

---

## 3. Schema Freeze 判定状态

1. 全部 4 项 Blocking Open Questions（`OQ-01`、`OQ-03`、`OQ-04`、`OQ-06`）已由 `@Ruriko-dev` 给出实机结论并完成 Revision 2 修订。
2. Checklist `1.9` 隐私清单已并入 Schema、配置与负面测试样例。
3. 待项目负责人与 `@Ruriko-dev` 复核 Revision 2 的 diff 与 `validate_proposal.py` 校验结果后，正式决定 **Schema Freeze** 并转入 v0.2.0 Implementation PR。
