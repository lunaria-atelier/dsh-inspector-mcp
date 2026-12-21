# v0.2.0 架构与 Schema 设计文档

本文档定义 `dsh-inspector-mcp` v0.2.0 的安全快照契约、DSH 原生架构数据模型、MCP 工具接口契约、配置边界拆分以及关键设计取舍。

> **设计阶段声明**：当前仓库基线为 `v0.1.0`（`69dfc8d`）。以下全部内容均为待评审契约，不代表已在 `src/dsh_inspector/` 中实现。

---

## 1. 基线现状评估（v0.1.0）

### 1.1 值得保留的设计

- 独立的只读 MCP 服务定位、Streamable HTTP（`stateless_http=True`）及纯 ASGI `BearerAuthMiddleware`（常量时间校验 + 未配 Key 拒启）。
- `SafeReader` 统一 IO 入口与硬编码不可覆盖黑名单思想。
- `discover` / `dryrun` / `serve` 命令行分层与基于虚构夹具的零泄漏测试习惯。
- 高语义只读工具形态，零通用文件读写与 Shell 执行工具。

### 1.2 待解决的结构性缺口（结合 Issue #1、#2 与源码审查）

| 维度 | v0.1.0 现状（源码实证） | 风险 / 问题 |
| :--- | :--- | :--- |
| 配置白名单 | `collectors/configs.py` 对插件配置直接调用 `sanitize_data(raw)`；核心配置仅顶层过滤 `whitelist_keys`，嵌套值仍走黑名单式脱敏 | 未知插件配置、嵌套秘密及动态键名可绕过字段白名单（P0-1） |
| 源码与自由文本 | `collectors/prompt_pipeline.py::_scan_js_ts_hooks` 回退输出 `line.strip()[:80]`；`plugin_summary.py` 默认返回最多 3,000 字符 README；`runtime_health.py` 默认返回日志正文 | 可能泄漏内联参数、凭据、业务文本及非预期自由文本（P0-2、P0-5） |
| 进程参数 | `collectors/runtime_health.py::_probe_processes` 读取完整 `command` 截断后作为 `command_hint` 输出，且依赖 `dsh` 关键字匹配 | 启动参数易携带凭据；实机由 `launchd`/`systemd` 启动的 `node` 进程无法可靠识别（P0-3、Issue #2 A7） |
| 输出守卫 | `server.py` 直接序列化 Collector 返回值；`response.py::build_envelope` 超限后对 JSON 字符串切片放入 `_truncated_json_preview` | 缺少统一 Schema/安全后验校验；二次转义或超长 `warnings` 可能导致最终长度越界或返回残缺 JSON（P0-4、P2-Budget） |
| 权限隔离 | `server.py::_build_runtime_context` 在每次工具调用时直接构造 `SafeReader` 读取 DSH 原始目录 | 应用层只读不等同于 OS 权限隔离（P1-Snapshot） |
| DSH 布局模型 | `dsh_profile.example.yaml` 与 `mock_dsh` 采用通用 Python 假设（`plugin.yaml`/`plugin.py`/`core/prompts/*.py`/`.git` 状态） | 与真实 npm/Node/Cordis 三层布局、`package.json`、`cordis.patch.yml`、`!!js`、Preset 及 `ctx.systemPrompt` 不符（Issue #2 A1–A6） |
| 配置校验 | `profile.py` 全部 Pydantic 模型均使用 `extra="ignore"` | 拼错的字段（如 `extra_blacklists`）会被静默忽略 |

---

## 2. 设计目标、非目标与版本边界

### 2.1 v0.2.0 设计目标

1. **一次冻结安全 + 原生兼容契约**：合并纳入 Issue #1 P0 安全加固约束、P1 Snapshot-first 隔离模型、P2 上下文预算与基础 Diff，以及 Issue #2 提出的 DSH 原生三层+`$DSH_HOME` 数据模型，确保 v0.3.0 落地原生采集器时**无需破坏性迁移快照 Schema**。
2. **明确区分“静态可观测”与“仅运行时可验证”**：严禁将静态解析推断描述为已验证的运行时事实。
3. **诚实表达缺失与失败**：建立 7 态可用性枚举与组件级状态语义，禁止将采集失败伪装为空结果。
4. **物理拆分采集与服务边界**：Collector 离线写原子安全快照，低权限 MCP Server 默认仅读取快照。

### 2.2 明确非目标（Out of Scope）

- 不执行任何修改 DSH 配置、安装/卸载/启停插件、重启进程、管理会话/记忆或触发主 Agent 推理的动作。
- 不新增通用文件读取、目录遍历、Shell 执行或任意配置写入工具。
- 不执行未知插件代码，不对 Cordis YAML 中的 `!!js` 标签做任何求值（禁止 `eval`/`node`/unsafe YAML loader）。
- 不以模型提示词、Agent 自律或正则 Sanitizer 作为唯一安全隔离边界。

### 2.3 延后至 v0.3.0 实现的能力（Schema 预留、当前不实现）

| 能力 | v0.2.0 Schema 预留方式 | v0.3.0 实现内容 |
| :--- | :--- | :--- |
| 版本感知插件专用 Adapter 注册执行 | `WhitelistedConfigBlock.{policy_mode, adapter_id}` + `PackageRecord.adapter_support` | 为核心/高频插件编写白名单 Adapter，替换未知插件 `default_deny` |
| ESM JS AST `ctx.systemPrompt` / `tools.restrict` 静态提取 | `PromptPipelineSection.{sections, contexts, variables}` + `PresetToolPolicy`（无数据时标 `uncollected` / `deferred_v0_3`） | 静态解析 JS/TS AST（不执行代码）提取具名 section、context、variable 及限制清单 |
| `dsh-proactive` 调度文件适配器 | `RuntimeHealthSection.schedules_and_heartbeats`（`uncollected_reason: "deferred_v0_3"`） | 对接真实 schedule JSON 结构，剔除消息载荷 |
| 新插件安装安全预检（`check_new_plugin_candidate`） | 复用 `PackageManifestSummary`、`PatchOperationRecord` 与 `SnapshotDiff` 结构 | 评估候选 Bundle 冲突、`engines.dsh` 与顺序影响（见取舍 D-2） |
| 宿主 Cordis Inspect 只读桥接 | `collection_mode: "static_plus_cordis_inspect"`、`runtime_entry_id`、`runtime_application_state` | 可选本地显式授权对接宿主只读 Inspect 获取真实运行态 |

---

## 3. 实体关系与身份命名空间

真实 DSH（经上游 `deepseek-ai/deepseek-harness` 公开代码交叉核对）包含 **3 个核心目录层级 + `$DSH_HOME` 共享层**，以及 **5 类容易混淆、必须独立建模的实体命名空间**：

```mermaid
erDiagram
    INSTALLATION ||--o{ BUNDLE_LAYER : "ships (install-first)"
    HOME ||--o{ PROFILE : "hosts profiles/*"
    HOME ||--o| COMPOSITION_LAYER : "global cordis.patch.yml (outranks profile)"
    PROFILE ||--o{ BUNDLE_LAYER : "selects ordered dsh.profile.bundles"
    PROFILE ||--o{ WORKSPACE : "links @local/* via node_modules"
    PROFILE ||--o{ COMPOSITION_LAYER : "root cordis.yml + profile cordis.patch.yml"
    BUNDLE_LAYER ||--o| NPM_PACKAGE : "manifest package.json"
    BUNDLE_LAYER ||--o{ COMPOSITION_LAYER : "dsh.bundle.patch (string | string[])"
    COMPOSITION_LAYER ||--o{ PATCH_OPERATION : "insert / insert_into_group / override"
    PATCH_OPERATION }o--o| LOADER_ROW : "targets canonical_row_path"
    NPM_PACKAGE ||--o{ LOADER_ROW : "referenced by module_specifier (+subpath)"
    LOADER_ROW ||--o| PLUGIN_INSTANCE : "instantiates"
    LOADER_ROW ||--o| PRESET : "declares @deepseek-ai/dsh-agent-preset"
    PRESET ||--o{ LOADER_ROW : "contains scoped plugins[]"
    NPM_PACKAGE ||--o{ NPM_DEPENDENCY_EDGE : "dependencies / peer / optional"
    LOADER_ROW ||--o{ CORDIS_SERVICE_EDGE : "inject / provides / isolates"
```

### 3.1 逻辑根别名（严禁在快照或响应中输出宿主机绝对路径）

| 别名 | 含义 | 上游 DSH 对应物 |
| :--- | :--- | :--- |
| `$DSH_INSTALL` | DSH 安装根目录（`npm_global` / `source_checkout` / `desktop_asar`） | `INSTALL_ANCHOR` 所在包目录及 shipped bundles |
| `$DSH_HOME` | Harness 用户主目录 | 持有 `profiles/` 与全局高优先级 `$DSH_HOME/cordis.patch.yml` |
| `$DSH_PROFILE` | 当前 Profile 目录 | `$DSH_HOME/profiles/<name>/`（`package.json`、`cordis.yml`、`cordis.patch.yml`、`compatibility.json`、`.plugin-manager/`、`node_modules/`） |
| `$DSH_WORKSPACE` | 外部插件工作区 | 以 symlink/link 挂入 `$DSH_PROFILE/node_modules/@local/*` 的真实目录（`linkedRoots`） |
| `$OS_PROC` | OS 进程/服务单元观测源 | `launchd` / `systemd` 服务标识或可信 PID 文件（非任意命令行） |

> **关键发现（上游核对）**：`$DSH_HOME/cordis.patch.yml` 的应用优先级**高于** `$DSH_PROFILE/cordis.patch.yml`（顺序为：`bundles` → `profile cordis.patch.yml` → `home cordis.patch.yml` → `--patch` CLI overlays）。`CompositionLayerRecord.layer_kind` 已完整覆盖上述 5 类层。

### 3.2 五类实体命名空间消歧

| 实体 | 主键字段 | 示例 | 区分必要性 |
| :--- | :--- | :--- | :--- |
| **npm Package** | `package_key`（`<name>@<ver>#<origin>`） | `@deepseek-ai/dsh-tool-subagent@0.2.2-rc.1#shipped` | 区分同一包名在 shipped / profile_installed / local_linked 下的不同副本 |
| **Bundle Layer** | `bundle_name` + `order_index` | `@local/fictional-review-preset`（顺序 3） | 仅声明 `dsh.bundle.patch` 且入选 `dsh.profile.bundles` 的包才是 Bundle；顺序决定覆盖结果 |
| **Loader Row** | `canonical_row_path`（保留 `raw_row_id`） | `preset-standard/compaction/tool-result-pruner` | 根级 row id 唯一，但嵌套在 `cordis:group` 或 Preset `config.plugins` 内的 `raw_row_id`（如 `persona`）会在多个 Preset 间重复 |
| **Plugin Instance** | `static_instance_key` vs `runtime_entry_id` | `inst:preset-standard/tool-subagent` 与 `inst:preset-standard/tool-subagent-fork` | 同一个 npm 包可被多个 Loader Row 同时挂载；`runtime_entry_id` 仅在真实运行态存在 |
| **Preset** | `preset_id`（约定 `loader_row_id = preset-<id>`） | `standard` / `review-fictional` | `@deepseek-ai/dsh-agent-preset` 声明的会话级组合单位，拥有独立 `order`、scoped `plugins` 与工具限制策略 |

---

## 4. 数据流与 Snapshot-first 架构

```mermaid
flowchart LR
    DSH["DSH 3-Tier + $DSH_HOME\n(只读输入源)"] --> SR["SafeReader + Non-exec YAML\n(路径隔离/黑名单/TOCTOU/!!js 拦截)"]
    SR --> COL["dsh-inspector-collector\n(离线运行 / 无网络 / 无 LLM)"]
    COL --> ADP["Allowlist / Adapter 投影\n(默认拒绝未知插件字段)"]
    ADP --> OG1["Output Guard (写入前)\nSchema 校验 + 泄漏复检"]
    OG1 -->|"原子 rename (0440)"| STORE["Snapshot Store\nindex.json + snap_*.json"]
    STORE -->|"低权限只读挂载"| SRV["dsh-inspector-mcp Server\n(独立低权限 OS 身份 / 127.0.0.1)"]
    SRV --> OG2["Output Guard (响应前)\n预算裁剪 + Schema + Fail-Closed"]
    OG2 -->|"Bearer Auth + Streamable HTTP"| AGENT["外部架构分析 Agent\n(如 Kelivo)"]
```

---

## 5. 核心 Schema 语义详解

### 5.1 Snapshot 生命周期、部分/完全失败与 LKG 语义

1. **7 态可用性枚举（`AvailabilityStatus`）**：
   - `present`：已采集且含有效数据。
   - `empty`：已成功采集，但目标确实为空（例如无 `skipped_bundles`、日志无 WARN 以上记录）。
   - `unknown`：已尝试读取但无法通过静态/受控观测确定真值（例如静态模式下的 `runtime_verified`）。
   - `unsupported`：当前布局、平台或版本不支持该项采集（例如 `static_only` 模式下的进程观测）。
   - `uncollected`：策略关闭、延后至 v0.3.0 或不适用，必须配合 `uncollected_reason` 使用（`deferred_v0_3` / `disabled_in_profile` / `policy_restricted` / `not_applicable_to_layout`）。
   - `collection_failed`：尝试采集但失败，**必须**伴随至少一条 `SafeDiagnostic` 错误。
   - `redacted_by_policy`：源数据存在，但依安全策略拒绝公开（如默认关闭的 `readme_excerpt` 或默认拒绝的未知插件配置）。

2. **组件失败诚实性不变量（Schema `allOf`/`if-then` 强制约束）**：
   - `status == "failed"` ⇒ 必须 `availability == "collection_failed"` 且 `errors` 非空（`minItems >= 1`）。
   - `status == "succeeded"` ⇒ 禁止 `availability == "collection_failed"`。
   - `status == "uncollected"` ⇒ 必须 `availability == "uncollected"` 且填写 `uncollected_reason`。

3. **部分失败 vs 完全失败状态机**：

```mermaid
stateDiagram-v2
    [*] --> Collecting
    Collecting --> FullSaved : 全部必选组件成功 (completeness=full)
    Collecting --> PartialSaved : 核心结构成功且至少 1 组件失败 (completeness=partial)
    Collecting --> TotalFailed : 核心结构失败或 Output Guard 拒绝
    FullSaved --> IndexUpdated : 原子写入 snap_*.json + 更新 index.latest_valid_snapshot_id
    PartialSaved --> IndexUpdated : 原子写入 snap_*.json + last_attempt=partial_saved
    TotalFailed --> KeepLKG : 保留原 latest_valid_snapshot_id，仅更新 last_attempt=failed_kept_previous
    TotalFailed --> NoValid : 尚无历史快照，last_attempt=failed_no_valid_snapshot
    KeepLKG --> ServeStale : MCP 返回 freshness=stale_due_to_failed_refresh + WARN_SNAPSHOT_STALE_REFRESH_FAILED
    NoValid --> ServeError : MCP 返回 ok=false + ERR_SNAPSHOT_UNAVAILABLE
```

4. **多工具快照一致性**：
   - 全部读取工具（除 `list_snapshots` 外）均支持可选参数 `snapshot_id`。
   - 当客户端未传 `snapshot_id` 时，服务端绑定当前 `index.json` 的 `latest_valid_snapshot_id` 并在响应 `snapshot.snapshot_id` 回传；客户端后续跨工具调用可显式传入该 ID 锁定同一只读视图，防止多轮分析期间因后台刷新产生前后矛盾。
   - 所有列表分页游标 `cursor` 必须编码并校验 `snapshot_id`（建议格式为 base64url JSON）；若游标指向的快照已过期被清理或与请求 `snapshot_id` 不匹配，返回 `ERR_INVALID_CURSOR`。

### 5.2 Cordis 组合、`override` 整块替换与安全 `!!js` 处理

- **整块替换检测**：Cordis Loader patch 中不带 `insert` 的 `- id: <target>` 会**完整替换目标 `config`** 而非深合并。`PatchOperationRecord` 显式记录 `replaces_whole_config: boolean` 与 `dropped_config_keys_hint: SafeConfigKey[]`（仅输出通过安全键名校验的被丢弃键名，不输出原值），并触发 `WARN_WHOLE_CONFIG_OVERRIDE_DROPPED_KEYS`。
- **非执行 `!!js` 占位符（`JsExpressionRef`）**：
  - Collector **必须**使用定制非执行 YAML `SafeLoader` 将 `!!js` 标量转换为结构化引用对象：`{"$kind": "cordis_js_expression", "expression_class": "platform_check" | "context_check" | "path_helper" | "opaque", "raw_exposed": false, "byte_length": N, "sha256_prefix": "<12-hex>"}`。
  - Schema 强制 `raw_exposed: {"const": false}`；`SafeScalarString` 拒绝以 `!!js` 开头的原始文本字符串。
- **`cordis.yml` 异常写回检测**：上游 `prepareProfile` 在启动时将 `$DSH_PROFILE/cordis.yml` 重写为空数组 `[]`，但 Cordis Loader 自卸载写回可能临时写入已组合行。`root_cordis_yml_state: "non_empty_writeback"` 用于显式告警该风险。

### 5.3 正交插件状态模型（严禁把静态推断冒充为运行态事实）

将生命周期拆分为 **4 个正交字段** + 1 个运行态应用结果字段：

| 字段 | 取值集合 | 静态信号来源 |
| :--- | :--- | :--- |
| `lifecycle.installed` | `"true" \| "false" \| "unknown"` | `$DSH_PROFILE/package.json` 依赖 / `$DSH_INSTALL` shipped 列表 / `linkedRoots` / 磁盘可解析性 |
| `lifecycle.configured` | `"true" \| "false" \| "unknown"` | `cordis.yml` / bundle patch / `cordis.patch.yml` 中是否存在对应 Loader Row |
| `lifecycle.enabled` | `"true" \| "false" \| "conditional_js" \| "unknown"` | Row `disabled` 是否为 `false`/缺省、`true`、`!!js` 表达式 |
| `lifecycle.runtime_verified` | `"true" \| "false" \| "unknown"` | **仅**来自运行时证据（如未来 v0.3.0 Cordis Inspect 桥接） |
| `runtime_application_state` | `"applied" \| "restart_required" \| "overridden" \| "failed" \| "unknown"` | 同上，对应上游 `plugin-manager` 的 `ChangeResult.application` |

**Schema 硬性不变量**：`runtime_evidence_present == false` ⇒ `runtime_entry_id == null` 且 `lifecycle.runtime_verified == "unknown"` 且 `runtime_application_state == "unknown"`。

### 5.4 npm 依赖 vs Cordis 服务依赖 & `systemPrompt` / Preset 模型

- `DependenciesSection` 将 `npm_package_edges`（`dependency` / `peer_dependency` / `optional_dependency`，含 SemVer 范围）与 `cordis_service_edges`（`inject_required` / `inject_optional` / `provides` / `isolates`）彻底分离，并标明来源（`patch_inject` / `static_export_inject` / `isolate_declaration` / `runtime_inspect`）。
- `PromptPipelineSection` 废弃 v0.1.0 Python Hook 关键字启发式，对齐上游 `@deepseek-ai/dsh-system-prompt` 的 `section` / `context` / `variable` 与 `systemPrompt` 服务配置（`includeHarnessIdentity`、`includeRuntimeContext`、`toolOrder`）。默认 `prompt_mode_effective = "metadata"`，**不输出**正文、`personaPrefix`/`personaSuffix` 文本或模板摘要。
- `PresetRecord` 同时支持 `tool_policy`（`denied_global_tools`、`allowed_global_tools`、`include_sources`、`tool_order`、`disabled_subcapabilities`）。关于 `denyGlobalTools` 与上游 `tools.restrict` 的精确命名核对已列入 `OQ-04`。

### 5.5 MCP 工具契约（7 个只读工具）

| 工具名 | 变更状态 | 主要输入参数 | 核心职责与返回 |
| :--- | :--- | :--- | :--- |
| `get_dsh_topology` | 演进 | `snapshot_id?`, `page_size=50`, `cursor?` | DSH 版本、分发形态、Profile 有序 Bundles、Preset roster、插件实例状态摘要 |
| `get_sanitized_config` | 演进（**默认 `scope` 改为 `"summary"`**） | `scope="summary"`, `snapshot_id?`, `page_size=20`, `cursor?` | 层叠栈、行级白名单配置、`override` 整块替换告警与 Preset 工具策略；`scope` 支持 `summary` / `bundles` / `core`（兼容别名）/ `all`（强制分页）/ `row:<path>` / `preset:<id>` / `bundle:<name>` |
| `get_prompt_pipeline` | 演进 | `preset_id?`, `snapshot_id?`, `page_size=50`, `cursor?` | `systemPrompt` 服务配置、具名 section / context / variable 清单与静态置信度（默认 `metadata`） |
| `get_runtime_health` | 演进（**移除 `command_hint` 与 `lines` 原文**） | `snapshot_id?`, `min_level="WARN"`, `limit=20` | 仅安全进程元数据（PID/进程名/服务单元/运行时长/RSS）、调度摘要与结构化错误聚合计数 |
| `get_plugin_summary` | 演进（`plugin_name` → `target`） | `target`, `snapshot_id?` | 包 Manifest（`dsh.bundle.patch`、`engines.dsh`、导出、`locale`）、多实例状态、`readme_excerpt`（默认 `redacted_by_policy`）、`runtime_registrations_status: "runtime_only"` |
| `list_snapshots` | **新增** | `limit=10`, `cursor?` | 历史有效快照列表、`latest_valid`/`previous_valid` 指针及 `last_attempt` 刷新结果 |
| `compare_snapshots` | **新增** | `base_snapshot_id`, `target_snapshot_id`, `sections?` | 元数据级结构化 Diff：版本变化、`engines.dsh` 新增不兼容、Bundle 增删重排、Row 启停与覆盖层变化（不含值 Diff）、Preset 策略变化、Cordis 服务边及 Prompt 变更 |

> **统一响应包络与截断规则**：所有响应序列化为紧凑 JSON（`separators=(",", ":")`）后长度**必须** `<= max_chars`（默认 `12,000`）。永久移除 v0.1.0 的 `_truncated_json_preview` 字符串切片回退；超出预算时按整项边界丢弃末尾条目并填充分页 `next_cursor` 与 `truncation.omitted_items_count`，确保返回始终是合法、可解析且通过 Output Guard 的 JSON。若单条元数据+警告本身仍无法在 `max_chars` 内装下，fail-closed 返回最小结构化 `ERR_RESPONSE_BUDGET_EXCEEDED` 错误包络。

### 5.6 Collector 与 MCP Server 配置职责拆分

- **`CollectorProfileConfig`**（[profile-and-config.schema.json](schemas/profile-and-config.schema.json)）：仅由离线 Collector 读取，描述宿主机 3 层 + `$DSH_HOME` 路径、追加型 `extra_blacklist`、资源上限（文件大小/数量/深度/总字节/超时）、`diagnostics_policy`（本地操作者独占开关，默认全部关闭）、快照存储策略（TTL/保留数/权限 `0440`）以及 `core_path_allowlist` / `adapter_registry`。
- **`McpServerConfig`**：仅由网络侧 MCP Server 读取，默认 `mode: "snapshot"` 与 `allow_live_mode: false`（此时 Schema 禁止出现 `live_target_config_path`）；只有本地操作者显式配置 `mode: "live"` + `allow_live_mode: true` + 回环监听（`127.0.0.1` 或 `::1`）+ `live_target_config_path` 时才允许本地诊断 Live 模式。两类配置均启用 `additionalProperties: false`（Pydantic `extra="forbid"`）。
- 远程 Agent 调用任何 MCP 工具时**没有任何参数**可以切换 `mode`、修改路径或打开 `diagnostics_policy`。

---

## 6. 关键架构决策与备选方案取舍

| 决策 ID | 主题 | 备选方案 | 选定方案 | 理由与影响 |
| :--- | :--- | :--- | :--- | :--- |
| **D-1** | 原生 Schema 引入时机 | (a) v0.2.0 仅包装 v0.1.0 通用结构，v0.3.0 再改 Schema；(b) v0.2.0 直接按真实 DSH 建模并预留 `uncollected` | **(b) 一步建模，分期采集** | 响应 Issue #2 Part C 建议，避免 v0.3.0 破坏性迁移快照格式；代价是 v0.2.0 设计阶段工作量增加，且部分字段在 v0.2.0 实机输出中为 `uncollected (deferred_v0_3)` |
| **D-2** | 工具数量与 `check_new_plugin_candidate` | (a) 维持 5 工具塞入重载参数；(b) v0.2.0 增至 7 工具（加 `list_snapshots`/`compare_snapshots`），预检延至 v0.3.0；(c) v0.2.0 立即增至 8 工具 | **(b) v0.2.0 为 7 工具** | `list_snapshots` 与 `compare_snapshots` 是 Snapshot-first 闭环必需；而 `check_new_plugin_candidate` 若接受任意候选目录路径会打破 Snapshot 隔离边界（MCP Server 无权读取工作区），必须在 v0.3.0 先定义“预采集候选包或纯内存虚拟 manifest”信任边界后实现 |
| **D-3** | Schema 单一权威来源（SSoT） | (a) 手工双维护 JSON Schema 与 Pydantic；(b) Pydantic v2 为唯一代码源 + 导出 JSON Schema CI diff；(c) 代码生成 Pydantic | **(b) Pydantic 源 + 导出 diff 门禁** | 契合仓库现有 Python/Pydantic v2 技术栈，零代码生成工具链负担；评审期先用 Draft 2020-12 冻结语义，实现期以自动化 diff 测试锁定一致性 |
| **D-4** | `!!js` YAML 标签处理 | (a) 使用 unsafe loader 执行或保留原始表达式文本；(b) 报错跳过整份 `cordis.patch.yml`；(c) 非执行 `SafeLoader` 转为结构化 `JsExpressionRef` | **(c) 非执行 `JsExpressionRef`** | (a) 违反 P0 禁止执行与源码泄漏红线；(b) 会导致几乎所有真实 DSH Preset 无法解析（`standard.patch.yml` 含平台判断 `!!js`）；(c) 保留分类/长度/哈希前缀，既安全又支持 Diff 检测条件变化 |
| **D-5** | 插件状态表示 | (a) 单一扁平状态枚举；(b) 4 个正交维度 + `runtime_application_state` | **(b) 四维正交模型** | 真实 DSH 中完全存在“已安装 + 已配置 + `conditional_js` + 运行态未知”或“已覆盖但待重启”的组合；单一枚举无法区分“已禁用”与“未知”，易误导外部 Agent |
| **D-6** | `get_sanitized_config` 默认 scope 与截断策略 | (a) 保持 `scope="all"` + 字符串预览切片；(b) 默认 `scope="summary"` + 整项游标分页 | **(b) `summary` + 整项游标分页** | 消除 P2 上下文爆破与残缺 JSON 预览；`scope="all"` 仍保留但强制分页与字段级白名单。这是一个有明确理由的 Breaking Change（见 [compatibility.md](compatibility.md)） |
