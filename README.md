# dsh-inspector-mcp

面向 **DeepSeek Harness (DSH)** 的**完全独立、非侵入式、Snapshot-first 只读**架构分析 MCP Server，通过 **Streamable HTTP**（`stateless_http=True`）暴露冻结契约定义的 **7 个只读观测工具**，供 Kelivo 等外部客户端挂载给“架构分析 Agent”使用，在不干扰主会话、不访问 DSH 原始目录、不污染主 Agent 上下文的前提下诊断与演进追踪 DSH 架构状态。

> 当前版本：**`v0.2.0`**（2026-12-23 正式发布，版本记录见 [CHANGELOG.md](CHANGELOG.md)）。OS 级多身份隔离等宿主机部署验证项已移交部署阶段且**尚未验证**，生产环境远程接入前请先完成[部署指南](docs/deployment-and-kelivo.md)中的安全检查。

---

## 核心安全边界（v0.2.0 Snapshot-first）

- **读写物理隔离（Collector ↔ SnapshotStore ↔ SnapshotReader ↔ MCP Server）**：
  - 离线 **Collector**（`dsh-inspector snapshot --config collector_profile.yaml`）以最小只读权限读取 DSH 3 层布局与 `$DSH_HOME` 结构白名单，经 `OutputGuard` 全量校验后原子写入 `0440` 快照。
  - 常驻 **MCP Server**（`dsh-inspector serve --config mcp_server.yaml`）默认运行在 **`mode="snapshot"`**（`allow_live_mode=false`），通过纯只读 **`SnapshotReader`** 消费快照（零 `mkdir`、零 `chmod`、零写锁、零写入/修复/清理副作用），不得访问 DSH 原始目录、调用 Collector 或自动回退至 Live 模式。
- **OS 级多身份权限隔离模板**：提供通用占位的 [macOS `launchd` 模板](deploy/launchd/) 与 [Linux `systemd` 模板](deploy/systemd/)，确保低权限 Server 身份对原始 DSH 目录、凭据环境变量及 Collector 配置无访问权限。
- **统一 `OutputGuard` 与闭集合 7 工具**：所有成功、错误、分页与截断响应均经过 `OutputGuard`（Draft 2020-12 契约校验 + 深度安全审计 + 精确 `serialized_chars <= max_chars` 预算控制）；永久移除 `_truncated_json_preview` 切片预览；严禁通过 MCP Tool 参数切换 `mode`、扩大采集范围或放宽安全策略。
- **Fail-Closed Bearer 鉴权与环境剥离**：`INSPECTOR_API_KEY` 必填且长度 `>= 24`；纯 ASGI 中间件执行 `hmac.compare_digest` 常量时间校验；`serve` 启动时按 `SERVER_ALLOWED_ENV_KEYS` 剥离全部 DSH/LLM 凭据环境变量及 `PROMPT_MODE`。
- **LKG 降级与诚实状态表达**：快照缺失、损坏、版本不支持或刷新失败时 fail-closed 返回结构化 `ERR_*` 错误或带 `WARN_SNAPSHOT_STALE_*` 的已验证 LKG 快照，绝不伪装为空结果；`uncollected (deferred_v0_3)` 与静态/运行态边界保持诚实。

---

## 文档导航

- [架构设计与安全规范](docs/architecture-and-security.md) — v0.2.0 分层、信任边界、读写隔离、`OutputGuard` 及 7 工具契约
- [宿主机部署与 Kelivo 接入指南](docs/deployment-and-kelivo.md) — 拆分配置说明、OS 隔离部署模板、四步上线 SOP 与故障排查
- [变更日志 (CHANGELOG.md)](CHANGELOG.md) — 版本发布记录（`v0.2.0` / `v0.1.0`）、升级指南与已知限制
- [v0.2.0 Phase 1 追溯](docs/implementation/v0.2.0-phase1-traceability.md) · [Phase 2 追溯](docs/implementation/v0.2.0-phase2-traceability.md) · [Phase 3 追溯与 Ruriko 实机验收清单](docs/implementation/v0.2.0-phase3-traceability.md)

---

## 目录结构概览

```text
dsh-inspector-mcp/
├── pyproject.toml                       # 依赖与 CLI 入口 dsh-inspector
├── .env.example                         # v0.2.0 独立 mcp_server.env 模板（仅 INSPECTOR_API_KEY）
├── collector_profile.example.yaml       # v0.2.0 离线 Collector 配置模板
├── mcp_server.example.yaml              # v0.2.0 Snapshot-first MCP Server 配置模板
├── dsh_profile.example.yaml             # 遗留 v0.1.0 夹具模板（保留兼容校验，请勿用于 v0.2.0 serve）
├── deploy/
│   ├── launchd/                         # macOS LaunchDaemon 分离部署模板
│   └── systemd/                         # Linux systemd service/timer 分离部署模板
├── src/dsh_inspector/
│   ├── contracts/                       # 冻结 Draft 2020-12 对应的 Pydantic v2 契约
│   ├── config.py                        # 拆分配置加载、fail-closed 鉴权与环境剥离
│   ├── safe_reader.py                   # 受控只读 IO、O_NOFOLLOW/TOCTOU 与硬编码黑名单
│   ├── cordis_yaml.py                   # 非执行 !!js YAML 解析器
│   ├── allowlist.py                     # 默认拒绝字段投影与 SemVer 匹配
│   ├── process_probe.py                 # 服务单元别名与可信 PID 探测（零 argv）
│   ├── native_collector.py              # DSH 原生 3 层 + $DSH_HOME 静态采集器
│   ├── output_guard.py                  # 统一输出守卫、深度安全审计与整项游标分页
│   ├── snapshot_store.py                # 纯只读 SnapshotReader + 原子写入 SnapshotStore
│   ├── snapshot_diff.py                 # 仅元数据级 SnapshotDiff 计算引擎
│   ├── snapshot_queries.py              # 7 个只读 MCP 工具查询投影
│   ├── server.py                        # GuardedFastMCP Streamable HTTP 与 Bearer 鉴权
│   └── cli.py                           # CLI：discover / dryrun / snapshot / serve
└── tests/                               # 契约、安全、并发、HTTP E2E 与 WSL2 POSIX 测试
```

---

## 7 个只读 MCP 工具（v0.2.0 冻结契约）

所有响应采用统一 `ResponseEnvelopeBase` 紧凑 JSON（`envelope_version: "0.2.0"`，`truncation.serialized_chars == len(compact_json) <= max_response_chars`，默认 `12,000`）：

| 工具名 | 主要参数 | 核心用途 |
| :--- | :--- | :--- |
| `get_dsh_topology` | `snapshot_id?`, `page_size=50`, `cursor?` | DSH 版本、分发形态、有序 Bundles、Preset 列表与分页实例摘要 |
| `get_sanitized_config` | `scope="summary"`, `snapshot_id?`, `page_size=20`, `cursor?` | 层叠栈、白名单配置、整块覆盖丢键告警与 Preset 工具策略（支持 `summary`/`bundles`/`core`/`all`/`row:`/`preset:`/`bundle:`） |
| `get_prompt_pipeline` | `preset_id?`, `snapshot_id?`, `page_size=50`, `cursor?` | `systemPrompt` 配置与 Prompt 元数据（JS AST 延至 v0.3.0；`$DSH_HOME` 隐私源强制全 `null`） |
| `get_runtime_health` | `snapshot_id?`, `min_level="WARN"`, `limit=20` | 安全进程统计（零 `argv`）、调度摘要（`deferred_v0_3`）与聚合日志错误计数（零原文） |
| `get_plugin_summary` | `target`, `snapshot_id?` | 支持 `<pkg>`、`<pkg>#<subpath>`、`row:<path>`；Manifest、挂载实例、策略隐藏 README 与 `runtime_only` 标注 |
| `list_snapshots` | `limit=10`, `cursor?` | 列出已验证历史快照、LKG 指针及最近刷新结果（`store_index` 游标绑定） |
| `compare_snapshots` | `base_snapshot_id`, `target_snapshot_id`, `sections?` | 仅元数据级结构化 Diff（版本/不兼容/Bundle 顺序/Row 状态与键名/Preset 策略/双平面服务边/Prompt 条目，不含配置值） |

---

## v0.2.0 快速启动（开发环境）

```bash
uv sync --frozen

# 1. 准备独立配置文件（请勿放入 DSH 目录）
cp collector_profile.example.yaml collector_profile.yaml
cp mcp_server.example.yaml mcp_server.yaml
cp .env.example mcp_server.env
python -c "import secrets; print(secrets.token_urlsafe(32))"  # 填入 INSPECTOR_API_KEY

# 2. 离线采集安全快照
uv run dsh-inspector snapshot --config ./collector_profile.yaml --trigger manual_cli --json

# 3. 启动 Snapshot-first 只读 MCP Server（默认 http://127.0.0.1:8765/mcp）
uv run dsh-inspector serve --config ./mcp_server.yaml --env-file ./mcp_server.env
```

> 生产/宿主机多用户分离部署（macOS `launchd` / Linux `systemd`）与卸载回滚流程请参见 [部署与 Kelivo 接入指南](docs/deployment-and-kelivo.md)。
>
> **注意**：真实多 UID OS 权限隔离、原生 `LaunchDaemons` / `systemd` 实托管及卸载回滚演练**尚未在宿主机验证**（已移交部署阶段），正式接入生产环境前须按指南完成并归档证据。

---

## 开发与验证

```bash
uv run python docs/proposals/v0.2.0/scripts/validate_proposal.py
uv run python -m dsh_inspector.contracts.schema_export --check
uv run pytest -v -p no:cacheprovider
```
