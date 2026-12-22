# dsh-inspector-mcp v0.2.0 Schema 设计提案

> [!IMPORTANT]
> **当前状态：`Pending Final Schema Freeze Confirmation`（Revision 2 — 已合入 `@Ruriko-dev` 实机领域评审意见；仅详细设计阶段，未修改任何现有生产运行时代码）**
> 本目录为提交给 Ruriko（`@Ruriko-dev`）及项目维护者评审的 **v0.2.0 架构契约与 Schema 提案**。PR #3 的 4 项 Blocking Open Questions（`OQ-01`/`OQ-03`/`OQ-04`/`OQ-06`）、3 项 Non-blocking 核实（`OQ-02`/`OQ-05`/`OQ-07`）及隐私清单 `1.9` 均已完成 Revisions 2 修订；在项目负责人正式批准 Schema Freeze 前，所有 Schema 与样例仍属待冻结设计契约，不代表已在 `src/dsh_inspector/` 中实现。

---

## 1. 设计基线

- **目标仓库**：`https://github.com/lunaria-atelier/dsh-inspector-mcp`
- **默认分支基线**：`origin/main` @ `69dfc8dc0a78c747a989f8e665c27e152d611271`（`v0.1.0` 初始发布）
- **设计分支**：`design/v0.2.0-schema`
- **关联需求来源**：
  - [Issue #1](https://github.com/lunaria-atelier/dsh-inspector-mcp/issues/1) — 架构审查汇总：安全加固、快照权限隔离与 DSH 原生适配
  - [Issue #2](https://github.com/lunaria-atelier/dsh-inspector-mcp/issues/2) — 用户视角需求与 DSH 原生适配输入：真实布局、Cordis 语义与优先级建议
  - 上游公开契约核对：`deepseek-ai/deepseek-harness`（详见 [schema-design.md](schema-design.md) 与 [review-checklist.md](review-checklist.md)）
- **AGENTS.md 检查**：基线仓库中不存在 `AGENTS.md`；本次设计遵循既有 `README.md`、`docs/architecture-and-security.md` 与 `docs/deployment-and-kelivo.md` 约定。

---

## 2. 交付物导航

| 交付物 | 文件 | 说明 |
| :--- | :--- | :--- |
| A. 架构与 Schema 设计 | [schema-design.md](schema-design.md) | 现状评估、目标与非目标、ER 与数据流图、核心字段语义、关键取舍 |
| B. 机器可读 Schema | [schemas/](schemas/) | 6 份独立可离线校验的 JSON Schema Draft 2020-12 草案 |
| C. 需求追溯矩阵 | [requirement-traceability.md](requirement-traceability.md) | 逐项映射 Issue #1/#2 与上游核对结论、冲突裁决与延期标注 |
| D. 兼容性与迁移方案 | [compatibility.md](compatibility.md) | v0.1.0 → v0.2.0 兼容性、Breaking Changes、迁移路径、PR 拆分及 v0.3.0 演进 |
| E. 安全边界与威胁分析 | [security-boundaries.md](security-boundaries.md) | 数据分级、信任边界、四层执行矩阵、10 类泄漏路径威胁分析与 OS 验证要求 |
| F. 虚构样例与校验脚本 | [examples/](examples/) · [scripts/validate_proposal.py](scripts/validate_proposal.py) | 正向场景（11 份）与负面拦截样例（9 份），含完全离线校验脚本 |
| G. 领域评审清单 | [review-checklist.md](review-checklist.md) | 面向 Ruriko 的 9 维度评审清单与 `OQ-01..OQ-08` Open Questions 台账 |

### Schema 文件一览（Draft 2020-12）

1. [schemas/common.schema.json](schemas/common.schema.json) — 公共类型、正则约束、敏感路径黑名单、`JsExpressionRef`、递归 `AllowedConfigValue`、`WhitelistedConfigBlock`、稳定错误/警告码
2. [schemas/architecture-snapshot.schema.json](schemas/architecture-snapshot.schema.json) — `ArchitectureSnapshot` 与 `SnapshotStoreIndex`
3. [schemas/response-envelope.schema.json](schemas/response-envelope.schema.json) — 统一 `ResponseEnvelopeBase`、新鲜度/分页/截断/结构化错误包络
4. [schemas/snapshot-diff.schema.json](schemas/snapshot-diff.schema.json) — 仅元数据级 `SnapshotDiff`
5. [schemas/mcp-tools.schema.json](schemas/mcp-tools.schema.json) — 7 个只读 MCP 工具的输入与输出契约
6. [schemas/profile-and-config.schema.json](schemas/profile-and-config.schema.json) — 物理拆分的 `CollectorProfileConfig` 与 `McpServerConfig`

---

## 3. 单一权威来源（SSoT）治理规则

> 避免产生两套相互漂移的 Schema 定义。

1. **设计评审阶段（当前）**：`docs/proposals/v0.2.0/schemas/*.schema.json` 为待评审权威草案；不替换 `src/dsh_inspector/profile.py` 等现有运行时模型。
2. **Schema Freeze 批准后（v0.2.0 实现阶段）**：
   - 将 `schemas/` 晋升为生产契约包内的 Pydantic v2 模型定义（建议 `src/dsh_inspector/contracts/`），并通过 `model_json_schema()` 自动导出与 CI 比对，或以 JSON Schema 为源生成并锁定契约快照测试。
   - **选型建议**：实现期优先以 **Pydantic v2 为运行时校验源 + 自动导出 JSON Schema Draft 2020-12 并与冻结基线做结构 diff CI 门禁**，避免手工双写漂移（详见 [schema-design.md](schema-design.md) §6 决策 D-3）。

---

## 4. 本地静态校验

使用仓库现有虚拟环境即可运行，无需新增任何依赖：

```bash
# 校验全部 6 份 Schema Meta-Schema、离线 $ref 解析、正向样例、负面拦截样例、序列化预算及零宿主机路径/凭据审计
uv run python docs/proposals/v0.2.0/scripts/validate_proposal.py

# 验证既有 v0.1.0 生产测试未受任何影响
uv run pytest -q
```

### 本次执行验证摘要

| 检查项 | 命令 | 结果 |
| :--- | :--- | :--- |
| JSON Schema Draft 2020-12 & 样例静态校验 | `uv run python docs/proposals/v0.2.0/scripts/validate_proposal.py` | **PASS**（6 份 Schema Meta-Schema、离线 `$ref` 解析、11 份正向样例含精确 `serialized_chars` 与凭据检查、9 份负面样例预期拦截、零宿主机路径/用户名审计） |
| 既有 v0.1.0 单元测试与 E2E 回归 | `uv run pytest -q` | **PASS**（`28 passed, 1 skipped, 1 warning`；生产源码与既有测试未作任何修改） |

> [!NOTE]
> 以上校验仅证明**设计草案自身的语法一致性、约束表达力与样例合规性**，不代表运行时安全隔离、OS 权限边界或真实 DSH 宿主机行为已经实现或验证。
