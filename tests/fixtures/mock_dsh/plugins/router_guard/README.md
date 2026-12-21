# Router Guard Plugin

Router Guard inspects outgoing model routing requests, enforces per-session token budgets,
and selects fallback providers when upstream latency spikes.

## Architecture Notes

- Request tiering classifies prompts by complexity and latency budget before dispatching upstream.
- Fallback chains degrade gracefully from primary reasoning endpoints to lower-latency chat endpoints.
- Token guards enforce configurable soft warnings and hard caps without storing conversation bodies.
- Provider health metrics track rolling error ratios, timeout bursts, and circuit-breaker cooldown windows.

## Detailed Design Specification

Router Guard separates policy evaluation from credential storage. Routing policies are declared in
structured YAML configuration files that list model tiers, retry backoff intervals, circuit-breaker
thresholds, and fallback ordering. At runtime, Router Guard evaluates each request against the active
tier configuration, records lightweight telemetry counters, and selects the first healthy upstream
endpoint whose budget allowance remains available.

When an upstream endpoint fails repeatedly within the configured sliding window, the circuit breaker
transitions from closed to open state. During the cooldown window, traffic routes automatically to the
secondary provider while periodic half-open probes verify recovery. Once consecutive probes succeed,
traffic shifts back gradually so cold caches and rate limiters do not suffer sudden load spikes.

### Budget Enforcement Model

Token budget evaluation compares estimated prompt tokens against the configured `token_budget` and
per-request `max_tokens` limits. When a request approaches the soft threshold, Router Guard emits a
structured warning log entry referencing the request tier and remaining budget percentage without
logging user prompts or system role prose. Hard-cap rejections fail fast with deterministic status
codes so callers can retry with condensed context.

### Telemetry and Observability

Every routing decision emits compact metadata containing the selected provider name, fallback depth,
latency bucket, and circuit-breaker state. Logs exclude authorization headers, API keys, proxy
credentials, webhook URLs, and raw request or response payloads.

### Operational Guidelines

Operators should verify routing rule precedence whenever adding new external plugins or modifying
default provider priorities. Fallback lists should always terminate at a reliable baseline model to
avoid cascading failures during regional outages. When deploying updates, inspect topology metadata
and sanitized config outputs first, confirm prompt hook ordering remains deterministic, and monitor
warning and error logs for unexpected retry storms.

### Extended Reference Notes

Section A: Tier classification combines static hints with lightweight request metadata such as max
output token allowance and caller priority class. Complex analytical workloads route to reasoning
models with larger context budgets, while short status checks and scheduling tasks route to compact
fast models.

Section B: Rate limiter integration coordinates burst allowances across concurrent plugins sharing the
same upstream quota pool. When multiple plugins contend for quota simultaneously, higher-priority
interactive tasks preempt background summarization jobs while keeping starvation bounds enforced.

Section C: Retry policy applies capped exponential backoff with jitter for transient HTTP 429 and
5xx responses. Non-retryable authentication or schema validation failures open immediate alerts
without wasting retry budget or delaying user-facing fallbacks.

Section D: Diagnostics integration exposes read-only configuration metadata, exported class and
function signatures, and bounded directory structure summaries so external architecture analysis
agents can reason about plugin responsibilities safely without accessing secrets or user data.

Section E: Maintenance checklist recommends reviewing deprecated provider aliases quarterly, auditing
timeout budgets against observed p99 latencies, verifying fallback compatibility after model version
upgrades, and running automated dry-run audits before rolling out new plugin releases.
