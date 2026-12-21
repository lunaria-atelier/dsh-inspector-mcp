"""Read-only architecture collectors for dsh-inspector-mcp."""

from dsh_inspector.collectors.configs import collect_sanitized_config
from dsh_inspector.collectors.plugin_summary import collect_plugin_summary
from dsh_inspector.collectors.prompt_pipeline import collect_prompt_pipeline
from dsh_inspector.collectors.response import InvalidParameterError, build_envelope
from dsh_inspector.collectors.runtime_health import collect_runtime_health
from dsh_inspector.collectors.topology import collect_topology

__all__ = [
    "InvalidParameterError",
    "build_envelope",
    "collect_plugin_summary",
    "collect_prompt_pipeline",
    "collect_runtime_health",
    "collect_sanitized_config",
    "collect_topology",
]
