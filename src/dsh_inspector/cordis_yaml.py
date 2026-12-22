"""Non-executing Cordis YAML SafeLoader and 6-class JsExpressionRef classifier.

Depends strictly on Python stdlib and PyYAML so it can be exercised directly on
POSIX/Linux environments without extra packages. Never executes JS expressions or
constructs arbitrary Python objects.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Literal

import yaml

MAX_JS_EXPR_BYTES = 65_536
DEFAULT_MAX_YAML_DEPTH = 48
DEFAULT_MAX_YAML_NODES = 10_000

ExpressionClass = Literal[
    "platform_check",
    "context_check",
    "path_helper",
    "homedir_path_helper",
    "builtin_module_accessor",
    "opaque",
]

# Deterministic classification precedence (matches v0.2.0 Phase 2 contract).
_EXPRESSION_CLASS_RULES: tuple[tuple[ExpressionClass, re.Pattern[str]], ...] = (
    ("homedir_path_helper", re.compile(r"\bhomedir\s*\(")),
    ("builtin_module_accessor", re.compile(r"\bprocess\.getBuiltinModule\s*\(")),
    (
        "platform_check",
        re.compile(r"\bprocess\.(?:platform|arch)\b|\bos\.(?:platform|arch|type)\s*\("),
    ),
    (
        "context_check",
        re.compile(r"\bctx\.(?:get|inject|scope|config|env)\b|\bprofileContext\b"),
    ),
    (
        "path_helper",
        re.compile(
            r"\b(?:path\.(?:join|resolve|dirname|basename|normalize)|"
            r"import\.meta\.(?:dirname|url)|__dirname|__filename|fileURLToPath)\b"
        ),
    ),
)


class CordisYamlError(ValueError):
    """Safe structured YAML parsing error (never embeds raw source lines or host paths)."""


def classify_js_expression(raw_expr: str) -> dict[str, Any]:
    """Classify a raw !!js expression into a non-executing JsExpressionRef mapping.

    Discards raw expression source immediately after computing byte length,
    12-hex SHA-256 prefix, and deterministic expression_class.
    """
    if not isinstance(raw_expr, str):
        raise CordisYamlError("Cordis JS tag scalar must be a string.")
    utf8_bytes = raw_expr.encode("utf-8")
    byte_length = len(utf8_bytes)
    if byte_length > MAX_JS_EXPR_BYTES:
        raise CordisYamlError("Cordis JS tag exceeds maximum allowed byte length.")

    sha256_prefix = hashlib.sha256(utf8_bytes).hexdigest()[:12]
    expression_class: ExpressionClass = "opaque"
    for cls_name, pattern in _EXPRESSION_CLASS_RULES:
        if pattern.search(raw_expr) is not None:
            expression_class = cls_name
            break

    return {
        "$kind": "cordis_js_expression",
        "expression_class": expression_class,
        "raw_exposed": False,
        "byte_length": byte_length,
        "sha256_prefix": sha256_prefix,
    }


def _node_opaque_digest(node: yaml.Node) -> tuple[int, str]:
    """Compute bounded structural digest for a non-scalar !!js node without executing it."""
    hasher = hashlib.sha256()
    total_bytes = 0
    stack: list[yaml.Node] = [node]
    visited = 0
    while stack:
        cur = stack.pop()
        visited += 1
        if visited > 2_000:
            raise CordisYamlError("Non-scalar Cordis JS tag exceeds structural limit.")
        part = f"{type(cur).__name__}:{cur.tag}:".encode("utf-8")
        hasher.update(part)
        total_bytes += len(part)
        if isinstance(cur, yaml.ScalarNode):
            val_b = str(cur.value).encode("utf-8")
            hasher.update(val_b)
            total_bytes += len(val_b)
        elif isinstance(cur, yaml.SequenceNode):
            for child in reversed(cur.value):
                stack.append(child)
        elif isinstance(cur, yaml.MappingNode):
            for k_node, v_node in reversed(cur.value):
                stack.append(v_node)
                stack.append(k_node)
    bounded_len = min(total_bytes, MAX_JS_EXPR_BYTES)
    return bounded_len, hasher.hexdigest()[:12]


def _construct_cordis_js(loader: yaml.SafeLoader, node: yaml.Node) -> dict[str, Any]:
    if isinstance(node, yaml.ScalarNode):
        raw_expr = loader.construct_scalar(node)
        return classify_js_expression(str(raw_expr))
    byte_length, sha256_prefix = _node_opaque_digest(node)
    return {
        "$kind": "cordis_js_expression",
        "expression_class": "opaque",
        "raw_exposed": False,
        "byte_length": byte_length,
        "sha256_prefix": sha256_prefix,
    }


def _construct_cordis_js_multi(
    loader: yaml.SafeLoader,
    tag_suffix: str,
    node: yaml.Node,
) -> dict[str, Any]:
    if tag_suffix and not tag_suffix.startswith("/"):
        raise CordisYamlError("Unsupported YAML tag in Cordis configuration.")
    return _construct_cordis_js(loader, node)


class CordisSafeYamlLoader(yaml.SafeLoader):
    """SafeLoader subclass accepting !!js / !js tags as non-executing placeholders only."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        if not isinstance(node, yaml.MappingNode):
            raise CordisYamlError("Expected YAML mapping node.")
        explicit_keys: set[Any] = set()
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                key: Any = "<<"
            else:
                key = self.construct_object(key_node, deep=deep)
            try:
                hash(key)
            except TypeError:
                raise CordisYamlError("Unhashable YAML mapping key is not permitted.") from None
            if key in explicit_keys:
                raise CordisYamlError("Duplicate YAML mapping key is not permitted.")
            explicit_keys.add(key)
        return super().construct_mapping(node, deep=deep)


CordisSafeYamlLoader.add_constructor("!js", _construct_cordis_js)
CordisSafeYamlLoader.add_constructor("tag:yaml.org,2002:js", _construct_cordis_js)
CordisSafeYamlLoader.add_multi_constructor("tag:yaml.org,2002:js", _construct_cordis_js_multi)


def is_js_expression_ref(obj: Any) -> bool:
    """Return True if obj is a non-executing JsExpressionRef mapping."""
    return (
        isinstance(obj, dict)
        and obj.get("$kind") == "cordis_js_expression"
        and obj.get("raw_exposed") is False
    )


def _validate_parsed_tree(
    node: Any,
    *,
    max_depth: int,
    max_nodes: int,
) -> None:
    """Reject cyclic YAML anchors, excessive nesting depth, and alias-bomb node counts."""
    node_count = 0

    def _walk(cur: Any, depth: int, active_ids: set[int]) -> None:
        nonlocal node_count
        node_count += 1
        if node_count > max_nodes:
            raise CordisYamlError("YAML document exceeds maximum allowed node count.")
        if depth > max_depth:
            raise CordisYamlError("YAML document exceeds maximum allowed nesting depth.")
        if isinstance(cur, dict):
            obj_id = id(cur)
            if obj_id in active_ids:
                raise CordisYamlError("Cyclic YAML anchor reference is not permitted.")
            active_ids.add(obj_id)
            try:
                for val in cur.values():
                    _walk(val, depth + 1, active_ids)
            finally:
                active_ids.remove(obj_id)
        elif isinstance(cur, list):
            obj_id = id(cur)
            if obj_id in active_ids:
                raise CordisYamlError("Cyclic YAML anchor reference is not permitted.")
            active_ids.add(obj_id)
            try:
                for item in cur:
                    _walk(item, depth + 1, active_ids)
            finally:
                active_ids.remove(obj_id)

    _walk(node, 0, set())


def parse_cordis_yaml(
    text: str,
    *,
    max_depth: int = DEFAULT_MAX_YAML_DEPTH,
    max_nodes: int = DEFAULT_MAX_YAML_NODES,
) -> Any:
    """Parse Cordis YAML safely without executing !!js or arbitrary YAML tags."""
    if not isinstance(text, str):
        raise CordisYamlError("YAML input must be text.")
    try:
        parsed = yaml.load(text, Loader=CordisSafeYamlLoader)
    except CordisYamlError:
        raise
    except yaml.YAMLError:
        raise CordisYamlError("Failed to parse structured YAML document safely.") from None
    except Exception:
        raise CordisYamlError("Unexpected error while parsing YAML document safely.") from None

    _validate_parsed_tree(parsed, max_depth=max_depth, max_nodes=max_nodes)
    return parsed


__all__ = [
    "DEFAULT_MAX_YAML_DEPTH",
    "DEFAULT_MAX_YAML_NODES",
    "MAX_JS_EXPR_BYTES",
    "CordisSafeYamlLoader",
    "CordisYamlError",
    "ExpressionClass",
    "classify_js_expression",
    "is_js_expression_ref",
    "parse_cordis_yaml",
]
