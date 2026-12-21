"""Declarative dsh_profile.yaml Pydantic schema and loader."""

from __future__ import annotations

from pathlib import Path, PurePosixPath
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

DEFAULT_CORE_WHITELIST_KEYS: list[str] = [
    "version",
    "app",
    "name",
    "environment",
    "env",
    "mode",
    "model",
    "models",
    "default_model",
    "provider",
    "providers",
    "base_url",
    "timeout",
    "max_tokens",
    "temperature",
    "routing",
    "router",
    "enabled",
    "cron",
    "schedule",
    "schedules",
    "interval",
    "heartbeat",
    "plugins",
    "enabled_plugins",
    "disabled_plugins",
    "logging",
    "features",
    "limits",
]


def _validate_relative_no_traversal(value: str) -> str:
    cleaned = value.strip().replace("\\", "/")
    if not cleaned:
        raise ValueError("Path value must not be empty.")
    if "\x00" in cleaned:
        raise ValueError("Path value must not contain null bytes.")
    pure = PurePosixPath(cleaned)
    if pure.is_absolute() or (len(cleaned) >= 2 and cleaned[1] == ":"):
        raise ValueError(f"Absolute path is not allowed in profile: {value!r}")
    if ".." in pure.parts:
        raise ValueError(f"Parent directory traversal ('..') is not allowed: {value!r}")
    return cleaned.rstrip("/") or "."


class ProfileError(ValueError):
    """Raised when dsh_profile.yaml cannot be read or fails schema validation."""


class CoreConfigSpec(BaseModel):
    model_config = ConfigDict(extra="ignore")

    globs: list[str] = Field(
        default_factory=lambda: [
            "config/*.yaml",
            "config/*.yml",
            "config/*.json",
            "config/*.toml",
            "dsh.yaml",
            "dsh.json",
        ]
    )
    whitelist_keys: list[str] = Field(
        default_factory=lambda: list(DEFAULT_CORE_WHITELIST_KEYS)
    )


class PluginRootSpec(BaseModel):
    model_config = ConfigDict(extra="ignore")

    path: str
    source: Literal["builtin", "external"] = "builtin"

    @field_validator("path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        return _validate_relative_no_traversal(value)


class PluginsSpec(BaseModel):
    model_config = ConfigDict(extra="ignore")

    roots: list[PluginRootSpec] = Field(
        default_factory=lambda: [
            PluginRootSpec(path="plugins", source="builtin"),
            PluginRootSpec(path="ext_plugins", source="external"),
        ]
    )
    manifest_files: list[str] = Field(
        default_factory=lambda: [
            "plugin.yaml",
            "plugin.yml",
            "plugin.json",
            "package.json",
            "pyproject.toml",
        ]
    )
    config_globs: list[str] = Field(
        default_factory=lambda: [
            "config.yaml",
            "config.yml",
            "config.json",
            "config.toml",
            "config/*.yaml",
            "config/*.yml",
            "config/*.json",
            "settings.yaml",
            "settings.json",
        ]
    )
    entry_globs: list[str] = Field(
        default_factory=lambda: [
            "plugin.py",
            "main.py",
            "index.py",
            "__init__.py",
            "index.ts",
            "index.js",
            "src/index.ts",
            "src/index.js",
            "src/main.py",
        ]
    )


class PromptPipelineSpec(BaseModel):
    model_config = ConfigDict(extra="ignore")

    hook_globs: list[str] = Field(
        default_factory=lambda: [
            "core/prompts/**/*.py",
            "core/prompts/**/*.ts",
            "core/prompts/**/*.js",
            "prompts/**/*.py",
            "plugins/**/*.py",
            "plugins/**/*.ts",
            "plugins/**/*.js",
            "ext_plugins/**/*.py",
            "ext_plugins/**/*.ts",
            "ext_plugins/**/*.js",
        ]
    )
    template_globs: list[str] = Field(
        default_factory=lambda: [
            "prompts/**/*.md",
            "prompts/**/*.yaml",
            "prompts/**/*.yml",
            "prompts/**/*.txt",
            "core/prompts/**/*.md",
            "plugins/*/prompts/**/*.md",
        ]
    )
    hook_patterns: list[str] = Field(
        default_factory=lambda: [
            "prompt_hook",
            "register_prompt",
            "system_prompt",
            "inject_prompt",
            "build_system_prompt",
            "before_llm_call",
        ]
    )


class RuntimeSpec(BaseModel):
    model_config = ConfigDict(extra="ignore")

    process_keywords: list[str] = Field(
        default_factory=lambda: ["dsh", "deepseek-harness"]
    )
    pid_files: list[str] = Field(
        default_factory=lambda: ["run/*.pid", "state/*.pid", "*.pid"]
    )
    log_globs: list[str] = Field(
        default_factory=lambda: ["logs/*.log", "log/*.log", "*.log"]
    )
    heartbeat_globs: list[str] = Field(
        default_factory=lambda: [
            "state/*heartbeat*.json",
            "state/*heartbeat*.yaml",
            "state/*schedule*.json",
            "runtime/*heartbeat*.json",
            "runtime/*schedule*.json",
            "*heartbeat*.json",
        ]
    )


class DshProfile(BaseModel):
    """Schema describing the layout of a target DSH installation."""

    model_config = ConfigDict(extra="ignore")

    schema_version: str = "1.0"
    core_configs: CoreConfigSpec = Field(default_factory=CoreConfigSpec)
    plugins: PluginsSpec = Field(default_factory=PluginsSpec)
    prompt_pipeline: PromptPipelineSpec = Field(default_factory=PromptPipelineSpec)
    runtime: RuntimeSpec = Field(default_factory=RuntimeSpec)
    extra_blacklist: list[str] = Field(default_factory=list)

    @field_validator("extra_blacklist")
    @classmethod
    def _clean_blacklist(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in values:
            norm = item.strip().replace("\\", "/")
            if norm and norm not in cleaned:
                cleaned.append(norm)
        return cleaned


def load_profile(path: Path) -> DshProfile:
    """Safely load and validate a declarative dsh_profile.yaml file."""
    if not path.exists() or not path.is_file():
        raise ProfileError(f"Profile file not found: {path}")
    try:
        raw_text = path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
    except Exception as exc:
        raise ProfileError(f"Failed to parse profile YAML {path}: {exc}") from exc
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ProfileError(f"Profile YAML root must be a mapping: {path}")
    try:
        return DshProfile.model_validate(data)
    except Exception as exc:
        raise ProfileError(f"Invalid profile schema in {path}: {exc}") from exc
