"""Runtime environment loading and fail-closed startup configuration."""

from __future__ import annotations

import os
from collections.abc import Mapping, MutableMapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import ValidationError

from dsh_inspector.contracts.config_models import (
    CollectorProfileConfig,
    McpServerConfig,
)

PromptMode = Literal["metadata", "summary"]
VALID_PROMPT_MODES: tuple[PromptMode, ...] = ("metadata", "summary")
MIN_MAX_RESPONSE_CHARS = 500
DEFAULT_MAX_RESPONSE_CHARS = 12_000
MAX_MAX_RESPONSE_CHARS = 24_000

# Minimal runtime allowlist retained by the Snapshot-first MCP Server process.
# All DSH credentials, LLM API keys, PROMPT_MODE, and INSPECTOR_API_KEY (post-load) are stripped.
SERVER_ALLOWED_ENV_KEYS: frozenset[str] = frozenset(
    {
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "SYSTEMDRIVE",
        "TEMP",
        "TMP",
        "TMPDIR",
        "HOME",
        "USER",
        "USERNAME",
        "USERPROFILE",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TZ",
        "VIRTUAL_ENV",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONUTF8",
        "PYTHONIOENCODING",
        "PYTHONDONTWRITEBYTECODE",
        "NO_PROXY",
        "no_proxy",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    }
)


def scrub_server_environ(environ: MutableMapping[str, str] | None = None) -> list[str]:
    """Remove all non-allowlisted environment variables from the MCP server process.

    Returns the sorted names of removed keys without ever returning their values.
    """
    target: MutableMapping[str, str] = os.environ if environ is None else environ
    removed = sorted(key for key in list(target.keys()) if key not in SERVER_ALLOWED_ENV_KEYS)
    for key in removed:
        target.pop(key, None)
    return removed


class ConfigError(ValueError):
    """Raised when runtime configuration is missing, unsafe, or invalid."""


class LegacyConfigMigrationError(ConfigError):
    """Raised when a v0.1.0 configuration file is supplied to a v0.2.0 loader."""


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def load_env_file(
    env_path: Path,
    *,
    forbidden_roots: tuple[Path, ...] = (),
) -> dict[str, str]:
    """Parse a minimal KEY=VALUE .env file without mutating existing os.environ entries.

    Refuses to load any .env file located inside DSH_ROOT / DSH_DATA_DIR to guarantee
    strict separation between inspector secrets and target DSH credentials.
    """
    resolved = env_path.resolve()
    for root in forbidden_roots:
        if _is_within(resolved, root):
            raise ConfigError(
                f"Refusing to load .env file inside protected DSH directory: {resolved}"
            )
    if not resolved.exists():
        raise ConfigError(f"Env file not found: {resolved}")
    if not resolved.is_file():
        raise ConfigError(f"Env path is not a file: {resolved}")

    parsed: dict[str, str] = {}
    for raw_line in resolved.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        elif " #" in value:
            value = value.split(" #", 1)[0].rstrip()
        parsed[key] = value
    return parsed


def _parse_prompt_mode(raw: str) -> PromptMode:
    mode = raw.strip().lower()
    if mode not in VALID_PROMPT_MODES:
        raise ConfigError(
            f"Invalid PROMPT_MODE={raw!r}; expected one of {VALID_PROMPT_MODES}."
        )
    return mode  # type: ignore[return-value]


def _parse_port(raw: str) -> int:
    try:
        port = int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"Invalid INSPECTOR_PORT={raw!r}; must be an integer.") from exc
    if not (1 <= port <= 65535):
        raise ConfigError(f"INSPECTOR_PORT={port} out of range 1..65535.")
    return port


@dataclass
class InspectorConfig:
    """Validated runtime configuration for dsh-inspector-mcp."""

    dsh_root: Path | None = None
    dsh_data_dir: Path | None = None
    profile_path: Path = Path("./dsh_profile.yaml")
    prompt_mode: PromptMode = "metadata"
    host: str = "127.0.0.1"
    port: int = 8765
    api_key: str | None = None
    max_response_chars: int = DEFAULT_MAX_RESPONSE_CHARS
    _prompt_mode_locked: bool = False

    def __post_init__(self) -> None:
        if (
            isinstance(self.max_response_chars, bool)
            or not isinstance(self.max_response_chars, int)
            or not (MIN_MAX_RESPONSE_CHARS <= self.max_response_chars <= MAX_MAX_RESPONSE_CHARS)
        ):
            raise ConfigError(
                f"INSPECTOR_MAX_RESPONSE_CHARS must be between "
                f"{MIN_MAX_RESPONSE_CHARS} and {MAX_MAX_RESPONSE_CHARS}."
            )

    @property
    def effective_data_dir(self) -> Path:
        if self.dsh_data_dir is not None:
            return self.dsh_data_dir.resolve()
        if self.dsh_root is None:
            raise ConfigError("DSH_ROOT is not configured.")
        return self.dsh_root.resolve()

    def get_active_prompt_mode(self) -> PromptMode:
        """Return active prompt mode, allowing runtime switching via PROMPT_MODE env var."""
        if not self._prompt_mode_locked:
            env_val = os.environ.get("PROMPT_MODE")
            if env_val is not None and env_val.strip() != "":
                return _parse_prompt_mode(env_val)
        return _parse_prompt_mode(self.prompt_mode)

    @classmethod
    def from_env(
        cls,
        env_file: Path | None = None,
        *,
        dsh_root_override: Path | None = None,
        dsh_data_dir_override: Path | None = None,
        profile_path_override: Path | None = None,
        prompt_mode_override: str | None = None,
        host_override: str | None = None,
        port_override: int | None = None,
    ) -> InspectorConfig:
        """Load configuration from environment variables (optionally seeded from .env)."""
        merged: dict[str, str] = {}

        if env_file is not None:
            pre_roots: list[Path] = []
            for candidate in (
                dsh_root_override,
                Path(os.environ["DSH_ROOT"]) if os.environ.get("DSH_ROOT") else None,
                dsh_data_dir_override,
                Path(os.environ["DSH_DATA_DIR"]) if os.environ.get("DSH_DATA_DIR") else None,
            ):
                if candidate is not None:
                    pre_roots.append(candidate)
            file_values = load_env_file(env_file, forbidden_roots=tuple(pre_roots))
            merged.update(file_values)

        # Environment variables always take precedence over .env file entries.
        for key, value in os.environ.items():
            merged[key] = value

        raw_dsh_root = (
            str(dsh_root_override)
            if dsh_root_override is not None
            else merged.get("DSH_ROOT", "").strip()
        )
        raw_data_dir = (
            str(dsh_data_dir_override)
            if dsh_data_dir_override is not None
            else merged.get("DSH_DATA_DIR", "").strip()
        )
        raw_profile = (
            str(profile_path_override)
            if profile_path_override is not None
            else merged.get("DSH_PROFILE_PATH", "./dsh_profile.yaml").strip()
            or "./dsh_profile.yaml"
        )
        raw_prompt_mode = (
            prompt_mode_override
            if prompt_mode_override is not None
            else merged.get("PROMPT_MODE", "metadata").strip() or "metadata"
        )
        host = (
            host_override
            if host_override is not None
            else merged.get("INSPECTOR_HOST", "127.0.0.1").strip() or "127.0.0.1"
        )
        port = (
            port_override
            if port_override is not None
            else _parse_port(merged.get("INSPECTOR_PORT", "8765") or "8765")
        )
        if not (1 <= port <= 65535):
            raise ConfigError(f"INSPECTOR_PORT={port} out of range 1..65535.")

        dsh_root = Path(raw_dsh_root) if raw_dsh_root else None
        dsh_data_dir = Path(raw_data_dir) if raw_data_dir else None

        # Post-check: ensure env_file wasn't inside DSH_ROOT declared in the env file itself.
        if env_file is not None:
            resolved_env = env_file.resolve()
            for declared in (dsh_root, dsh_data_dir):
                if declared is not None and _is_within(resolved_env, declared):
                    raise ConfigError(
                        f"Refusing to load .env file inside protected DSH directory: {resolved_env}"
                    )

        api_key = merged.get("INSPECTOR_API_KEY")
        if api_key is not None:
            api_key = api_key.strip() or None

        max_chars_raw = merged.get("INSPECTOR_MAX_RESPONSE_CHARS", "").strip()
        if max_chars_raw:
            try:
                max_response_chars = int(max_chars_raw)
            except ValueError as exc:
                raise ConfigError(
                    f"Invalid INSPECTOR_MAX_RESPONSE_CHARS={max_chars_raw!r}."
                ) from exc
            if not (MIN_MAX_RESPONSE_CHARS <= max_response_chars <= MAX_MAX_RESPONSE_CHARS):
                raise ConfigError(
                    f"INSPECTOR_MAX_RESPONSE_CHARS must be between "
                    f"{MIN_MAX_RESPONSE_CHARS} and {MAX_MAX_RESPONSE_CHARS}."
                )
        else:
            max_response_chars = DEFAULT_MAX_RESPONSE_CHARS

        return cls(
            dsh_root=dsh_root,
            dsh_data_dir=dsh_data_dir,
            profile_path=Path(raw_profile),
            prompt_mode=_parse_prompt_mode(raw_prompt_mode),
            host=host,
            port=port,
            api_key=api_key,
            max_response_chars=max_response_chars,
            _prompt_mode_locked=prompt_mode_override is not None,
        )

    def validate_paths(self) -> None:
        """Validate that configured DSH directories and profile file exist."""
        if self.dsh_root is None:
            raise ConfigError("DSH_ROOT is required and must point to the DSH directory.")
        if not self.dsh_root.exists() or not self.dsh_root.is_dir():
            raise ConfigError(
                f"DSH_ROOT does not exist or is not a directory: {self.dsh_root}"
            )
        if self.dsh_data_dir is not None:
            if not self.dsh_data_dir.exists() or not self.dsh_data_dir.is_dir():
                raise ConfigError(
                    f"DSH_DATA_DIR does not exist or is not a directory: {self.dsh_data_dir}"
                )
        if not self.profile_path.exists() or not self.profile_path.is_file():
            raise ConfigError(
                f"DSH_PROFILE_PATH does not exist or is not a file: {self.profile_path}"
            )

    def validate_for_serve(self) -> None:
        """Fail-closed validation executed before starting Streamable HTTP service."""
        self.validate_paths()
        if self.api_key is None or len(self.api_key.strip()) == 0:
            raise ConfigError(
                "INSPECTOR_API_KEY is required and cannot be empty (fail-closed)."
            )


def _load_structured_config_mapping(path: Path) -> dict[str, Any]:
    """Safely load a YAML or JSON mapping without executing tags or mutating disk."""
    if not path.exists() or not path.is_file():
        raise ConfigError(f"Configuration file not found: {path.name}")
    try:
        raw_text = path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
    except Exception:
        raise ConfigError("Failed to parse configuration file as valid YAML/JSON.") from None
    if not isinstance(data, dict):
        raise ConfigError("Configuration root must be a mapping object.")
    return data


def _detect_legacy_v1_config(raw: dict[str, Any]) -> None:
    """Detect v0.1.0 single-profile configs and fail closed with migration guidance."""
    schema_ver = raw.get("schema_version")
    legacy_keys = {"core_configs", "plugins", "prompt_pipeline", "runtime"}
    if schema_ver == "1.0" or ("config_kind" not in raw and any(k in raw for k in legacy_keys)):
        raise LegacyConfigMigrationError(
            "Detected legacy v0.1.0 configuration (schema_version '1.0' or unsplit profile keys). "
            "v0.2.0 requires splitting into 'collector_profile' and 'mcp_server' configs "
            "(schema_version: '0.2.0'). Original file was not modified."
        )


def _summarize_validation_errors(exc: ValidationError, label: str) -> str:
    """Format Pydantic validation errors safely without echoing sensitive input values."""
    parts: list[str] = []
    for err in exc.errors()[:8]:
        loc = ".".join(str(p) for p in err.get("loc", ())) or "<root>"
        err_type = err.get("type", "validation_error")
        parts.append(f"{loc} ({err_type})")
    suffix = " ..." if len(exc.errors()) > 8 else ""
    return f"Invalid {label} configuration: {', '.join(parts)}{suffix}"


def load_collector_profile_config(path: Path) -> CollectorProfileConfig:
    """Load and strictly validate a v0.2.0 CollectorProfileConfig (YAML or JSON)."""
    raw = _load_structured_config_mapping(path)
    _detect_legacy_v1_config(raw)
    try:
        return CollectorProfileConfig.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(_summarize_validation_errors(exc, "collector_profile")) from None


def resolve_server_api_key(
    config: McpServerConfig,
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Resolve and validate INSPECTOR_API_KEY against McpServerConfig auth policy."""
    env = os.environ if environ is None else environ
    env_name = config.auth.api_key_env
    raw_token = env.get(env_name)
    token = raw_token.strip() if isinstance(raw_token, str) else ""
    if not token:
        raise ConfigError(
            f"{env_name} is required and cannot be empty (fail-closed)."
        )
    if len(token) < config.auth.min_key_length:
        raise ConfigError(
            f"{env_name} length must be >= {config.auth.min_key_length} characters (fail-closed)."
        )
    return token


def load_mcp_server_config(
    path: Path,
    *,
    environ: Mapping[str, str] | None = None,
    require_api_key: bool = False,
) -> McpServerConfig:
    """Load and strictly validate a v0.2.0 McpServerConfig (YAML or JSON)."""
    raw = _load_structured_config_mapping(path)
    _detect_legacy_v1_config(raw)
    try:
        cfg = McpServerConfig.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(_summarize_validation_errors(exc, "mcp_server")) from None
    if require_api_key:
        resolve_server_api_key(cfg, environ=environ)
    return cfg
