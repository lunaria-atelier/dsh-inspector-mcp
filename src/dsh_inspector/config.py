"""Runtime environment loading and fail-closed startup configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

PromptMode = Literal["metadata", "summary"]
VALID_PROMPT_MODES: tuple[PromptMode, ...] = ("metadata", "summary")
DEFAULT_MAX_RESPONSE_CHARS = 12_000


class ConfigError(ValueError):
    """Raised when runtime configuration is missing, unsafe, or invalid."""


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
            if max_response_chars < 500:
                raise ConfigError("INSPECTOR_MAX_RESPONSE_CHARS must be >= 500.")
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
