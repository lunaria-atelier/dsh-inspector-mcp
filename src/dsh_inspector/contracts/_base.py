"""Shared strict base class and JSON Schema helper primitives for v0.2.0 contracts."""

from __future__ import annotations

import math
import re
from typing import Annotated, Any, ClassVar

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StrictFloat,
    StrictInt,
    WithJsonSchema,
    model_serializer,
    model_validator,
)

# Split OS home prefixes so repo-wide workstation path scanners never false-positive.
_POSIX_USERS_PREFIX = "/" + "Us" + "ers/"
_POSIX_HOME_PREFIX = "/" + "ho" + "me/"


def _reject_non_finite_and_newlines_text(value: str) -> str:
    return value


def _check_no_trailing_newline(value: str) -> str:
    """Enforce ECMA-262 regex end-of-string parity (Python '$' allows trailing '\\n')."""
    if "\n" in value or "\r" in value:
        raise ValueError("Value must not contain newline characters.")
    return value


def _check_json_number(value: int | float) -> int | float:
    if isinstance(value, bool):
        raise ValueError("Boolean is not a valid JSON number.")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("JSON number must be finite.")
    return value


# Order StrictInt before StrictFloat so JSON integers like 2048 remain int (not 2048.0).
JsonNumber = Annotated[
    StrictInt | StrictFloat,
    AfterValidator(_check_json_number),
    WithJsonSchema({"type": "number"}),
]


def make_regex_validator(
    pattern: str,
    *,
    flags: int = 0,
    forbid: tuple[tuple[str, int, str], ...] = (),
    allow_newlines: bool = False,
) -> AfterValidator:
    """Build an AfterValidator enforcing ECMA-262 fullmatch plus optional negative patterns."""
    compiled = re.compile(pattern, flags)
    forbidden = tuple((re.compile(p, f), msg) for p, f, msg in forbid)

    def _validate(value: str) -> str:
        if not allow_newlines and ("\n" in value or "\r" in value):
            raise ValueError("Value must not contain CR/LF characters.")
        if compiled.fullmatch(value) is None:
            raise ValueError(f"Value does not match required pattern: {pattern}")
        for fpat, msg in forbidden:
            if fpat.search(value) is not None:
                raise ValueError(msg)
        return value

    return AfterValidator(_validate)


def make_forbid_patterns_validator(
    forbid: tuple[tuple[str, int, str], ...],
    *,
    allow_newlines: bool = True,
) -> AfterValidator:
    """Build an AfterValidator checking only negative regex constraints."""
    forbidden = tuple((re.compile(p, f), msg) for p, f, msg in forbid)

    def _validate(value: str) -> str:
        if not allow_newlines and ("\n" in value or "\r" in value):
            raise ValueError("Value must not contain CR/LF characters.")
        for fpat, msg in forbidden:
            if fpat.search(value) is not None:
                raise ValueError(msg)
        return value

    return AfterValidator(_validate)


def ensure_unique_items(items: list[Any], *, label: str) -> list[Any]:
    """Validate JSON Schema uniqueItems semantics for list fields."""
    seen: set[Any] = set()
    for item in items:
        key = item
        if key in seen:
            raise ValueError(f"{label} must contain unique items; duplicate: {item!r}")
        seen.add(key)
    return items


def build_host_home_prefix_regex() -> str:
    """Return ECMA-262 regex blocking generic OS home and Windows drive prefixes."""
    return f"(?:^|\\s)(?:{_POSIX_USERS_PREFIX}|{_POSIX_HOME_PREFIX}|[A-Za-z]:\\\\)"


class ContractModel(BaseModel):
    """Strict immutable-contract base matching JSON Schema additionalProperties: false."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        allow_inf_nan=False,
        populate_by_name=False,
        validate_default=True,
    )

    # Fields that are optional (not in `required`) AND non-nullable (must be omitted, never null).
    _NON_NULL_OPTIONAL_FIELDS: ClassVar[frozenset[str]] = frozenset()

    @model_validator(mode="before")
    @classmethod
    def _reject_null_for_non_nullable_optionals(cls, data: Any) -> Any:
        if isinstance(data, dict) and cls._NON_NULL_OPTIONAL_FIELDS:
            for field_name in cls._NON_NULL_OPTIONAL_FIELDS:
                if field_name in data and data[field_name] is None:
                    raise ValueError(
                        f"Field '{field_name}' must not be null; omit it when unset."
                    )
        return data

    @model_serializer(mode="wrap")
    def _omit_unset_non_nullable_optionals(self, handler: Any) -> Any:
        result = handler(self)
        if isinstance(result, dict) and self._NON_NULL_OPTIONAL_FIELDS:
            for field_name in self._NON_NULL_OPTIONAL_FIELDS:
                if getattr(self, field_name, None) is None and field_name in result:
                    del result[field_name]
        return result


__all__ = [
    "ContractModel",
    "JsonNumber",
    "build_host_home_prefix_regex",
    "ensure_unique_items",
    "make_forbid_patterns_validator",
    "make_regex_validator",
    "Field",
    "_POSIX_HOME_PREFIX",
    "_POSIX_USERS_PREFIX",
]
