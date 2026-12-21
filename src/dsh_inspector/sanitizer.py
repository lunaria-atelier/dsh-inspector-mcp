"""Whitelist-first config extractor and multi-layer secret/log sanitizer."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any
from urllib.parse import parse_qsl, urlsplit

# Ordered with longer substrings first purely for readability; matching is substring-based.
SENSITIVE_KEY_SUBSTRINGS: tuple[str, ...] = (
    "authorization",
    "credential",
    "signature",
    "password",
    "signing",
    "webhook",
    "session",
    "private",
    "api_key",
    "apikey",
    "passwd",
    "secret",
    "cookie",
    "bearer",
    "token",
    "auth",
    "pass",
    "cert",
    "key",
    "dsn",
)

# Prevent false positives on common architecture/budget fields ONLY when the value is safe.
EXCEPTION_WHITELIST_KEYS: frozenset[str] = frozenset(
    {
        "max_tokens",
        "prompt_tokens",
        "completion_tokens",
        "total_tokens",
        "token_budget",
        "token_limit",
        "key_name",
        "hotkey",
        "keyboard",
        "auth_mode",
        "auth_type",
        "author",
    }
)

SENSITIVE_QUERY_KEYS: frozenset[str] = frozenset(
    {
        "key",
        "api_key",
        "apikey",
        "token",
        "access_token",
        "refresh_token",
        "secret",
        "auth",
        "sig",
        "signature",
        "pass",
        "password",
        "passwd",
        "credential",
        "session",
        "cookie",
    }
)

_SAFE_ENUM_VALUE_RE = re.compile(r"^[A-Za-z0-9_.:/+ -]{1,32}$")
_ALREADY_REDACTED_RE = re.compile(r"^\[(?:REDACTED(?:_URL)?:[^\]]+|EMPTY)\]$")

# PEM private key blocks
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)

# Auth / sensitive HTTP headers in free text / logs
_AUTH_HEADER_RE = re.compile(
    r"(?i)\b((?:proxy-)?authorization\s*[:=]\s*)(?:(bearer|basic|token|digest|apikey)\s+)?([^\s\"',;\]\}]+)"
)
_OTHER_SENSITIVE_HEADER_RE = re.compile(
    r"(?i)\b(x-api-key|x-auth-token|x-access-token|set-cookie|cookie)(\s*[:=]\s*)([^\r\n;]+)"
)

# URL regex for free text
_URL_RE = re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.-]*://[^\s\"'<>\]\)}]+)")

# Vendor / credential token patterns
_VENDOR_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bwhsec_[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\b\d{6,12}:[A-Za-z0-9_-]{30,}\b"),  # Telegram bot token
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),  # JWT
)

# Inline webhook path masking patterns
_WEBHOOK_PATH_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^(/open-apis/bot/v2/hook/)[^/]+", re.IGNORECASE), r"\1<masked>"),
    (re.compile(r"^(/api/webhooks/[^/]+/)[^/]+", re.IGNORECASE), r"\1<masked>"),
    (re.compile(r"^(/services/[^/]+/[^/]+/)[^/]+", re.IGNORECASE), r"\1<masked>"),
    (re.compile(r"^(/bot)\d+:[^/]+", re.IGNORECASE), r"\1<masked>"),
    (re.compile(r"^(/(?:api/)?(?:webhooks?|hooks?)/)[^/]+", re.IGNORECASE), r"\1<masked>"),
)

# Token-level exclusions for high-entropy detection
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_GIT_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_LOWER_IDENT_RE = re.compile(r"^[a-z][a-z0-9_.-]+$")
_CANDIDATE_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_./\\+-])[A-Za-z0-9_+/~-]{30,}={0,2}(?![A-Za-z0-9_./\\=+-])"
)
_INLINE_PATH_LIKE_RE = re.compile(r"^(?:[A-Za-z]:)?[\\/]?[A-Za-z0-9_.-]+(?:[\\/][A-Za-z0-9_.-]+)+$")

# Sensitive key/value pairs embedded in log lines
_LOG_JSON_KV_RE = re.compile(
    r'(?i)(["\']?(?:api[_-]?key|apikey|secret|token|access[_-]?token|refresh[_-]?token|'
    r'password|passwd|client[_-]?secret|signing[_-]?secret|private[_-]?key|dsn|cookie|'
    r'credential|webhook[_-]?url|callback[_-]?token)["\']?\s*[:=]\s*)'
    r'("([^"\\]|\\.)*"|\'([^\'\\]|\\.)*\'|[^\s,;\}\]]+)'
)

# Suspected chat payload / request / response bodies in logs
_LOG_CHAT_BODY_FIELD_RE = re.compile(
    r'(?i)(["\']?(?:messages|chat_history|conversation|request_body|response_body|prompt_body)["\']?\s*[:=]\s*)'
    r'(\[.*\]|\{.*\}|"[^"]*"|\'[^\']*\'|[^\r\n]+)'
)
_LOG_CONTENT_FIELD_RE = re.compile(
    r'(?i)(["\'](?:content|prompt|system_prompt|user_message)["\']\s*:\s*)("([^"\\]|\\.)*"|\'([^\'\\]|\\.)*\')'
)


def _normalize_key(key: str) -> str:
    return key.strip().lower().replace("-", "_")


def _redact_configured(value: str) -> str:
    return f"[REDACTED:configured, len={len(value)}]"


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_sensitive_key_name(key: str) -> bool:
    norm = _normalize_key(key)
    return any(sub in norm for sub in SENSITIVE_KEY_SUBSTRINGS)


def _is_exception_key(key: str) -> bool:
    return _normalize_key(key) in EXCEPTION_WHITELIST_KEYS


def _is_safe_exception_value(value: Any) -> bool:
    if isinstance(value, bool | int | float):
        return True
    if value is None:
        return True
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if stripped == "":
        return True
    if len(stripped) > 32:
        return False
    if not _SAFE_ENUM_VALUE_RE.match(stripped):
        return False
    if _contains_secret_signature(stripped):
        return False
    return True


def _contains_secret_signature(text: str) -> bool:
    if _PEM_BLOCK_RE.search(text):
        return True
    if _AUTH_HEADER_RE.search(text):
        return True
    for pattern in _VENDOR_PATTERNS:
        if pattern.search(text):
            return True
    for match in _URL_RE.finditer(text):
        _, is_sensitive = _inspect_and_mask_url(match.group(1), force_mask=False, mask_all_query=False)
        if is_sensitive:
            return True
    return is_high_entropy_secret(text)


def is_high_entropy_secret(token: str) -> bool:
    """Return True if a token looks like an unlabelled high-entropy credential."""
    if not isinstance(token, str):
        return False
    stripped = token.strip()
    if len(stripped) < 32:
        return False
    if any(ch.isspace() for ch in stripped):
        return False
    if _ALREADY_REDACTED_RE.match(stripped):
        return False
    if stripped.startswith("[REDACTED"):
        return False
    if "://" in stripped:
        return False
    if _UUID_RE.match(stripped):
        return False
    if _GIT_SHA40_RE.match(stripped):
        return False
    if _INLINE_PATH_LIKE_RE.match(stripped):
        return False
    if _LOWER_IDENT_RE.match(stripped):
        return False

    # Pure hex secret (e.g. 32-byte key hex or 64-char digest/token), excluding exact 40-char SHA.
    if _HEX_RE.match(stripped):
        return _shannon_entropy(stripped) >= 3.65

    char_classes = sum(
        [
            any(ch.islower() for ch in stripped),
            any(ch.isupper() for ch in stripped),
            any(ch.isdigit() for ch in stripped),
            any(not ch.isalnum() for ch in stripped),
        ]
    )
    if char_classes >= 2 and _shannon_entropy(stripped) >= 4.0:
        return True
    return False


def _mask_webhook_path(path: str) -> tuple[str, bool]:
    for pattern, repl in _WEBHOOK_PATH_PATTERNS:
        new_path, count = pattern.subn(repl, path, count=1)
        if count:
            return new_path, True
    return path, False


def _inspect_and_mask_url(
    url_str: str,
    *,
    force_mask: bool = False,
    mask_all_query: bool = False,
) -> tuple[str, bool]:
    """Inspect a URL and return (placeholder_or_original, was_masked)."""
    # Strip trailing sentence punctuation that regexes may capture in logs.
    trailing = ""
    raw = url_str
    while raw and raw[-1] in ".,;:!?)":
        trailing = raw[-1] + trailing
        raw = raw[:-1]

    try:
        parsed = urlsplit(raw)
    except ValueError:
        return f"[REDACTED_URL:<invalid>]{trailing}", True

    if not parsed.scheme or not parsed.netloc:
        if force_mask:
            return f"[REDACTED_URL:<masked>]{trailing}", True
        return url_str, False

    has_userinfo = "@" in parsed.netloc
    host_port = parsed.netloc.rsplit("@", 1)[-1]
    masked_path, is_webhook = _mask_webhook_path(parsed.path or "")

    # Inspect query string
    has_sensitive_query = False
    query_pairs = parse_qsl(parsed.query, keep_blank_values=True) if parsed.query else []
    if parsed.query:
        for q_key, q_val in query_pairs:
            norm_q = _normalize_key(q_key)
            if (
                mask_all_query
                or norm_q in SENSITIVE_QUERY_KEYS
                or _is_sensitive_key_name(norm_q)
                or _contains_secret_signature(q_val)
            ):
                has_sensitive_query = True
                break

    should_mask = force_mask or has_userinfo or is_webhook or has_sensitive_query
    if not should_mask:
        return url_str, False

    skeleton = f"{parsed.scheme}://{host_port}{masked_path}"
    if (has_sensitive_query or (force_mask and parsed.query)) and "<masked>" not in skeleton:
        skeleton = f"{skeleton}?<masked>"
    elif force_mask and not masked_path and not parsed.query:
        skeleton = f"{parsed.scheme}://{host_port}/<masked>"
    elif is_webhook and "<masked>" not in skeleton:
        skeleton = f"{skeleton}/<masked>"

    return f"[REDACTED_URL:{skeleton}]{trailing}", True


def sanitize_url(url_str: str, *, force_mask: bool = True, mask_all_query: bool = False) -> str:
    """Redact credentials, webhook tokens, and sensitive query parameters in a URL."""
    masked, _ = _inspect_and_mask_url(
        url_str,
        force_mask=force_mask,
        mask_all_query=mask_all_query,
    )
    return masked


def sanitize_core_base_url(value: Any) -> Any:
    """Normalize a core config base_url to scheme://host[:port] without userinfo/query."""
    if value is None or (isinstance(value, str) and value.strip() == ""):
        return "[EMPTY]"
    if not isinstance(value, str):
        return sanitize_data(value)
    stripped = value.strip()
    try:
        parsed = urlsplit(stripped)
    except ValueError:
        return "[REDACTED_URL:<invalid>]"
    if not parsed.scheme or not parsed.netloc:
        return sanitize_text(stripped)
    has_userinfo = "@" in parsed.netloc
    has_query = bool(parsed.query)
    _, is_webhook = _mask_webhook_path(parsed.path or "")
    host_port = parsed.netloc.rsplit("@", 1)[-1]
    clean = f"{parsed.scheme}://{host_port}"
    if has_userinfo or has_query or is_webhook:
        return f"[REDACTED_URL:{clean}]"
    return clean


def _replace_high_entropy_tokens(text: str) -> str:
    # Avoid touching already-redacted placeholders.
    segments = re.split(r"(\[(?:REDACTED(?:_URL)?:[^\]]+|EMPTY)\])", text)
    out: list[str] = []
    for seg in segments:
        if _ALREADY_REDACTED_RE.match(seg):
            out.append(seg)
            continue

        def _repl(match: re.Match[str]) -> str:
            tok = match.group(0)
            if is_high_entropy_secret(tok):
                return f"[REDACTED:high_entropy, len={len(tok)}]"
            return tok

        out.append(_CANDIDATE_TOKEN_RE.sub(_repl, seg))
    return "".join(out)


def sanitize_text(text: str, *, mask_all_query_urls: bool = False) -> str:
    """Apply multi-layer credential, URL, header, and high-entropy redaction to text."""
    if not text:
        return text

    result = _PEM_BLOCK_RE.sub(
        lambda m: f"[REDACTED:private_key, len={len(m.group(0))}]",
        text,
    )

    result = _AUTH_HEADER_RE.sub(
        lambda m: (
            f"{m.group(1)}{m.group(2) + ' ' if m.group(2) else ''}"
            f"{_redact_configured(m.group(3))}"
        ),
        result,
    )
    result = _OTHER_SENSITIVE_HEADER_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{_redact_configured(m.group(3).strip())}",
        result,
    )

    # Mask URLs before vendor/high-entropy passes so URL skeletons stay readable.
    result = _URL_RE.sub(
        lambda m: _inspect_and_mask_url(
            m.group(1),
            force_mask=False,
            mask_all_query=mask_all_query_urls,
        )[0],
        result,
    )

    for pattern in _VENDOR_PATTERNS:
        result = pattern.sub(lambda m: _redact_configured(m.group(0)), result)

    result = _replace_high_entropy_tokens(result)
    return result


def sanitize_log_line(line: str) -> str:
    """Aggressively scrub a single log line (headers, URLs, secrets, and chat payloads)."""
    if not line:
        return line

    # Strip chat request/response bodies first so private user text never survives.
    cleaned = _LOG_CHAT_BODY_FIELD_RE.sub(r"\1[REDACTED:chat_body]", line)
    cleaned = _LOG_CONTENT_FIELD_RE.sub(r'\1"[REDACTED:chat_content]"', cleaned)

    # Scrub inline key=value or JSON secret pairs.
    def _mask_kv(match: re.Match[str]) -> str:
        prefix = match.group(1)
        raw_val = match.group(2)
        inner = raw_val
        quote = ""
        if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ('"', "'"):
            quote = raw_val[0]
            inner = raw_val[1:-1]
        if _ALREADY_REDACTED_RE.match(inner):
            return match.group(0)
        if inner.strip() == "":
            return f"{prefix}{quote}[EMPTY]{quote}"
        if "://" in inner:
            masked_url = sanitize_url(inner, force_mask=True, mask_all_query=True)
            return f"{prefix}{quote}{masked_url}{quote}"
        return f"{prefix}{quote}{_redact_configured(inner)}{quote}"

    cleaned = _LOG_JSON_KV_RE.sub(_mask_kv, cleaned)

    # In logs, mask ALL URL query parameters unconditionally (plus creds & webhooks).
    cleaned = sanitize_text(cleaned, mask_all_query_urls=True)
    return cleaned


def _redact_sensitive_value(key: str, value: Any) -> Any:
    if value is None:
        return "[EMPTY]"
    if isinstance(value, str):
        stripped = value.strip()
        if stripped == "":
            return "[EMPTY]"
        # Keep sanitization idempotent across defense-in-depth second passes.
        if _ALREADY_REDACTED_RE.match(stripped):
            return stripped
        norm_key = _normalize_key(key)
        if "://" in stripped and any(tag in norm_key for tag in ("url", "webhook", "dsn", "uri", "endpoint", "proxy")):
            return sanitize_url(stripped, force_mask=True, mask_all_query=True)
        if "://" in stripped:
            masked, was_masked = _inspect_and_mask_url(stripped, force_mask=True, mask_all_query=True)
            if was_masked:
                return masked
        return _redact_configured(value)
    if isinstance(value, list):
        return "[EMPTY]" if len(value) == 0 else _redact_configured(f"list[{len(value)}]")
    if isinstance(value, dict):
        # Preserve dict structure only if explicitly empty; otherwise summarize safely.
        return "[EMPTY]" if len(value) == 0 else _redact_configured(f"dict[{len(value)}]")
    return _redact_configured(str(value))


def sanitize_data(obj: Any, *, _parent_key: str | None = None) -> Any:
    """Recursively sanitize dicts, lists, and scalar values for external MCP responses."""
    if isinstance(obj, dict):
        sanitized: dict[str, Any] = {}
        for raw_key, value in obj.items():
            key_str = str(raw_key)
            norm_key = _normalize_key(key_str)

            # Exception whitelist keys stay readable ONLY if value is safe.
            if _is_exception_key(key_str):
                if _is_safe_exception_value(value):
                    sanitized[key_str] = value
                else:
                    sanitized[key_str] = _redact_sensitive_value(key_str, value)
                continue

            # Sensitive key matching (case-insensitive substring).
            if _is_sensitive_key_name(key_str):
                # If a sensitive-named key holds a nested config dict (e.g. `auth: {mode: ...}`),
                # recurse only when it looks like a small structured section; wait—still safer to
                # redact values inside or redact whole secret maps!
                if isinstance(value, dict) and norm_key in {"auth", "session", "signing", "webhook"}:
                    nested_out: dict[str, Any] = {}
                    for nk, nv in value.items():
                        nk_str = str(nk)
                        if _is_exception_key(nk_str) and _is_safe_exception_value(nv):
                            nested_out[nk_str] = nv
                        elif nk_str.lower() in {"enabled", "mode", "type", "header", "timeout"} and _is_safe_exception_value(nv):
                            nested_out[nk_str] = nv
                        else:
                            nested_out[nk_str] = _redact_sensitive_value(nk_str, nv)
                    sanitized[key_str] = nested_out
                else:
                    sanitized[key_str] = _redact_sensitive_value(key_str, value)
                continue

            # Proxy URL fields are sensitive if they contain credentials or query strings.
            if "proxy" in norm_key and isinstance(value, str) and "://" in value:
                sanitized[key_str] = sanitize_url(value, force_mask=False, mask_all_query=True)
                continue

            sanitized[key_str] = sanitize_data(value, _parent_key=key_str)
        return sanitized

    if isinstance(obj, list):
        return [sanitize_data(item, _parent_key=_parent_key) for item in obj]

    if isinstance(obj, tuple):
        return [sanitize_data(item, _parent_key=_parent_key) for item in obj]

    if isinstance(obj, str):
        if _ALREADY_REDACTED_RE.match(obj):
            return obj
        return sanitize_text(obj)

    return obj


def extract_whitelisted_core_config(
    raw: dict[str, Any],
    whitelist_keys: list[str],
) -> tuple[dict[str, Any], list[str]]:
    """Extract only whitelisted keys from a core config dict, returning (data, omitted_keys).

    Applies base_url host normalization and recursive sanitization on extracted values.
    """
    allowed = {_normalize_key(k) for k in whitelist_keys}
    extracted: dict[str, Any] = {}
    omitted_keys: list[str] = []

    for raw_key, value in raw.items():
        key_str = str(raw_key)
        norm_key = _normalize_key(key_str)
        if norm_key not in allowed:
            omitted_keys.append(key_str)
            continue

        if norm_key == "base_url":
            extracted[key_str] = sanitize_core_base_url(value)
        elif norm_key in {"providers", "models", "router", "routing"} and isinstance(value, dict):
            # Preserve nested provider/model structure while normalizing any nested base_url
            # and sanitizing all credentials.
            extracted[key_str] = _normalize_nested_base_urls(sanitize_data(value), value)
        else:
            extracted[key_str] = sanitize_data(value)

    return extracted, sorted(omitted_keys)


def _normalize_nested_base_urls(sanitized_obj: Any, original_obj: Any) -> Any:
    if isinstance(sanitized_obj, dict) and isinstance(original_obj, dict):
        out: dict[str, Any] = {}
        for k, v in sanitized_obj.items():
            orig_v = original_obj.get(k)
            if _normalize_key(str(k)) == "base_url":
                out[k] = sanitize_core_base_url(orig_v)
            else:
                out[k] = _normalize_nested_base_urls(v, orig_v)
        return out
    return sanitized_obj
