"""Unit tests for whitelist extraction, secret/URL/log sanitization, and false-positive guards."""

from __future__ import annotations

from dsh_inspector.sanitizer import (
    extract_whitelisted_core_config,
    is_high_entropy_secret,
    sanitize_data,
    sanitize_log_line,
    sanitize_text,
)


def test_nested_structured_redaction_and_empty_placeholders() -> None:
    payload = {
        "model": "deepseek-chat",
        "enabled": True,
        "provider": {
            "api_key": "sk-testnestedsecret1234567890abcd",
            "backup_token": "",
            "signing_secret": None,
            "nested": {
                "client_credential": "top-secret-cred-val",
                "cookie": "sid=abc123def456",
                "safe_count": 42,
            },
        },
        "items": [
            {"password": "MyPassword!99"},
            {"note": "normal architecture flag"},
        ],
    }

    result = sanitize_data(payload)

    assert result["model"] == "deepseek-chat"
    assert result["enabled"] is True
    assert result["provider"]["api_key"] == "[REDACTED:configured, len=33]"
    assert result["provider"]["backup_token"] == "[EMPTY]"
    assert result["provider"]["signing_secret"] == "[EMPTY]"
    assert result["provider"]["nested"]["client_credential"] == "[REDACTED:configured, len=19]"
    assert result["provider"]["nested"]["cookie"] == "[REDACTED:configured, len=16]"
    assert result["provider"]["nested"]["safe_count"] == 42
    assert result["items"][0]["password"] == "[REDACTED:configured, len=13]"
    assert result["items"][1]["note"] == "normal architecture flag"


def test_exception_whitelist_keys_preserved_unless_value_is_secret() -> None:
    payload = {
        "max_tokens": 8192,
        "prompt_tokens": 1200,
        "completion_tokens": 512,
        "token_budget": 32000,
        "token_limit": 64000,
        "key_name": "primary_router",
        "hotkey": "Ctrl+Shift+P",
        "keyboard": "ansi",
        "auth_mode": "bearer",
        "auth_type": "none",
        # Secret value smuggled inside an exception key MUST still be redacted.
        "auth_mode_leak": "sk-smuggledsecret1234567890abcdef",
        "model": "deepseek-reasoner",
    }
    result = sanitize_data(payload)
    assert result["max_tokens"] == 8192
    assert result["prompt_tokens"] == 1200
    assert result["completion_tokens"] == 512
    assert result["token_budget"] == 32000
    assert result["token_limit"] == 64000
    assert result["key_name"] == "primary_router"
    assert result["hotkey"] == "Ctrl+Shift+P"
    assert result["keyboard"] == "ansi"
    assert result["auth_mode"] == "bearer"
    assert result["auth_type"] == "none"
    assert result["model"] == "deepseek-reasoner"

    smuggled = sanitize_data({"auth_mode": "sk-smuggledsecret1234567890abcdef"})
    assert smuggled["auth_mode"].startswith("[REDACTED:configured, len=")
    assert "sk-smuggled" not in smuggled["auth_mode"]


def test_vendor_prefixes_jwt_and_pem_redaction() -> None:
    samples = [
        "sk-proj-1234567890abcdefABCDEF",
        "ghp_1234567890abcdefghij1234567890",
        "github_pat_1234567890abcdefghij123456",
        "AIzaSyD1234567890abcdefghij12345",
        "xoxb-1234567890-abcdef-secret",
        "AKIAIOSFODNN7EXAMPLE",
        "whsec_abcdef1234567890SECRET",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    ]
    for secret in samples:
        redacted = sanitize_text(f"leaked={secret}")
        assert secret not in redacted, f"Secret leaked: {secret} -> {redacted}"
        assert "[REDACTED:configured, len=" in redacted

    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAtestkeydata\n"
        "-----END RSA PRIVATE KEY-----"
    )
    redacted_pem = sanitize_text(pem)
    assert "MIIEowIBAAKCAQEA" not in redacted_pem
    assert "[REDACTED:private_key," in redacted_pem


def test_urls_proxy_credentials_and_webhooks() -> None:
    proxy_url = "http://proxyuser:CorpPass123@proxy.corp.local:3128/api?token=secret123"
    out_proxy = sanitize_text(proxy_url)
    assert "proxyuser" not in out_proxy
    assert "CorpPass123" not in out_proxy
    assert "secret123" not in out_proxy
    assert out_proxy == "[REDACTED_URL:http://proxy.corp.local:3128/api?<masked>]"

    feishu = "https://open.feishu.cn/open-apis/bot/v2/hook/9f8e7d6c-feishu-secret-token"
    out_feishu = sanitize_text(feishu)
    assert "9f8e7d6c" not in out_feishu
    assert out_feishu == "[REDACTED_URL:https://open.feishu.cn/open-apis/bot/v2/hook/<masked>]"

    discord = "https://discord.com/api/webhooks/123456/AbCdEfGhIjKlMnOpQrSt"
    out_discord = sanitize_text(discord)
    assert "AbCdEfGhIjKlMnOpQrSt" not in out_discord
    assert out_discord == "[REDACTED_URL:https://discord.com/api/webhooks/123456/<masked>]"

    slack = "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXX"
    out_slack = sanitize_text(slack)
    assert "XXXXXXXXXXXXXXXXXXXX" not in out_slack
    assert out_slack == "[REDACTED_URL:https://hooks.slack.com/services/T00000000/B00000000/<masked>]"

    telegram = "https://api.telegram.org/bot12345678:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/sendMessage"
    out_tg = sanitize_text(telegram)
    assert "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw" not in out_tg
    assert out_tg == "[REDACTED_URL:https://api.telegram.org/bot<masked>/sendMessage]"


def test_high_entropy_detection_and_exclusions() -> None:
    secret = "aB9kL2mN8pQ4rS7tU1vW5xY3zC6dE0fG8hJ2"
    assert is_high_entropy_secret(secret) is True
    assert sanitize_text(f"sig={secret}") == f"sig=[REDACTED:high_entropy, len={len(secret)}]"

    # Must NOT false-positive on UUID, 40-char Git SHA, file paths, or plain identifiers.
    assert is_high_entropy_secret("550e8400-e29b-41d4-a716-446655440000") is False
    assert is_high_entropy_secret("b3af50df40027c50c87b74f0581346634e027d63") is False
    assert is_high_entropy_secret("src/dsh_inspector/collectors/prompt_pipeline.py") is False
    assert is_high_entropy_secret("plugins.router_guard.fallback_handler_v2") is False


def test_log_line_scrubs_headers_urls_secrets_and_chat_body() -> None:
    lines = [
        "2026-12-21T01:57:22Z ERROR auth Authorization: Bearer mySecretBearerTokenValue12345",
        '    url=http://user:pw@proxy.internal:8080/v1?foo=bar&baz=123',
        '    request_body={"messages": [{"role": "user", "content": "PRIVATE_CHAT_TEXT"}]}',
        '    api_key="sk-logsecret1234567890abcdef"',
    ]
    scrubbed = "\n".join(sanitize_log_line(line) for line in lines)
    for forbidden in (
        "mySecretBearerTokenValue12345",
        "user:pw",
        "foo=bar",
        "baz=123",
        "PRIVATE_CHAT_TEXT",
        "sk-logsecret1234567890abcdef",
    ):
        assert forbidden not in scrubbed
    assert "[REDACTED:chat_body]" in scrubbed
    assert "[REDACTED_URL:http://proxy.internal:8080/v1?<masked>]" in scrubbed


def test_core_config_whitelist_and_base_url_normalization() -> None:
    raw = {
        "version": "1.4.2",
        "default_model": "deepseek-chat",
        "base_url": "https://user:pass@api.deepseek.com/v1?token=abc",
        "max_tokens": 8192,
        "providers": {
            "deepseek": {
                "base_url": "https://api.deepseek.com/v1?api_key=leak",
                "api_key": "sk-providersecret1234567890abcd",
            }
        },
        "internal_notes": "do not expose",
        "master_secret": "never expose",
    }
    extracted, omitted = extract_whitelisted_core_config(
        raw,
        ["version", "default_model", "base_url", "max_tokens", "providers"],
    )
    assert omitted == ["internal_notes", "master_secret"]
    assert extracted["version"] == "1.4.2"
    assert extracted["base_url"] == "[REDACTED_URL:https://api.deepseek.com]"
    assert extracted["providers"]["deepseek"]["base_url"] == "[REDACTED_URL:https://api.deepseek.com]"
    assert extracted["providers"]["deepseek"]["api_key"] == "[REDACTED:configured, len=31]"
    assert "internal_notes" not in extracted
    assert "master_secret" not in extracted
