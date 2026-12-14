"""Sanitization and redaction helpers for untrusted cloud account metadata."""

from __future__ import annotations

import re
from typing import Any

_ACCOUNT_ID_RE = re.compile(r"(?<!\d)(\d{12})(?!\d)")
_SECRET_KEY_RE = re.compile(r"(AKIA|ASIA)[A-Z0-9]{16}")
_TF_IDENT_RE = re.compile(r"[^a-zA-Z0-9_-]")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_ANSI_ESC_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")

_SENSITIVE_KEY_NAMES = frozenset(
    {
        "secret",
        "secret_key",
        "aws_secret_access_key",
        "password",
        "token",
        "session_token",
        "private_key",
        "authorization",
    }
)


def sanitize_hcl_string(value: str) -> str:
    """Escape an untrusted string so it is safe inside a double-quoted HCL literal.

    Prevents HCL quote breakout, newline injection, control characters, and
    Terraform `${...}` / `%{...}` template interpolation attacks.
    """
    cleaned = _CONTROL_CHARS_RE.sub("", value)
    cleaned = cleaned.replace("\\", "\\\\")
    cleaned = cleaned.replace('"', '\\"')
    cleaned = cleaned.replace("\r\n", "\\n").replace("\n", "\\n").replace("\r", "\\n")
    # Neutralize HCL string interpolation/directive markers
    cleaned = cleaned.replace("${", "$${").replace("%{", "%%{")
    return cleaned


def sanitize_tf_identifier(value: str, fallback: str = "resource") -> str:
    """Convert an arbitrary resource name/ID into a valid Terraform resource label."""
    normalized = _TF_IDENT_RE.sub("_", value.strip()).strip("_-")
    if not normalized:
        return fallback
    if normalized[0].isdigit():
        return f"r_{normalized}"
    return normalized[:64]


def redact_account_id(account_id: str) -> str:
    """Mask an account ID for logs/sample output while keeping last 4 digits."""
    digits = account_id.strip()
    if len(digits) == 12 and digits.isdigit():
        return f"********{digits[-4:]}"
    return digits


def redact_sensitive_text(text: str) -> str:
    """Redact 12-digit cloud account IDs and AWS access key IDs from log strings."""
    masked = _SECRET_KEY_RE.sub(lambda m: f"{m.group(1)}****************", text)
    return _ACCOUNT_ID_RE.sub(lambda m: redact_account_id(m.group(1)), masked)


def sanitize_terminal_text(text: str) -> str:
    """Strip ANSI escape sequences and control characters from untrusted cloud metadata."""
    no_ansi = _ANSI_ESC_RE.sub("", text)
    return _CONTROL_CHARS_RE.sub("", no_ansi).replace("\r", " ").replace("\n", " ")


def redact_mapping(data: Any) -> Any:
    """Recursively redact sensitive keys and account/key patterns from evidence dicts."""
    if isinstance(data, dict):
        sanitized: dict[str, Any] = {}
        for key, val in data.items():
            key_str = str(key)
            if key_str.lower() in _SENSITIVE_KEY_NAMES:
                sanitized[key_str] = "***REDACTED***"
            else:
                sanitized[key_str] = redact_mapping(val)
        return sanitized
    if isinstance(data, list):
        return [redact_mapping(item) for item in data]
    if isinstance(data, str):
        return redact_sensitive_text(data)
    return data
