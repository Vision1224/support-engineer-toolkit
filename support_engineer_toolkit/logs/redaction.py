"""Deterministic, always-on redaction of credentials and personal data.

Redaction runs before truncation and before serialization. It is idempotent:
redacting an already-redacted string returns the same string, so replaying a
stream through the tool cannot corrupt placeholders or leak the original value.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from typing import Any

PLACEHOLDER_PREFIX = "[REDACTED:"

_SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "apikey",
        "access_key",
        "secret_key",
        "private_key",
        "authorization",
        "auth",
        "cookie",
        "set_cookie",
        "session",
        "session_id",
        "sessionid",
        "sid",
        "signature",
        "sig",
        "credit_card",
        "card_number",
        "cvv",
        "cvc",
        "ssn",
        "social_security_number",
        "aws_access_key_id",
        "aws_secret_access_key",
    }
)
_SENSITIVE_SUFFIXES = (
    "_password",
    "_passwd",
    "_secret",
    "_token",
    "_api_key",
    "_apikey",
    "_access_key",
    "_private_key",
    "_client_secret",
)

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_AWS_ACCESS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_GITHUB_TOKEN_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b")
_SLACK_TOKEN_RE = re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")
_GOOGLE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BEARER_RE = re.compile(r"(?i)\b(bearer)\s+([A-Za-z0-9._~+/=-]{8,})")
# ``Authorization: Basic <base64>`` and its proxies. Bearer is handled above so
# it keeps its dedicated placeholder.
_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b((?:proxy-)?authorization\s*[:=]\s*)(basic|digest|negotiate|ntlm)\s+([^\s,;]+)"
)
# ``mysql -uroot -p<password>``. Scoped to the client command so that a bare
# ``-p 8080`` (for example ``python -m http.server -p 8080``) stays readable.
_MYSQL_PASSWORD_RE = re.compile(
    r"(?i)\b((?:mysql|mysqldump|mariadb|mariadb-dump)\b[^\n]*?\s-p)(['\"]?)([^\s'\"]+)\2"
)
# ``curl -u user:password`` and ``curl --user=user:password``. The user name is
# not a secret, so it is preserved.
_CURL_USER_RE = re.compile(
    r"(?i)\b(curl\b[^\n]*?\s(?:-u\s*|--user(?:\s+|=)))([^\s:]+):(\S+)"
)
# ``--password value`` (space-separated). The ``=`` form is handled by
# ``_SECRET_KV_RE``; ``--password-file`` is deliberately not matched.
_LONG_PASSWORD_RE = re.compile(r"(?i)(--password\s+)(['\"]?)([^\s'\"]+)\2")
_BASIC_AUTH_URL_RE = re.compile(r"(?i)\b((?:https?|ftp)://)([^/\s:@]+):([^/\s@]+)@")
_SECRET_KV_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
    r"client[_-]?secret|private[_-]?key)\b(\s*[=:]\s*)(['\"]?)([^\s'\"&,;]{1,})\3"
)
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:access[_-]?token|refresh[_-]?token|id[_-]?token|token|"
    r"api[_-]?key|client[_-]?secret|password|passwd|pwd|secret|authorization|"
    r"session[_-]?id|session|sid|signature|sig|code|key|auth)=)[^&\s#]+"
)
_EMAIL_RE = re.compile(
    r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![\w.-])"
)
_SSN_RE = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")


def _placeholder(kind: str) -> str:
    return f"{PLACEHOLDER_PREFIX}{kind}]"


def _trailing_quote(value: str) -> str:
    return value[-1] if value and value[-1] in {"'", '"'} else ""


def _luhn_valid(digits: str) -> bool:
    total = 0
    parity = len(digits) % 2
    for index, char in enumerate(digits):
        value = int(char)
        if index % 2 == parity:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _redact_cards(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", match.group(0))
        if 13 <= len(digits) <= 19 and _luhn_valid(digits):
            return _placeholder("payment_card")
        return match.group(0)

    return _CARD_RE.sub(replace, text)


def is_sensitive_key(key: str) -> bool:
    """Return True when a field name conventionally holds a secret."""
    normalized = key.strip().lower().replace("-", "_")
    if normalized in _SENSITIVE_KEYS:
        return True
    return any(normalized.endswith(suffix) for suffix in _SENSITIVE_SUFFIXES)


def redact_text(text: str) -> str:
    """Redact credentials and personal data from one string."""
    if not text:
        return text
    result = _PRIVATE_KEY_RE.sub(_placeholder("private_key"), text)
    result = _AWS_ACCESS_KEY_RE.sub(_placeholder("aws_access_key_id"), result)
    result = _GITHUB_TOKEN_RE.sub(_placeholder("github_token"), result)
    result = _SLACK_TOKEN_RE.sub(_placeholder("slack_token"), result)
    result = _GOOGLE_API_KEY_RE.sub(_placeholder("google_api_key"), result)
    result = _JWT_RE.sub(_placeholder("jwt"), result)
    result = _BEARER_RE.sub(lambda m: f"{m.group(1)} {_placeholder('bearer_token')}", result)
    result = _AUTH_SCHEME_RE.sub(
        lambda m: (
            f"{m.group(1)}{m.group(2)} {_placeholder('authorization')}"
            f"{_trailing_quote(m.group(3))}"
        ),
        result,
    )
    result = _MYSQL_PASSWORD_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{_placeholder('command_password')}{m.group(2)}",
        result,
    )
    result = _CURL_USER_RE.sub(
        lambda m: (
            f"{m.group(1)}{m.group(2)}:{_placeholder('command_password')}"
            f"{_trailing_quote(m.group(3))}"
        ),
        result,
    )
    result = _LONG_PASSWORD_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{_placeholder('command_password')}{m.group(2)}",
        result,
    )
    result = _BASIC_AUTH_URL_RE.sub(lambda m: f"{m.group(1)}{_placeholder('credentials')}@", result)
    result = _SECRET_KV_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{_placeholder('secret')}{m.group(3)}",
        result,
    )
    result = _QUERY_SECRET_RE.sub(lambda m: f"{m.group(1)}{_placeholder('query_secret')}", result)
    result = _EMAIL_RE.sub(_placeholder("email"), result)
    result = _SSN_RE.sub(_placeholder("ssn"), result)
    return _redact_cards(result)


def redact_value(value: Any, *, max_depth: int = 32) -> Any:
    """Recursively redact a JSON-compatible value.

    Mappings whose key is conventionally sensitive are replaced wholesale,
    even when the value is numeric or nested. Recursion depth is bounded.
    """
    if max_depth <= 0:
        return "[TRUNCATED:depth]"
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            text_key = str(key)
            if is_sensitive_key(text_key):
                cleaned[text_key] = _placeholder("secret")
            else:
                cleaned[text_key] = redact_value(item, max_depth=max_depth - 1)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [redact_value(item, max_depth=max_depth - 1) for item in value]
    if isinstance(value, float):
        if not math.isfinite(value):
            return "NaN" if math.isnan(value) else ("Infinity" if value > 0 else "-Infinity")
        return value
    if value is None or isinstance(value, (bool, int)):
        return value
    return redact_text(str(value))


class Redactor:
    """Stateless facade used by parsers and the ingest pipeline."""

    def text(self, value: str) -> str:
        return redact_text(value)

    def value(self, value: Any) -> Any:
        return redact_value(value)

    def mapping(self, value: Mapping[str, Any]) -> dict[str, Any]:
        return redact_value(value)
