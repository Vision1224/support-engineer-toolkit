"""Deterministic, always-on redaction of credentials and personal data.

Redaction runs before truncation and before serialization. It is idempotent:
redacting an already-redacted string returns the same string, so replaying a
stream through the tool cannot corrupt placeholders or leak the original value.
"""

from __future__ import annotations

import base64
import binascii
import math
import re
from collections.abc import Mapping
from typing import Any

PLACEHOLDER_PREFIX = "[REDACTED:"

_SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pass",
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
        "passphrase",
        "credential",
        "credentials",
        "authorization",
        "auth",
        "basic_auth",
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
    "_pass",
    "_passphrase",
    "_secret",
    "_token",
    "_api_key",
    "_apikey",
    "_access_key",
    "_private_key",
    "_client_secret",
    "_credential",
    "_credentials",
)
_SENSITIVE_NAME_TOKENS = (
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "accesskey",
    "accountkey",
    "sharedaccesskey",
    "privatekey",
    "credential",
    "basicauth",
)
_COOKIE_ATTRIBUTES = frozenset(
    {
        "path",
        "domain",
        "expires",
        "max-age",
        "secure",
        "httponly",
        "samesite",
        "priority",
        "partitioned",
        "comment",
        "version",
    }
)
_QUERY_SECRET_KEYS = frozenset(
    {
        "access_token",
        "refresh_token",
        "id_token",
        "token",
        "api_key",
        "apikey",
        "private_key",
        "client_secret",
        "password",
        "passwd",
        "pass",
        "pwd",
        "secret",
        "authorization",
        "session_id",
        "session",
        "sid",
        "signature",
        "sig",
        "auth",
        "code",
        "key",
        "x_amz_signature",
        "x_amz_credential",
        "x_amz_security_token",
        "x_goog_signature",
        "x_goog_credential",
        "x_goog_security_token",
    }
)
_AMBIGUOUS_QUERY_KEYS = frozenset({"code", "key"})
_STATUS_VALUES = frozenset(
    {
        "active",
        "closed",
        "disabled",
        "ended",
        "enabled",
        "error",
        "expired",
        "failure",
        "inactive",
        "invalid",
        "none",
        "ok",
        "open",
        "pending",
        "running",
        "started",
        "stopped",
        "success",
        "unknown",
        "valid",
    }
)
_VALUE_ENDS_AT_WHITESPACE_KEYS = frozenset(
    {"session", "session_id", "sessionid", "sid"}
)
_SMALL_NUMBER_KEYS = frozenset(
    {"pass", "sid", "session", "session_id", "sessionid"}
)
_NON_SECRET_KEY_SUFFIXES = tuple(
    f"_{suffix}"
    for suffix in (
        "count",
        "total",
        "size",
        "length",
        "limit",
        "enabled",
        "flag",
        "ttl",
        "expiry",
        "expires",
        "timeout",
        "type",
        "name",
        "file",
    )
)

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:PGP )?[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?"
    r"(?:-----END (?:PGP )?[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)",
    re.DOTALL | re.IGNORECASE,
)
_AWS_ACCESS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_AWS_SECRET_RE = re.compile(r"(?i)\b(secret)\s+([A-Za-z0-9/+=]{40,})(?![A-Za-z0-9/+=])")
_GITHUB_TOKEN_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b")
_SLACK_TOKEN_RE = re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")
_GOOGLE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")
_STRIPE_KEY_RE = re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{8,}\b")
_OPENAI_KEY_RE = re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b")
_SLACK_WEBHOOK_RE = re.compile(
    r"(?i)(https://hooks\.slack\.com/(?:services|workflows)/)[^\s'\"<>]+"
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BEARER_RE = re.compile(r"(?i)\b(bearer)\s+([A-Za-z0-9._~+/=-]{8,})")
# ``Authorization: Basic <base64>`` and its proxies. Bearer is handled above so
# it keeps its dedicated placeholder.
_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b((?:proxy-)?authorization\s*[:=]\s*)(basic|digest|negotiate|ntlm|token)\s+([^\s,;]+)"
)
# Standalone ``Basic <base64>``, such as ``curl -H 'Basic ...'``. The token
# must decode to ``user:password`` so ordinary prose like ``basic
# authentication`` is not touched.
_BASIC_CREDENTIAL_RE = re.compile(
    r"(?i)\b(basic)\s+([A-Za-z0-9+/]{4,}={0,2})(?![A-Za-z0-9+/=])"
)
_AUTH_VALUE_SCHEME_RE = re.compile(r"(?i)^(?:basic|digest|negotiate|ntlm|token|bearer)\b")
# ``mysql -p...``, ``sshpass -p...``, and login-tool ``-p``/``--password``
# flags. Scoped to these commands so that a bare ``-p 8080`` (for example
# ``python -m http.server -p 8080``) stays readable.
_COMMAND_PASSWORD_RE = re.compile(
    r"(?i)\b((?:mysql|mysqldump|mariadb|mariadb-dump|sshpass|psexec|az\s+login|"
    r"docker\s+login|podman\s+login|helm(?:\s+registry)?\s+login)"
    r"\b[^\n]*?\s)(?P<flag>(?-i:-p)(?:\s+|=)?|--password(?:\s+|=))"
    r"(['\"]?)([^\s'\"]+)\3"
)
# ``curl -u user:password`` and ``curl --user=user:password``. The user name is
# not a secret, so it is preserved.
_CURL_USER_RE = re.compile(
    r"(?i)\b(curl\b[^\n]*?\s(?:-u\s*|--user(?:\s+|=)))([^\s:]+):(\S+)"
)
# ``--password value`` (space-separated) for tools not in the command list.
# The ``=`` form is handled by ``_SECRET_KV_RE``; ``--password-file`` is
# deliberately not matched.
_LONG_PASSWORD_RE = re.compile(r"(?i)(--password\s+)(['\"]?)([^\s'\"]+)\2")
# ``kubectl create secret ... --from-literal=ANYKEY=VALUE``. Any key holds a
# secret here, so the key is preserved and only the value is replaced.
_FROM_LITERAL_RE = re.compile(
    r"(?i)(--from-literal(?:=|\s+))(['\"]?)([A-Za-z0-9_.-]+)=([^\s'\"]+)\2"
)
# ``htpasswd -b FILE USER PASSWORD``.
_HTPASSWD_RE = re.compile(
    r"(?i)\b(htpasswd\b[^\n]*?\s-b\b[^\n]*?\s)(['\"]?)([^\s'\"]+)([ \t]*)(?=\r?\n|$)"
)
# ``net use \\srv\share PASSWORD /user:name``.
_NET_USE_RE = re.compile(
    r"(?i)\b(net\s+use\b[^\n]*?\\\\[^\s]+\s+)(?!(?:[/-]|$))(['\"]?)([^\s'\"]+)\2"
)
# PowerShell ``ConvertTo-SecureString 'VALUE' -AsPlainText``.
_CONVERT_SECURE_RE = re.compile(
    r"(?i)(ConvertTo-SecureString\s+)(['\"])(.*?)\2(\s+-AsPlainText\b)"
)
# ``openssl ... -passout pass:VALUE`` and ``-passin pass:VALUE``.
_OPENSSL_PASS_RE = re.compile(
    r"(?i)(?<!\w)(-passout|-passin)(\s+pass:)(['\"]?)([^\s'\"]+)\3"
)
# ``echo VALUE | docker login --password-stdin``.
_ECHO_STDIN_RE = re.compile(
    r"(?i)(\becho(?:\s+-[A-Za-z]+)*\s+)(['\"]?)([^\s|'\"]+)\2"
    r"(\s*\|\s*(?:docker|podman)\s+login\b[^\n]*--password-stdin)"
)
# Percent-encoded ``password%3DVALUE`` and fully encoded ``...%26pass%3D...``.
_ENCODED_KV_RE = re.compile(
    r"(?i)(^|[?&;,\s]|%26)((?:password|passwd|pass|pwd|secret|token|api[_-]?key|"
    r"client[_-]?secret|private[_-]?key)(?:%3D|%3A))([^&\s'\"]+)"
)
# AWS and Google cloud signature parameters, in query or header form.
_CLOUD_SIGNATURE_RE = re.compile(
    r"(?i)\b(X-Amz-(?:Signature|Credential|Security-Token)|"
    r"X-Goog-(?:Signature|Credential|Security-Token))"
    r"(\s*[=:]\s*)(['\"]?)([^\s'\"&,#]+)\3"
)
# YAML Secret documents. The line scanner below tracks ``kind: Secret`` and the
# ``data``/``stringData`` blocks so arbitrary data keys are redacted.
_YAML_KIND_RE = re.compile(r"(?i)^(\s*)kind:\s*(.*?)\s*$")
_YAML_DATA_RE = re.compile(r"(?i)^(\s*)(data|stringData):\s*(?:#.*)?$")
_YAML_EMPTY_VALUE_RE = re.compile(
    r"^([ \t]*)([A-Za-z_][A-Za-z0-9_-]*)[ \t]*:[ \t]*(?:&[A-Za-z0-9_-]+[ \t]*)?(?:#.*)?$"
)
_YAML_MAPPING_LINE_RE = re.compile(
    r"^[ \t]*[A-Za-z_][A-Za-z0-9_-]*[ \t]*:[ \t]+\S"
)
_YAML_ENTRY_RE = re.compile(r"^(\s*)([^:\s][^:]*)(:\s*)(.*?)(\s*)$")
_YAML_BLOCK_RE = re.compile(
    r"^(?P<indent>[ \t]*)(?P<dash>-\s+)?"
    r"(?P<key>[A-Za-z_][A-Za-z0-9_-]*)(?P<separator>\s*:\s*)"
    r"(?P<indicator>[|>][0-9+-]*)\s*(?:#.*)?$"
)
_YAML_ANCHOR_RE = re.compile(
    r"^(?P<prefix>[ \t]*(?:-\s+)?(?P<key>[A-Za-z_][A-Za-z0-9_-]*)"
    r"[ \t]*:[ \t]*)(?P<anchor>&[A-Za-z0-9_-]+)"
    r"(?:[ \t]+(?P<value>.*?))?[ \t]*$"
)
_YAML_ENV_NAME_RE = re.compile(
    r"^(?P<indent>[ \t]*)(?:-\s+)?name:[ \t]*(?P<name>.*?)[ \t]*$"
)
_YAML_ENV_VALUE_RE = re.compile(
    r"^(?P<indent>[ \t]*)value:[ \t]*(?P<value>.*?)[ \t]*$"
)
# URL userinfo, including an empty user and passwords containing ``/`` or
# ``@``. The host/path is captured so it can be preserved.
_URL_USERINFO_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9+.-])\b([a-z][a-z0-9+.-]*+://)([^\s:@/]++)?:([^\s]*?)@"
    r"((?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)(?::\d+)?(?:[/?#][^\s@]*)?)"
    r"(?=$|[\s,;)\]}\"'<>])"
)
# ``Cookie:`` / ``Set-Cookie:`` header values. Only the value after the header
# name is touched; the match stops at the end of the line.
_COOKIE_HEADER_RE = re.compile(r"(?i)(?<![\w-])(set-cookie|cookie)(\s*:\s*)([^\r\n]*)")
_COOKIE_PAIR_RE = re.compile(r"^(\s*)([^=;\s]+)(\s*=\s*)(.*?)(\s*)$", re.DOTALL)
_ENV_COMMAND_WORDS = (
    "az|aws|bash|curl|docker|gcloud|helm|kubectl|mariadb|mongo|mongosh|"
    "mysql|mysqldump|node|npm|podman|psql|python|python3|redis-cli|rsync|"
    "scp|sh|sqlcmd|ssh|sudo|wget"
)
_COMMAND_WORDS = tuple(_ENV_COMMAND_WORDS.split("|")) + ("psexec",)
# ``export DB_PASSWORD=value`` / ``GITHUB_TOKEN=value``. Query-string forms are
# left to ``_QUERY_SECRET_RE``. A value followed by a known command keeps the
# command readable; otherwise an unquoted value with spaces is redacted as a
# whole.
_ENV_COMMAND_RE = re.compile(rf"(?i)\s++(?:{_ENV_COMMAND_WORDS})\b")
_NEXT_ASSIGNMENT_RE = re.compile(r"[ \t]++[A-Za-z_][A-Za-z0-9_-]*[ \t]*[=:]")
_ENV_ASSIGN_RE = re.compile(
    r"(?i)(?<![?&])\b((?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*)"
    r"(?:([\"'])(?!\[REDACTED:)(.*?)\2|"
    r"(?!\[REDACTED:)([^\s'\"]+)([ \t]+[^\r\n]*)?)"
)
_SECRET_KV_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])\b([A-Za-z_][A-Za-z0-9_-]*+)\b([ \t]*[=:][ \t]*)"
    r"(?:([\"'])(?!(?:(?:true|false|null|none|nil)\b|\[REDACTED:))(.*?)\3|"
    r"(?!(?:(?:true|false|null|none|nil)\b|\[REDACTED:))"
    r"([^ \t\r\n&'\"](?:(?!\s+[A-Za-z_][A-Za-z0-9_-]*[ \t]*[=:])[^\r\n&;])*))"
)
_QUOTED_JSON_ESCAPED_DOUBLE_RE = re.compile(
    r'(?P<key_quote>\\")(?P<key>[^"\\]+)(?P=key_quote)'
    r'(?P<separator>\s*:\s*)'
    r'(?P<value_quote>\\")(?P<value>.*?)(?P=value_quote)'
)
_QUOTED_JSON_ESCAPED_SINGLE_RE = re.compile(
    r"(?P<key_quote>\\')(?P<key>[^'\\]+)(?P=key_quote)"
    r"(?P<separator>\s*:\s*)"
    r"(?P<value_quote>\\')(?P<value>.*?)(?P=value_quote)"
)
_QUOTED_JSON_DOUBLE_RE = re.compile(
    r'(?<!\\)(?P<key_quote>")(?P<key>(?:[^"\\]++|\\.)*+)(?P=key_quote)'
    r'(?P<separator>\s*:\s*)'
    r'(?<!\\)(?P<value_quote>")(?P<value>(?:[^"\\]++|\\.)*+)(?P=value_quote)'
)
_QUOTED_JSON_SINGLE_RE = re.compile(
    r"(?<!\\)(?P<key_quote>')(?P<key>(?:[^'\\]++|\\.)*+)(?P=key_quote)"
    r"(?P<separator>\s*:\s*)"
    r"(?<!\\)(?P<value_quote>')(?P<value>(?:[^'\\]++|\\.)*+)(?P=value_quote)"
)
_NAME_VALUE_JSON_RE = re.compile(
    r'(?i)(?P<prefix>"name"\s*:\s*"(?P<name>(?:[^"\\]++|\\.)*+)"'
    r'\s*,\s*"value"\s*:\s*")(?P<value>(?:[^"\\]++|\\.)*+)"'
)
# ADO.NET and Azure connection strings use ``;`` as the separator. Keep the
# rest of the connection string readable.
_CONNECTION_SECRET_RE = re.compile(
    r"(?i)\b(Password|Pwd|AccountKey|SharedAccessKey)(\s*=\s*)"
    r"([^;&\r\n]*)(?=;|&|\r?\n|$)"
)
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&]([A-Za-z0-9_-]+(?:\[[A-Za-z0-9_-]+\])*)=)([^&\s#;]+)"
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


def _normalize_key(key: str) -> str:
    return key.strip().lower().replace("-", "_")


def _name_has_secret_token(name: str) -> bool:
    compact = _normalize_key(name).replace("_", "")
    return any(token in compact for token in _SENSITIVE_NAME_TOKENS)


def _redact_cookie_pair(part: str) -> str:
    match = _COOKIE_PAIR_RE.match(part)
    if not match:
        return part
    lead, name, separator, value, trail = match.groups()
    if not value:
        return part
    quote = (
        value[0]
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}
        else ""
    )
    return f"{lead}{name}{separator}{quote}{_placeholder('cookie')}{quote}{trail}"


def _redact_cookie_value(value: str) -> str:
    parts = re.split(r"(;)", value)
    cleaned: list[str] = []
    for part in parts:
        if part == ";" or not part.strip():
            cleaned.append(part)
            continue
        match = _COOKIE_PAIR_RE.match(part)
        name = match.group(2).strip().lower() if match else ""
        if name in _COOKIE_ATTRIBUTES or name.startswith("$"):
            cleaned.append(part)
        else:
            cleaned.append(_redact_cookie_pair(part))
    return "".join(cleaned)


def _redact_cookie_header(match: re.Match[str]) -> str:
    return f"{match.group(1)}{match.group(2)}{_redact_cookie_value(match.group(3))}"


def _redact_cookie_json_value(item: Any, *, max_depth: int) -> Any:
    if max_depth <= 0:
        return "[TRUNCATED:depth]"
    if isinstance(item, str):
        if "=" in item:
            redacted = _redact_cookie_value(item)
            if redacted != item:
                return redacted
        return _placeholder("cookie")
    if isinstance(item, Mapping):
        return {str(key): _placeholder("cookie") for key in item}
    if isinstance(item, (list, tuple)):
        return [
            _redact_cookie_json_value(entry, max_depth=max_depth - 1)
            if isinstance(entry, (str, Mapping, list, tuple))
            else _placeholder("cookie")
            for entry in item
        ]
    return _placeholder("cookie")


def _redact_yaml_anchor_values(text: str) -> str:
    lines = text.splitlines(keepends=True)
    cleaned: list[str] = []
    for line in lines:
        body = line.rstrip("\r\n")
        newline = line[len(body) :]
        match = _YAML_ANCHOR_RE.match(body)
        if not match or not is_sensitive_key(match.group("key")):
            cleaned.append(line)
            continue
        value = (match.group("value") or "").strip()
        if not value or value.startswith(("#", PLACEHOLDER_PREFIX)):
            cleaned.append(line)
            continue
        cleaned.append(
            f"{match.group('prefix')}{match.group('anchor')} "
            f"{_placeholder('secret')}{newline}"
        )
    return "".join(cleaned)


def _redact_yaml_env_values(text: str) -> str:
    lines = text.splitlines(keepends=True)
    cleaned: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        body = line.rstrip("\r\n")
        match = _YAML_ENV_NAME_RE.match(body)
        if not match or not is_sensitive_key(match.group("name").strip().strip("'\"")):
            cleaned.append(line)
            index += 1
            continue
        name_indent = len(match.group("indent"))
        scan = index + 1
        while scan < len(lines):
            next_body = lines[scan].rstrip("\r\n")
            if not next_body.strip() or next_body.lstrip().startswith("#"):
                scan += 1
                continue
            break
        if scan < len(lines):
            value_match = _YAML_ENV_VALUE_RE.match(lines[scan].rstrip("\r\n"))
            value_indent = len(value_match.group("indent")) if value_match else -1
            if value_match and value_indent >= name_indent:
                value = value_match.group("value")
                if value and not value.startswith(PLACEHOLDER_PREFIX):
                    next_body = lines[scan].rstrip("\r\n")
                    next_newline = lines[scan][len(next_body) :]
                    cleaned.append(line)
                    cleaned.extend(lines[index + 1 : scan])
                    cleaned.append(
                        f"{value_match.group('indent')}value: "
                        f"{_placeholder('secret')}{next_newline}"
                    )
                    index = scan + 1
                    continue
        cleaned.append(line)
        index += 1
    return "".join(cleaned)


def _redact_name_value_json(match: re.Match[str]) -> str:
    if not is_sensitive_key(match.group("name")):
        return match.group(0)
    return f"{match.group('prefix')}{_placeholder('secret')}\""


def _redact_named_value_mapping(item: Mapping[str, Any]) -> Mapping[str, Any]:
    name: Any = None
    for key in ("name", "key"):
        if key in item:
            name = item[key]
            break
    if name is None or "value" not in item:
        return item
    if not isinstance(name, str) or not is_sensitive_key(name):
        return item
    cleaned = dict(item)
    cleaned["value"] = _placeholder("secret")
    return cleaned


def _redact_yaml_block_scalars(text: str) -> str:
    lines = text.splitlines(keepends=True)
    cleaned: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        body = line.rstrip("\r\n")
        newline = line[len(body) :]
        match = _YAML_BLOCK_RE.match(body)
        if not match or not is_sensitive_key(match.group("key")):
            cleaned.append(line)
            index += 1
            continue
        indent = len(match.group("indent"))
        dash = match.group("dash") or ""
        cleaned.append(
            f"{match.group('indent')}{dash}{match.group('key')}: "
            f"{_placeholder('secret')}{newline}"
        )
        index += 1
        while index < len(lines):
            body = lines[index].rstrip("\r\n")
            if not body.strip():
                index += 1
                continue
            content_indent = len(body) - len(body.lstrip(" "))
            if content_indent > indent:
                index += 1
                continue
            break
    return "".join(cleaned)


def _redact_yaml_next_line_scalars(text: str) -> str:
    lines = text.splitlines(keepends=True)
    cleaned: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        body = line.rstrip("\r\n")
        match = _YAML_EMPTY_VALUE_RE.match(body)
        if not match or not is_sensitive_key(match.group(2)):
            cleaned.append(line)
            index += 1
            continue
        if index + 1 >= len(lines):
            cleaned.append(line)
            index += 1
            continue
        scan = index + 1
        while scan < len(lines):
            next_body = lines[scan].rstrip("\r\n")
            if not next_body.strip() or next_body.lstrip().startswith("#"):
                scan += 1
                continue
            break
        if scan >= len(lines):
            cleaned.append(line)
            index += 1
            continue
        next_line = lines[scan]
        next_body = next_line.rstrip("\r\n")
        next_newline = next_line[len(next_body) :]
        if not next_body.strip():
            cleaned.append(line)
            index += 1
            continue
        leading = next_body[: len(next_body) - len(next_body.lstrip(" \t"))]
        if len(leading) <= len(match.group(1)):
            cleaned.append(line)
            index += 1
            continue
        value = next_body.strip()
        if (
            value.startswith(PLACEHOLDER_PREFIX)
            or value.lower() in _STATUS_VALUES
            or _YAML_MAPPING_LINE_RE.match(next_body)
        ):
            cleaned.append(line)
            index += 1
            continue
        cleaned.append(line)
        cleaned.extend(lines[index + 1 : scan])
        cleaned.append(f"{leading}{_placeholder('secret')}{next_newline}")
        index = scan + 1
    return "".join(cleaned)


def _redact_yaml_secret_data(text: str) -> str:
    lines = text.splitlines(keepends=True)
    in_secret = False
    data_indent: int | None = None
    skip_block_indent: int | None = None
    cleaned: list[str] = []
    for line in lines:
        body = line.rstrip("\r\n")
        newline = line[len(body) :]
        if skip_block_indent is not None:
            if not body.strip():
                cleaned.append(line)
                continue
            indent = len(body) - len(body.lstrip(" "))
            if indent > skip_block_indent:
                continue
            skip_block_indent = None
        kind = _YAML_KIND_RE.match(body)
        if kind:
            value = kind.group(2).split("#", 1)[0].strip().strip("'\"")
            in_secret = value.lower() == "secret"
            data_indent = None
            cleaned.append(line)
            continue
        if body.strip() == "---":
            in_secret = False
            data_indent = None
            cleaned.append(line)
            continue
        if in_secret:
            data = _YAML_DATA_RE.match(body)
            if data:
                data_indent = len(data.group(1))
                cleaned.append(line)
                continue
            if data_indent is not None:
                indent = len(body) - len(body.lstrip(" "))
                if body.strip() and indent <= data_indent:
                    data_indent = None
                elif body.strip() and not body.lstrip().startswith("#"):
                    entry = _YAML_ENTRY_RE.match(body)
                    if entry:
                        lead, key, separator, value, trail = entry.groups()
                        if value and value[0] in "|>":
                            cleaned.append(
                                f"{lead}{key}{separator}{_placeholder('secret')}"
                                f"{newline}"
                            )
                            skip_block_indent = len(lead)
                            continue
                        if value and not value.startswith("[REDACTED:"):
                            cleaned.append(
                                f"{lead}{key}{separator}{_placeholder('secret')}"
                                f"{trail}{newline}"
                            )
                            continue
        cleaned.append(line)
    return "".join(cleaned)


def _redact_remote_user(value: str) -> str:
    user, separator, password = value.partition(":")
    if separator and password:
        return f"{redact_text(user)}:{_placeholder('command_password')}"
    return redact_text(value)


def _looks_like_basic_credential(token: str) -> bool:
    try:
        decoded = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
    except (ValueError, binascii.Error):
        return False
    return b":" in decoded


def _redact_basic_credential(match: re.Match[str]) -> str:
    if not _looks_like_basic_credential(match.group(2)):
        return match.group(0)
    return f"{match.group(1)} {_placeholder('authorization')}"


def _redact_secret_kv(match: re.Match[str]) -> str:
    key = match.group(1)
    normalized = _normalize_key(key)
    if normalized in {"cookie", "set_cookie"}:
        return match.group(0)
    value = (match.group(4) or match.group(5) or "").strip()
    if value.lower() in _STATUS_VALUES:
        return match.group(0)
    if normalized in _SMALL_NUMBER_KEYS and _leading_small_number(value):
        return match.group(0)
    unquoted = match.group(5)
    if unquoted:
        split = re.match(r"(\S+)([ \t]+)(.*)", unquoted, re.DOTALL)
        if split and split.group(1).lower() in _STATUS_VALUES:
            return match.group(0)
        if (
            split
            and normalized in _SMALL_NUMBER_KEYS
            and _looks_like_small_number(split.group(1))
        ):
            return match.group(0)
        if split and normalized in _VALUE_ENDS_AT_WHITESPACE_KEYS:
            return (
                f"{key}{match.group(2)}{_placeholder('secret')}"
                f"{split.group(2)}{split.group(3)}"
            )
    if (
        normalized in {"authorization", "proxy_authorization"}
        and (value.startswith(PLACEHOLDER_PREFIX) or _AUTH_VALUE_SCHEME_RE.match(value))
    ):
        return match.group(0)
    if not is_sensitive_key(key):
        return match.group(0)
    quote = match.group(3) or ""
    return f"{key}{match.group(2)}{quote}{_placeholder('secret')}{quote}"


def _redact_quoted_json_kv(match: re.Match[str]) -> str:
    key = match.group("key")
    normalized = _normalize_key(key)
    value = match.group("value")
    if normalized in {"cookie", "set_cookie"}:
        replacement = _redact_cookie_value(value)
    elif normalized == "remote_user":
        replacement = _redact_remote_user(value)
    elif is_sensitive_key(key):
        if value.startswith(PLACEHOLDER_PREFIX):
            return match.group(0)
        replacement = _placeholder("secret")
    else:
        return match.group(0)
    return (
        f"{match.group('key_quote')}{key}{match.group('key_quote')}"
        f"{match.group('separator')}"
        f"{match.group('value_quote')}{replacement}{match.group('value_quote')}"
    )


def _redact_connection_secret(match: re.Match[str]) -> str:
    if match.group(3).lstrip().startswith(PLACEHOLDER_PREFIX):
        return match.group(0)
    return f"{match.group(1)}{match.group(2)}{_placeholder('secret')}"


_SMALL_NUMBER_RE = re.compile(
    r"(?i)\d{1,5}(?:\.\d+)?(?:ms|s|sec|secs|seconds|m|min|mins|h|hours|b|kb|mb|gb|tb|%)?"
)


def _looks_like_small_number(value: str) -> bool:
    value = value.strip()
    if not _SMALL_NUMBER_RE.fullmatch(value):
        return False
    digits = re.match(r"\d+", value)
    return bool(digits) and int(digits.group(0)) <= 65535


def _leading_small_number(value: str) -> bool:
    return _looks_like_small_number(re.split(r"[&;,#]", value, maxsplit=1)[0])


def _redact_env_assignment(match: re.Match[str]) -> str:
    prefix, quote, quoted_value, value, rest = match.groups()
    name = re.match(r"(?i)(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)", prefix)
    if not name or not is_sensitive_key(name.group(1)):
        return match.group(0)
    raw_value = (quoted_value or value or "").strip()
    if raw_value.lower() in _STATUS_VALUES:
        return match.group(0)
    if _normalize_key(name.group(1)) in _SMALL_NUMBER_KEYS and _leading_small_number(
        raw_value
    ):
        return match.group(0)
    if quote:
        return f"{prefix}{quote}{_placeholder('secret')}{quote}{rest or ''}"
    next_assignment = _NEXT_ASSIGNMENT_RE.search(rest or "")
    if next_assignment:
        return (
            f"{prefix}{_placeholder('secret')}"
            f"{(rest or '')[next_assignment.start():]}"
        )
    if rest and not _ENV_COMMAND_RE.match(rest):
        return f"{prefix}{_placeholder('secret')}"
    return f"{prefix}{_placeholder('secret')}{rest or ''}"


def _looks_like_secret(value: str) -> bool:
    return len(value) >= 12 or (
        len(value) >= 6 and any(not char.islower() for char in value)
    )


def _redact_query(match: re.Match[str]) -> str:
    raw_key = match.group(2)
    parts = re.findall(r"[A-Za-z0-9_-]+", raw_key)
    key = ""
    for part in reversed(parts):
        candidate = _normalize_key(part)
        if candidate in _QUERY_SECRET_KEYS:
            key = candidate
            break
    if not key:
        return match.group(0)
    value = match.group(3)
    if key == "code":
        if value.isdigit() and len(value) <= 3:
            return match.group(0)
    elif key in _AMBIGUOUS_QUERY_KEYS and not _looks_like_secret(value):
        return match.group(0)
    return f"{match.group(1)}{_placeholder('query_secret')}"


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
    normalized = _normalize_key(key)
    if any(normalized.endswith(suffix) for suffix in _NON_SECRET_KEY_SUFFIXES):
        return False
    if _name_has_secret_token(normalized):
        return True
    if normalized in _SENSITIVE_KEYS:
        return True
    return any(normalized.endswith(suffix) for suffix in _SENSITIVE_SUFFIXES)


def _sub_if(pattern, replacement, text: str, condition: bool = True) -> str:
    return pattern.sub(replacement, text) if condition else text


def _might_contain_secret_key(lower: str) -> bool:
    if any(token in lower for token in _SENSITIVE_NAME_TOKENS):
        return True
    if any(key in lower for key in _SENSITIVE_KEYS):
        return True
    return any(token in lower for token in ("_pass", "_passphrase", "_credentials", "basic_auth"))


def redact_text(text: str) -> str:
    """Redact credentials and personal data from one string."""
    if not text:
        return text
    lower = text.lower()
    result = _redact_yaml_env_values(text)
    result = _redact_yaml_anchor_values(result)
    result = _redact_yaml_block_scalars(result)
    result = _redact_yaml_next_line_scalars(result)
    result = _redact_yaml_secret_data(result)
    result = _sub_if(
        _PRIVATE_KEY_RE,
        _placeholder("private_key"),
        result,
        "-----BEGIN" in result,
    )
    result = _sub_if(
        _AWS_ACCESS_KEY_RE,
        _placeholder("aws_access_key_id"),
        result,
        "AKIA" in result or "ASIA" in result,
    )
    result = _sub_if(
        _AWS_SECRET_RE,
        lambda m: f"{m.group(1)} {_placeholder('aws_secret_access_key')}",
        result,
        "secret" in lower,
    )
    result = _sub_if(
        _GITHUB_TOKEN_RE,
        _placeholder("github_token"),
        result,
        "github_pat_" in result or any(f"gh{kind}_" in result for kind in "pousr"),
    )
    result = _sub_if(_SLACK_TOKEN_RE, _placeholder("slack_token"), result, "xox" in result)
    result = _sub_if(
        _GOOGLE_API_KEY_RE,
        _placeholder("google_api_key"),
        result,
        "AIza" in result,
    )
    result = _sub_if(
        _STRIPE_KEY_RE,
        _placeholder("stripe_key"),
        result,
        "sk_live_" in result or "sk_test_" in result,
    )
    result = _sub_if(
        _OPENAI_KEY_RE,
        _placeholder("openai_key"),
        result,
        "sk-" in result,
    )
    result = _sub_if(
        _SLACK_WEBHOOK_RE,
        lambda m: f"{m.group(1)}{_placeholder('slack_webhook')}",
        result,
        "hooks.slack.com" in lower,
    )
    result = _sub_if(_JWT_RE, _placeholder("jwt"), result, "eyJ" in result)
    result = _sub_if(
        _BEARER_RE,
        lambda m: f"{m.group(1)} {_placeholder('bearer_token')}",
        result,
        "bearer" in lower,
    )
    result = _sub_if(
        _AUTH_SCHEME_RE,
        lambda m: (
            f"{m.group(1)}{m.group(2)} {_placeholder('authorization')}"
            f"{_trailing_quote(m.group(3))}"
        ),
        result,
        any(
            token in lower
            for token in ("authorization", "basic", "digest", "negotiate", "ntlm", "token")
        ),
    )
    result = _sub_if(
        _BASIC_CREDENTIAL_RE,
        _redact_basic_credential,
        result,
        "basic" in lower,
    )
    result = _sub_if(
        _COOKIE_HEADER_RE,
        _redact_cookie_header,
        result,
        "cookie" in lower,
    )
    result = _sub_if(
        _COMMAND_PASSWORD_RE,
        lambda m: (
            f"{m.group(1)}{m.group('flag')}{m.group(3)}"
            f"{_placeholder('command_password')}{m.group(3)}"
        ),
        result,
        any(word in lower for word in _COMMAND_WORDS)
        and ("-p" in lower or "--password" in lower),
    )
    result = _sub_if(
        _CURL_USER_RE,
        lambda m: (
            f"{m.group(1)}{m.group(2)}:{_placeholder('command_password')}"
            f"{_trailing_quote(m.group(3))}"
        ),
        result,
        "curl" in lower and ("-u" in lower or "--user" in lower),
    )
    result = _sub_if(
        _LONG_PASSWORD_RE,
        lambda m: f"{m.group(1)}{m.group(2)}{_placeholder('command_password')}{m.group(2)}",
        result,
        "--password" in lower,
    )
    result = _sub_if(
        _FROM_LITERAL_RE,
        lambda m: (
            f"{m.group(1)}{m.group(2)}{m.group(3)}={_placeholder('secret')}{m.group(2)}"
        ),
        result,
        "--from-literal" in lower,
    )
    result = _sub_if(
        _HTPASSWD_RE,
        lambda m: (
            f"{m.group(1)}{m.group(2)}{_placeholder('command_password')}"
            f"{m.group(2)}{m.group(4)}"
        ),
        result,
        "htpasswd" in lower and "-b" in lower,
    )
    result = _sub_if(
        _NET_USE_RE,
        lambda m: f"{m.group(1)}{m.group(2)}{_placeholder('command_password')}{m.group(2)}",
        result,
        "net use" in lower and "\\\\" in result,
    )
    result = _sub_if(
        _CONVERT_SECURE_RE,
        lambda m: (
            f"{m.group(1)}{m.group(2)}{_placeholder('command_password')}"
            f"{m.group(2)}{m.group(4)}"
        ),
        result,
        "convertto-securestring" in lower and "-asplaintext" in lower,
    )
    result = _sub_if(
        _OPENSSL_PASS_RE,
        lambda m: (
            f"{m.group(1)}{m.group(2)}{m.group(3)}"
            f"{_placeholder('command_password')}{m.group(3)}"
        ),
        result,
        "-passout" in lower or "-passin" in lower,
    )
    result = _sub_if(
        _ECHO_STDIN_RE,
        lambda m: (
            f"{m.group(1)}{m.group(2)}{_placeholder('command_password')}"
            f"{m.group(2)}{m.group(4)}"
        ),
        result,
        "echo" in lower,
    )
    result = _sub_if(
        _URL_USERINFO_RE,
        lambda m: f"{m.group(1)}{_placeholder('credentials')}@{m.group(4)}",
        result,
        "://" in result,
    )
    result = _sub_if(
        _CONNECTION_SECRET_RE,
        _redact_connection_secret,
        result,
        "=" in result
        and any(key in lower for key in ("password", "pwd", "accountkey", "sharedaccesskey")),
    )
    result = _sub_if(
        _ENV_ASSIGN_RE,
        _redact_env_assignment,
        result,
        "=" in result,
    )
    result = _sub_if(
        _ENCODED_KV_RE,
        lambda m: f"{m.group(1)}{m.group(2)}{_placeholder('query_secret')}",
        result,
        "%3" in lower,
    )
    result = _sub_if(
        _CLOUD_SIGNATURE_RE,
        lambda m: (
            f"{m.group(1)}{m.group(2)}{m.group(3)}"
            f"{_placeholder('query_secret')}{m.group(3)}"
        ),
        result,
        "x-amz" in lower or "x-goog" in lower,
    )
    result = _sub_if(
        _NAME_VALUE_JSON_RE,
        _redact_name_value_json,
        result,
        '"name"' in lower and '"value"' in lower,
    )
    result = _sub_if(
        _QUOTED_JSON_ESCAPED_DOUBLE_RE,
        _redact_quoted_json_kv,
        result,
        '\\"' in result,
    )
    result = _sub_if(
        _QUOTED_JSON_ESCAPED_SINGLE_RE,
        _redact_quoted_json_kv,
        result,
        "\\'" in result,
    )
    result = _sub_if(
        _QUOTED_JSON_DOUBLE_RE,
        _redact_quoted_json_kv,
        result,
        '"' in result,
    )
    result = _sub_if(
        _QUOTED_JSON_SINGLE_RE,
        _redact_quoted_json_kv,
        result,
        "'" in result,
    )
    result = _sub_if(
        _SECRET_KV_RE,
        _redact_secret_kv,
        result,
        _might_contain_secret_key(lower),
    )
    result = _sub_if(
        _QUERY_SECRET_RE,
        _redact_query,
        result,
        "?" in result or "&" in result,
    )
    result = _sub_if(_EMAIL_RE, _placeholder("email"), result, "@" in result)
    has_digit = any(char in result for char in "0123456789")
    result = _sub_if(
        _SSN_RE,
        _placeholder("ssn"),
        result,
        has_digit and "-" in result,
    )
    return _redact_cards(result) if has_digit else result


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
        value = _redact_named_value_mapping(value)
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            text_key = str(key)
            normalized = _normalize_key(text_key)
            if normalized in {"cookie", "set_cookie"}:
                cleaned[text_key] = _redact_cookie_json_value(item, max_depth=max_depth - 1)
            elif normalized == "remote_user" and isinstance(item, str):
                cleaned[text_key] = _redact_remote_user(item)
            elif is_sensitive_key(text_key):
                cleaned[text_key] = _placeholder("secret")
            else:
                cleaned[text_key] = redact_value(item, max_depth=max_depth - 1)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [
            redact_value(
                _redact_named_value_mapping(item)
                if isinstance(item, Mapping)
                else item,
                max_depth=max_depth - 1,
            )
            for item in value
        ]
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
