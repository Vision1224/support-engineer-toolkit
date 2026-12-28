"""Deterministic, always-on redaction of credentials and personal data.

Redaction is a linear scan. It does not use nested or backtracking-prone
regular expressions. Each line is walked once and recognisers for headers,
URLs, commands, key/value pairs, and known token prefixes decide whether a
value is a secret.
"""

from __future__ import annotations

import base64
import binascii
import math
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

PLACEHOLDER_PREFIX = "[REDACTED:"

_SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pass",
        "pwd",
        "passphrase",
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
        "basic_auth",
        "cookie",
        "set_cookie",
        "session",
        "session_id",
        "sessionid",
        "sid",
        "signature",
        "sig",
        "ticket",
        "samlresponse",
        "pin",
        "passcode",
        "credential",
        "credentials",
        "credit_card",
        "card_number",
        "cvv",
        "cvc",
        "ssn",
        "social_security_number",
        "aws_access_key_id",
        "aws_secret_access_key",
        "x_amz_signature",
        "x_amz_credential",
        "x_amz_security_token",
        "x_goog_signature",
        "x_goog_credential",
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
_NON_SECRET_KEYS = frozenset(
    {
        "token_count",
        "tokens",
        "input_tokens",
        "output_tokens",
        "max_tokens",
        "next_token",
        "tokenizer",
        "token_type",
        "password_policy",
        "passwordless",
        "secretary",
        "secret_santa",
        "sort_key",
        "cache_key",
        "foreign_key",
        "partition_key",
        "public_key",
        "key",
        "code",
        "bypass",
        "compass",
        "passenger",
        "passport",
        "keyboard",
        "monkey",
        "turkey",
        "hockey",
        "oldpwd",
        "path",
        "ssh_auth_sock",
    }
)
_NON_SECRET_SUFFIXES = (
    "_count",
    "_total",
    "_size",
    "_length",
    "_limit",
    "_enabled",
    "_flag",
    "_ttl",
    "_expiry",
    "_expires",
    "_timeout",
    "_type",
    "_name",
    "_file",
    "_path",
    "_column",
    "_policy",
    "_sock",
)
_STATUS_VALUES = frozenset(
    {
        "active",
        "closed",
        "complete",
        "completed",
        "debug",
        "denied",
        "disabled",
        "empty",
        "enabled",
        "ended",
        "error",
        "expired",
        "failure",
        "false",
        "invalid",
        "none",
        "nil",
        "null",
        "ok",
        "open",
        "pending",
        "required",
        "rotated",
        "running",
        "started",
        "stopped",
        "strict",
        "success",
        "true",
        "unknown",
        "valid",
    }
)
_ORDINARY_PREFIXES = (
    "must ",
    "the ",
    "see ",
    "rotation ",
    "reset ",
    "min ",
    "(none",
    "<none",
    "none ",
    "retry",
    "user_id",
    "orders.",
    "homepage:",
)
_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "x-auth-token",
        "x-amz-security-token",
        "x-amz-signature",
        "x-amz-credential",
        "x-goog-signature",
        "x-goog-credential",
        "private-token",
        "cookie",
        "set-cookie",
    }
)
_COOKIE_ATTRS = frozenset(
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
_COMMANDS = (
    "mariadb-dump",
    "helm registry login",
    "docker login",
    "podman login",
    "mysqldump",
    "mariadb",
    "mysql",
    "sshpass",
    "psexec",
    "az login",
    "curl",
    "wget",
    "htpasswd",
    "net use",
    "convertto-securestring",
    "openssl",
    "kubectl",
    "echo",
)
_ENV_COMMANDS = frozenset(
    {
        "az",
        "aws",
        "bash",
        "curl",
        "docker",
        "gcloud",
        "helm",
        "kubectl",
        "mariadb",
        "mongo",
        "mongosh",
        "mysql",
        "mysqldump",
        "node",
        "npm",
        "podman",
        "psql",
        "python",
        "python3",
        "redis-cli",
        "rsync",
        "scp",
        "sh",
        "sqlcmd",
        "ssh",
        "sudo",
        "wget",
    }
)
_DIGITS = "0123456789"
_HEX = "0123456789abcdefABCDEF"


def _placeholder(kind: str) -> str:
    return f"{PLACEHOLDER_PREFIX}{kind}]"


@lru_cache(maxsize=8192)
def _normalize_key(key: str) -> str:
    return key.strip().strip("'\"").lower().replace("-", "_")


@lru_cache(maxsize=8192)
def _decode_key(key: str) -> str:
    out: list[str] = []
    index = 0
    while index < len(key):
        if key[index] == "%" and index + 2 < len(key):
            pair = key[index + 1 : index + 3]
            if all(char in _HEX for char in pair):
                out.append(chr(int(pair, 16)))
                index += 3
                continue
        out.append(key[index])
        index += 1
    return _normalize_key("".join(out))


@lru_cache(maxsize=8192)
def is_sensitive_key(key: str) -> bool:
    """Return True when a field name conventionally holds a secret."""
    normalized = _decode_key(key)
    if not normalized:
        return False
    if normalized in _NON_SECRET_KEYS:
        return False
    if any(normalized.endswith(suffix) for suffix in _NON_SECRET_SUFFIXES):
        return False
    if normalized in _SENSITIVE_KEYS:
        return True
    compact = normalized.replace("_", "")
    if any(
        token in compact
        for token in (
            "password",
            "passwd",
            "passphrase",
            "pwd",
            "secret",
            "token",
            "apikey",
            "accesskey",
            "accountkey",
            "sharedaccesskey",
            "privatekey",
            "credential",
        )
    ):
        return True
    return any(normalized.endswith(suffix) for suffix in _SENSITIVE_SUFFIXES)


def _small_number(value: str) -> bool:
    text = value.strip()
    if not text:
        return False
    number = ""
    for char in text:
        if char in _DIGITS:
            number += char
        else:
            break
    if not number or len(number) > 5:
        return False
    if int(number) > 65535:
        return False
    rest = text[len(number):]
    if not rest:
        return True
    if rest[0] == ".":
        return rest[1:].isdigit()
    return rest.lower() in {
        "ms",
        "s",
        "sec",
        "secs",
        "seconds",
        "m",
        "min",
        "mins",
        "h",
        "hours",
        "b",
        "kb",
        "mb",
        "gb",
        "tb",
        "%",
    }


def _ordinary_value(key: str, value: str) -> bool:
    normalized = _decode_key(key)
    text = value.strip().strip("'\"")
    lower = text.lower()
    if not text or PLACEHOLDER_PREFIX in text:
        return True
    if lower in _STATUS_VALUES:
        return True
    if lower.startswith(_ORDINARY_PREFIXES):
        return True
    if normalized in {"pass", "sid", "session", "session_id", "sessionid"}:
        first = text.split(None, 1)[0]
        return _small_number(first) or first.lower() in _STATUS_VALUES
    if normalized == "pwd":
        return text.startswith(("/", "~", "."))
    if normalized in {"signature", "sig"}:
        return lower in {"ok", "valid", ""}
    if normalized == "token":
        return lower in {"none", "<none>", "bearer", "page2", "bpe"}
    if normalized in {"credentials", "credential"}:
        return lower in {"see vault", "rotated", "none"}
    if normalized in {"auth", "authorization"}:
        return lower in {"ok", "required", "denied", "none", "failed"}
    if normalized in {"secret", "secrets"}:
        return lower in {"false", "true", "santa", "none", "null"}
    if normalized in {"api_key", "apikey"}:
        return lower.startswith("rotation ")
    if normalized == "password":
        return lower.startswith(("reset ", "must ", "see ", "min ", "the ")) or lower in {
            "(none)",
            "<none>",
        }
    return False


def _basic_should_redact(token: str) -> bool:
    if not token or not any(char.isalnum() for char in token):
        return False
    if any(
        char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
        for char in token
    ):
        return True
    try:
        decoded = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
    except (ValueError, binascii.Error):
        return False
    return b":" in decoded


def _redact_cookie_value(value: str) -> str:
    if PLACEHOLDER_PREFIX in value:
        return value
    pieces: list[str] = []
    start = 0
    for index, char in enumerate(value + ";"):
        if char != ";":
            continue
        part = value[start:index]
        start = index + 1
        lead = part[: len(part) - len(part.lstrip())]
        body = part.strip()
        if not body:
            pieces.append(part)
            continue
        eq = body.find("=")
        if eq < 0:
            pieces.append(part)
            continue
        name = body[:eq].strip()
        if name.lower() in _COOKIE_ATTRS or name.startswith("$"):
            pieces.append(part)
            continue
        tail = body[eq + 1 :]
        quote = ""
        if len(tail) >= 2 and tail[0] == tail[-1] and tail[0] in {"'", '"'}:
            quote = tail[0]
        pieces.append(f"{lead}{name}={quote}{_placeholder('cookie')}{quote}")
    return ";".join(pieces)


@dataclass
class _State:
    secret_doc: bool = False
    data_indent: int | None = None
    pending_key: str | None = None
    pending_indent: int = -1
    pending_mode: str = ""
    env_name_sensitive: bool = False
    env_name_indent: int = -1
    folded_header: bool = False


def _indent(body: str) -> int:
    return len(body) - len(body.lstrip(" \t"))


def _split_yaml_key(body: str) -> tuple[int, str, str, str] | None:
    indent = _indent(body)
    text = body[indent:]
    if text.startswith("- "):
        indent += 2
        text = text[2:]
    if not text or text[0] in "#-":
        return None
    index = 0
    while index < len(text) and (text[index].isalnum() or text[index] in "_-"):
        index += 1
    if index == 0:
        return None
    key = text[:index]
    cursor = index
    while cursor < len(text) and text[cursor] in " \t":
        cursor += 1
    if cursor >= len(text) or text[cursor] not in ":=":
        return None
    rest = text[cursor + 1 :]
    return indent, key, text[cursor], rest.strip()


def _yaml_pending(line: str, state: _State) -> tuple[str, bool]:
    body = line.rstrip("\r\n")
    newline = line[len(body):]
    if not body.strip():
        return line, True
    indent = _indent(body)
    stripped = body.strip()
    if stripped.startswith("#"):
        return line, True
    if state.pending_key is not None and indent > state.pending_indent:
        if state.pending_mode == "block":
            return "", True
        if state.pending_mode == "quoted":
            if '"' in body or "'" in body:
                state.pending_key = None
            return f"{body[:indent]}{_placeholder('secret')}{newline}", True
        if state.pending_mode == "list":
            if stripped.startswith("-"):
                value = stripped[1:].strip()
                if value:
                    return f"{body[:indent]}- {_placeholder('secret')}{newline}", True
            state.pending_key = None
            return line, False
        if state.pending_mode == "scalar":
            if ":" in stripped and not stripped.startswith("-"):
                state.pending_key = None
                return line, False
            return f"{body[:indent]}{_placeholder('secret')}{newline}", True
    if state.pending_key is not None and indent <= state.pending_indent:
        state.pending_key = None
    return line, False


def _yaml_scan(line: str, state: _State) -> str:
    body = line.rstrip("\r\n")
    newline = line[len(body):]
    if body.strip() == "---":
        state.secret_doc = False
        state.data_indent = None
        state.pending_key = None
        return line
    parsed = _split_yaml_key(body)
    if parsed:
        indent, key, _separator, rest = parsed
        normalized = _decode_key(key)
        if normalized == "kind" and rest.strip().strip("'\"").lower() == "secret":
            state.secret_doc = True
            state.data_indent = None
        elif state.secret_doc and normalized in {"data", "stringdata"}:
            state.data_indent = indent
        elif state.data_indent is not None and indent <= state.data_indent:
            state.data_indent = None
        if state.data_indent is not None and indent > state.data_indent:
            if rest[:1] in {"|", ">"}:
                state.pending_key = key
                state.pending_indent = indent
                state.pending_mode = "block"
                return f"{body[: body.find(':') + 1]} {_placeholder('secret')}{newline}"
            if rest:
                return f"{body[: body.find(':') + 1]} {_placeholder('secret')}{newline}"
            state.pending_key = key
            state.pending_indent = indent
            state.pending_mode = "scalar"
            return line
        if normalized == "name" and is_sensitive_key(rest.strip().strip("'\"")):
            state.env_name_sensitive = True
            state.env_name_indent = indent
        elif normalized == "value" and state.env_name_sensitive and indent >= state.env_name_indent:
            state.env_name_sensitive = False
            if rest:
                return f"{body[: body.find(':') + 1]} {_placeholder('secret')}{newline}"
        if is_sensitive_key(key) or normalized in {"secrets", "passwords"}:
            if rest.startswith("&"):
                anchor, _, value = rest.partition(" ")
                if value:
                    return f"{body[: body.find(':') + 1]} {anchor} {_placeholder('secret')}{newline}"
                state.pending_key = key
                state.pending_indent = indent
                state.pending_mode = "scalar"
                return line
            if rest[:1] in {"|", ">"}:
                state.pending_key = key
                state.pending_indent = indent
                state.pending_mode = "block"
                return f"{body[: body.find(':') + 1]} {_placeholder('secret')}{newline}"
            if rest.startswith(("'", '"')) and rest.count(rest[0]) % 2 == 1:
                state.pending_key = key
                state.pending_indent = indent
                state.pending_mode = "quoted"
                return f"{body[: body.find(':') + 1]} {_placeholder('secret')}{newline}"
            if not rest or rest.startswith("#"):
                state.pending_key = key
                state.pending_indent = indent
                state.pending_mode = "list" if normalized.endswith("s") else "scalar"
            elif _ordinary_value(key, rest):
                state.pending_key = None
            else:
                state.pending_key = key
                state.pending_indent = indent
                state.pending_mode = "scalar"
    return line


def _redact_private_blocks(text: str) -> str:
    out: list[str] = []
    index = 0
    lower_text = text.lower()
    while index < len(text):
        begin = lower_text.find("-----begin ", index)
        if begin < 0:
            out.append(text[index:])
            break
        header_end = lower_text.find("-----", begin + 11)
        if header_end < 0:
            out.append(text[index:])
            break
        header = lower_text[begin : header_end + 5]
        if "private key" not in header:
            out.append(text[index : header_end + 5])
            index = header_end + 5
            continue
        out.append(text[index:begin])
        end = lower_text.find("-----end ", header_end + 5)
        if end < 0:
            out.append(_placeholder("private_key"))
            index = len(text)
            break
        end_header = lower_text.find("-----", end + 9)
        if end_header < 0:
            out.append(_placeholder("private_key"))
            index = len(text)
            break
        out.append(_placeholder("private_key"))
        index = end_header + 5
    result = "".join(out)
    lines = result.splitlines(keepends=True)
    cleaned: list[str] = []
    putty = False
    for line in lines:
        body = line.rstrip("\r\n")
        newline = line[len(body):]
        if body.startswith("PuTTY-User-Key-File-"):
            putty = True
            cleaned.append(line)
            continue
        if putty and body.startswith("Private-Lines:"):
            cleaned.append(line)
            continue
        if putty and body.strip() and not body.startswith(
            ("Comment:", "Public-Lines:", "Private-Lines:")
        ):
            cleaned.append(f"{_placeholder('private_key')}{newline}")
            putty = False
            continue
        cleaned.append(line)
    return "".join(cleaned)


def _header_redaction(body: str) -> str | None:
    indent = _indent(body)
    text = body[indent:]
    colon = text.find(":")
    if colon <= 0:
        return None
    name = text[:colon].strip().lower()
    if name not in _HEADER_NAMES:
        return None
    value = text[colon + 1 :].strip()
    prefix = f"{body[:indent]}{text[:colon + 1]}"
    if name in {"cookie", "set-cookie"}:
        return f"{prefix} {_redact_cookie_value(value)}"
    if name in {
        "x-api-key",
        "x-auth-token",
        "x-amz-security-token",
        "x-amz-signature",
        "x-amz-credential",
        "x-goog-signature",
        "x-goog-credential",
        "private-token",
    }:
        return f"{prefix} {_placeholder('authorization')}" if value else prefix
    lower = value.lower()
    if not value or lower in _STATUS_VALUES or lower.startswith(("required", "denied", "failed")):
        return f"{prefix} {value}"
    scheme = ""
    rest = value
    for candidate in (
        "sso-key",
        "apikey",
        "negotiate",
        "digest",
        "bearer",
        "basic",
        "ntlm",
        "token",
    ):
        if lower.startswith(candidate + " ") or lower == candidate:
            scheme = value[: len(candidate)]
            rest = value[len(candidate) :].strip()
            break
    if not scheme:
        if value.startswith("AWS4-HMAC-SHA256"):
            return f"{prefix} {_placeholder('authorization')}"
        return f"{prefix} {value}"
    if scheme.lower() == "basic":
        token = rest.split(None, 1)[0] if rest else ""
        if name.startswith("proxy-") or _basic_should_redact(token):
            return f"{prefix} Basic {_placeholder('authorization')}"
        return f"{prefix} {value}"
    if scheme.lower() == "bearer":
        token = rest.split(None, 1)[0] if rest else ""
        if len(token) >= 8 and token.lower() != "of":
            return f"{prefix} Bearer {_placeholder('bearer_token')}"
        return f"{prefix} {value}"
    return f"{prefix} {scheme} {_placeholder('authorization')}"


def _redact_urls(body: str) -> str:
    index = 0
    while True:
        marker = body.find("://", index)
        if marker < 0:
            scheme_marker = body.find("//", index)
            if scheme_marker < 0 or (
                scheme_marker > 0 and body[scheme_marker - 1].isalnum()
            ):
                return body
            start = scheme_marker + 2
        else:
            start = marker + 3
        at = body.rfind("@", start)
        if at < 0:
            index = start
            continue
        colon = body.find(":", start, at)
        if colon < 0:
            index = at + 1
            continue
        host = body[at + 1 :]
        if not host or host[0] in " \t\r\n\"'<>":
            index = at + 1
            continue
        placeholder = _placeholder("credentials")
        body = f"{body[:start]}{placeholder}{body[at:]}"
        index = start + len(placeholder) + 1


def _token_at(body: str, index: int) -> tuple[int, int]:
    start = index
    while start > 0 and (body[start - 1].isalnum() or body[start - 1] in "_+/=-."):
        start -= 1
    end = index
    while end < len(body) and (body[end].isalnum() or body[end] in "_+/=-."):
        end += 1
    return start, end


def _redact_known_tokens(body: str) -> str:
    out: list[str] = []
    index = 0
    while index < len(body):
        char = body[index]
        if not (char.isalnum() or char in "_+/=-."):
            out.append(char)
            index += 1
            continue
        if char not in "AaGgXxSsNnEeBb":
            end = index
            while end < len(body) and (
                body[end].isalnum() or body[end] in "_+/=-."
            ):
                end += 1
            token = body[index:end]
            if (
                len(token) >= 40
                and "secret" in body[max(0, index - 12) : index].lower()
                and not all(item in _HEX for item in token)
            ):
                out.append(_placeholder("aws_secret_access_key"))
            else:
                out.append(token)
            index = end
            continue
        start, end = _token_at(body, index)
        token = body[start:end]
        if len(token) < 12 and token not in {"Basic", "Bearer"}:
            out.append(token)
            index = end
            continue
        replacement = None
        if token.startswith(("AKIA", "ASIA")) and len(token) == 20 and token[4:].isalnum():
            replacement = _placeholder("aws_access_key_id")
        elif token.startswith("AIza") and len(token) == 39:
            replacement = _placeholder("google_api_key")
        elif (
            token.startswith("github_pat_")
            and len(token) >= 30
            or (
                len(token) > 4
                and token[:4] in {"ghp_", "gho_", "ghu_", "ghs_", "ghr_"}
                and len(token) >= 40
            )
        ):
            replacement = _placeholder("github_token")
        elif token.startswith("glpat-") and len(token) >= 20:
            replacement = _placeholder("gitlab_token")
        elif token.startswith("xox") and "-" in token and len(token) >= 12:
            replacement = _placeholder("slack_token")
        elif token.startswith(("sk_live_", "sk_test_")) and len(token) >= 16:
            replacement = _placeholder("stripe_key")
        elif (
            token.startswith("sk-proj-")
            and len(token) >= 24
            or token.startswith("sk-")
            and len(token) >= 20
        ):
            replacement = _placeholder("openai_key")
        elif token.startswith("npm_") and len(token) >= 20:
            replacement = _placeholder("npm_token")
        elif token.startswith("eyJ") and token.count(".") == 2 and len(token) >= 24:
            replacement = _placeholder("jwt")
        elif (
            len(token) >= 40
            and "secret" in body[max(0, start - 12) : start].lower()
            and not all(char in _HEX for char in token)
        ):
            replacement = _placeholder("aws_secret_access_key")
        if replacement is not None:
            out.append(replacement)
            index = end
            continue
        if token == "Basic" or token == "Bearer":
            cursor = end
            while cursor < len(body) and body[cursor] in " \t":
                cursor += 1
            word_end = cursor
            while word_end < len(body) and body[word_end] not in " \t\r\n":
                word_end += 1
            word = body[cursor:word_end]
            if word and not word.startswith(PLACEHOLDER_PREFIX) and (
                (token == "Basic" and _basic_should_redact(word))
                or (token == "Bearer" and len(word) >= 8 and word.lower() != "of")
            ):
                out.append(token)
                out.append(body[end:cursor])
                out.append(_placeholder("authorization"))
                index = word_end
                continue
        out.append(token)
        index = end
    return "".join(out)


def _redact_slack_webhooks(body: str) -> str:
    marker = "hooks.slack.com/services/"
    index = body.find(marker)
    while index >= 0:
        end = index + len(marker)
        while end < len(body) and body[end] not in " \t\r\n\"'<>":
            end += 1
        placeholder = _placeholder("slack_webhook")
        body = f"{body[: index + len(marker)]}{placeholder}{body[end:]}"
        index = body.find(marker, index + len(marker) + len(placeholder))
    return body


def _command_flag_value(
    body: str, start: int, flags: tuple[str, ...], *, ordinary_ok: bool
) -> str:
    for flag in flags:
        index = body.find(flag, start)
        while index >= 0:
            if (index == 0 or body[index - 1] != "-") and (
                index + len(flag) >= len(body)
                or body[index + len(flag)] in " ="
                or (
                    flag == "-p"
                    and (
                        body[index + len(flag)].isalnum()
                        or body[index + len(flag)] in "'\""
                    )
                    and (index == 0 or body[index - 1] in " \t")
                )
            ):
                break
            index = body.find(flag, index + 1)
        if index < 0:
            continue
        cursor = index + len(flag)
        if cursor < len(body) and body[cursor] == "=":
            cursor += 1
        while cursor < len(body) and body[cursor] in " \t":
            cursor += 1
        if cursor >= len(body):
            return body
        quote = ""
        quote_start = cursor
        if body[cursor] in "'\"":
            quote = body[cursor]
            cursor += 1
        end = cursor
        while end < len(body) and body[end] not in " \t\r\n":
            if quote and body[end] == quote:
                break
            end += 1
        value = body[cursor:end]
        if not value:
            return body
        if ordinary_ok and value.lower() in {"filter", "prompt", "ask"}:
            continue
        replacement = (
            f"{quote}{_placeholder('command_password')}{quote}"
            if quote
            else _placeholder("command_password")
        )
        skip = 1 if quote and end < len(body) and body[end] == quote else 0
        body = f"{body[:quote_start]}{replacement}{body[end + skip:]}"
        return body
    return body


def _curl_user(body: str, start: int) -> str:
    for flag in ("--user", "-u"):
        index = body.find(flag, start)
        if index < 0:
            continue
        cursor = index + len(flag)
        while cursor < len(body) and body[cursor] in " =":
            cursor += 1
        quote = ""
        if cursor < len(body) and body[cursor] in "'\"":
            quote = body[cursor]
            cursor += 1
        end = cursor
        while end < len(body) and body[end] not in " \t\r\n" and (
            not quote or body[end] != quote
        ):
            end += 1
        value = body[cursor:end]
        colon = value.find(":")
        if colon < 0 or colon == len(value) - 1:
            continue
        replacement = f"{value[: colon + 1]}{_placeholder('command_password')}"
        body = f"{body[:cursor]}{replacement}{body[end:]}"
        return body
    return body


def _htpasswd(body: str, start: int) -> str:
    index = body.find("-b", start)
    if index < 0:
        return body
    cursor = index + 2
    parts: list[tuple[int, int]] = []
    while cursor < len(body) and len(parts) < 3:
        while cursor < len(body) and body[cursor] in " \t":
            cursor += 1
        begin = cursor
        while cursor < len(body) and body[cursor] not in " \t\r\n":
            cursor += 1
        if begin < cursor:
            parts.append((begin, cursor))
    if len(parts) >= 3:
        begin, end = parts[2]
        body = f"{body[:begin]}{_placeholder('command_password')}{body[end:]}"
    return body


def _net_use(body: str, start: int) -> str:
    cursor = start + len("net use")
    parts: list[tuple[int, int]] = []
    while cursor < len(body) and len(parts) < 2:
        while cursor < len(body) and body[cursor] in " \t":
            cursor += 1
        begin = cursor
        while cursor < len(body) and body[cursor] not in " \t\r\n":
            cursor += 1
        if begin < cursor:
            parts.append((begin, cursor))
    if len(parts) == 2:
        begin, end = parts[1]
        value = body[begin:end]
        if not value.startswith(("/", "-")):
            body = f"{body[:begin]}{_placeholder('command_password')}{body[end:]}"
    return body


def _convert_secure(body: str, start: int) -> str:
    cursor = start + len("ConvertTo-SecureString")
    while cursor < len(body) and body[cursor] in " \t":
        cursor += 1
    if cursor < len(body) and body[cursor] in "'\"":
        quote = body[cursor]
        end = body.find(quote, cursor + 1)
        if end > cursor:
            return f"{body[:cursor]}{quote}{_placeholder('command_password')}{quote}{body[end + 1:]}"
    return body


def _openssl_pass(body: str, start: int) -> str:
    for flag in ("-passout", "-passin"):
        index = body.find(flag, start)
        if index < 0:
            continue
        cursor = index + len(flag)
        while cursor < len(body) and body[cursor] in " \t":
            cursor += 1
        if body.startswith("pass:", cursor):
            begin = cursor + 5
            end = begin
            while end < len(body) and body[end] not in " \t\r\n":
                end += 1
            return f"{body[:begin]}{_placeholder('command_password')}{body[end:]}"
    return body


def _echo_stdin(body: str, start: int) -> str:
    if "--password-stdin" not in body or "|" not in body[start:]:
        return body
    cursor = start + len("echo")
    while cursor < len(body) and body[cursor] in " \t":
        cursor += 1
    if body.startswith("-n", cursor):
        cursor += 2
        while cursor < len(body) and body[cursor] in " \t":
            cursor += 1
    begin = cursor
    while cursor < len(body) and body[cursor] not in " \t\r\n|":
        cursor += 1
    if begin < cursor:
        body = f"{body[:begin]}{_placeholder('command_password')}{body[cursor:]}"
    return body


def _from_literal(body: str, start: int) -> str:
    index = body.find("--from-literal", start)
    if index < 0:
        return body
    cursor = index + len("--from-literal")
    while cursor < len(body) and body[cursor] in " =":
        cursor += 1
    quote = ""
    if cursor < len(body) and body[cursor] in "'\"":
        quote = body[cursor]
        cursor += 1
    eq = body.find("=", cursor)
    if eq < 0:
        return body
    end = eq + 1
    while end < len(body) and body[end] not in " \t\r\n" and (
        not quote or body[end] != quote
    ):
        end += 1
    if end > eq + 1:
        body = f"{body[: eq + 1]}{_placeholder('secret')}{body[end:]}"
    return body


def _redact_commands(body: str) -> str:
    lower = body.lower()
    for command in _COMMANDS:
        pos = 0
        while True:
            found = lower.find(command, pos)
            if found < 0:
                break
            before = lower[found - 1] if found else " "
            after = (
                lower[found + len(command)]
                if found + len(command) < len(lower)
                else " "
            )
            if (before.isalnum() or before in "_-") or (
                after.isalnum() or after == "-"
            ):
                pos = found + len(command)
                continue
            if command in {"mysql", "mariadb", "mysqldump", "mariadb-dump"}:
                body = _command_flag_value(
                    body, found, ("-p", "--password"), ordinary_ok=True
                )
            elif command == "sshpass":
                body = _command_flag_value(body, found, ("-p",), ordinary_ok=False)
            elif command in {
                "docker login",
                "podman login",
                "helm registry login",
                "az login",
            }:
                body = _command_flag_value(
                    body, found, ("-p", "--password"), ordinary_ok=False
                )
            elif command == "wget":
                body = _command_flag_value(
                    body, found, ("--http-password",), ordinary_ok=False
                )
            elif command == "curl":
                body = _curl_user(body, found)
            elif command == "psexec":
                body = _command_flag_value(body, found, ("-p",), ordinary_ok=False)
            elif command == "htpasswd":
                body = _htpasswd(body, found)
            elif command == "net use":
                body = _net_use(body, found)
            elif command == "convertto-securestring":
                body = _convert_secure(body, found)
            elif command == "openssl":
                body = _openssl_pass(body, found)
            elif command == "echo":
                body = _echo_stdin(body, found)
            elif command == "kubectl":
                body = _from_literal(body, found)
            lower = body.lower()
            pos = found + len(command)
    return body


def _value_context(body: str, start: int, separator: str) -> str:
    prefix = body[:start]
    if "?" in prefix or "#" in prefix or (start > 0 and body[start - 1] == "&"):
        return "query"
    if ";" in prefix and prefix.rstrip().endswith(";"):
        return "ado"
    if separator.lower().startswith("%3d"):
        return "env"
    if separator == "=":
        before = prefix.rstrip()
        if before.endswith(("-e", "export")) or (
            start > 0 and body[start - 1] in " \t"
        ):
            return "env"
        return "env"
    if prefix.lstrip().startswith("{"):
        return "json"
    return "yaml"


def _value_span(
    body: str, start: int, key: str, separator: str, context: str
) -> tuple[int, str]:
    if start >= len(body):
        return start, ""
    if body[start] in "'\"":
        quote = body[start]
        end = start + 1
        while end < len(body):
            if body[end] == "\\":
                end += 2
                continue
            if body[end] == quote:
                return end + 1, body[start + 1 : end]
            end += 1
        return len(body), body[start + 1 :]
    if body[start] in "{[":
        opening = body[start]
        closing = "}" if opening == "{" else "]"
        depth = 0
        end = start
        while end < len(body):
            char = body[end]
            if char in "'\"":
                quote = char
                end += 1
                while end < len(body):
                    if body[end] == "\\":
                        end += 2
                        continue
                    if body[end] == quote:
                        break
                    end += 1
            elif char == opening:
                depth += 1
            elif char == closing:
                depth -= 1
                if depth == 0:
                    return end + 1, body[start : end + 1]
            end += 1
        return len(body), body[start:]
    if context == "query":
        end = start
        while end < len(body) and body[end] not in "&;#, \t\r\n\"'<>":
            end += 1
        return end, body[start:end]
    if context == "ado":
        end = start
        while end < len(body) and body[end] != ";":
            end += 1
        return end, body[start:end]
    normalized = _decode_key(key)
    compound = is_sensitive_key(key) and normalized not in {
        "pass",
        "sid",
        "session",
        "session_id",
        "sessionid",
        "signature",
        "sig",
        "auth",
        "authorization",
        "token",
        "secret",
        "credentials",
        "credential",
        "api_key",
        "apikey",
    }
    if context == "env":
        if not compound and normalized in {
            "pass",
            "sid",
            "session",
            "session_id",
            "sessionid",
            "auth",
            "signature",
            "sig",
        }:
            end = start
            while end < len(body) and body[end] not in " \t\r\n&;,#":
                end += 1
            return end, body[start:end]
        end = start
        while end < len(body) and body[end] not in "\r\n":
            end += 1
        text = body[start:end]
        for marker in (" ", "\t"):
            cursor = text.find(marker)
            while cursor >= 0:
                after = text[cursor + 1 :].lstrip()
                word = after.split(None, 1)[0].lower() if after else ""
                if word in _ENV_COMMANDS:
                    end = start + cursor
                    return end, body[start:end]
                cursor = text.find(marker, cursor + 1)
        return end, body[start:end]
    if context == "yaml":
        end = start
        while end < len(body) and body[end] not in "\r\n":
            end += 1
        return end, body[start:end]
    end = start
    while end < len(body) and body[end] not in " \t\r\n,}]":
        end += 1
    return end, body[start:end]


def _scan_inner_text(text: str) -> str:
    header = _header_redaction(text)
    if header is not None:
        return header
    return _scan_key_values(text)


def _redact_named_value_pairs(text: str) -> str:
    index = 0
    while True:
        found = text.find('"name"', index)
        if found < 0:
            return text
        cursor = found + 6
        while cursor < len(text) and text[cursor] in " \t":
            cursor += 1
        if cursor >= len(text) or text[cursor] != ":":
            index = cursor
            continue
        cursor += 1
        while cursor < len(text) and text[cursor] in " \t":
            cursor += 1
        if cursor >= len(text) or text[cursor] != '"':
            index = cursor
            continue
        end = cursor + 1
        while end < len(text):
            if text[end] == "\\":
                end += 2
                continue
            if text[end] == '"':
                break
            end += 1
        name = text[cursor + 1 : end]
        if not is_sensitive_key(name):
            index = end + 1
            continue
        value_key = text.find('"value"', end)
        if value_key < 0:
            index = end + 1
            continue
        vcursor = value_key + 7
        while vcursor < len(text) and text[vcursor] in " \t":
            vcursor += 1
        if vcursor >= len(text) or text[vcursor] != ":":
            index = value_key + 7
            continue
        vcursor += 1
        while vcursor < len(text) and text[vcursor] in " \t":
            vcursor += 1
        vend, _value = _value_span(text, vcursor, "value", ":", "json")
        if vcursor < len(text) and text[vcursor] in "'\"":
            quote = text[vcursor]
            text = f"{text[:vcursor]}{quote}{_placeholder('secret')}{quote}{text[vend:]}"
        else:
            text = f"{text[:vcursor]}{_placeholder('secret')}{text[vend:]}"
        index = vcursor + len(_placeholder("secret")) + 2


def _scan_key_values(body: str) -> str:
    if "=" not in body and ":" not in body and "%3d" not in body.lower():
        return body
    out: list[str] = []
    index = 0
    length = len(body)
    while index < length:
        char = body[index]
        start = index
        if char in "'\"":
            quote = char
            end = index + 1
            while end < length:
                if body[end] == "\\":
                    end += 2
                    continue
                if body[end] == quote:
                    break
                end += 1
            if end >= length:
                out.append(body[index:])
                break
            key = body[index + 1 : end]
            cursor = end + 1
            after_key = end + 1
        elif char.isalpha() or char == "_":
            cursor = index
            while cursor < length:
                if body[cursor].isalnum() or body[cursor] in "_-[]":
                    cursor += 1
                    continue
                if (
                    body[cursor] == "%"
                    and cursor + 2 < length
                    and all(item in _HEX for item in body[cursor + 1 : cursor + 3])
                    and chr(int(body[cursor + 1 : cursor + 3], 16)).isalnum()
                ):
                    cursor += 3
                    continue
                break
            key = body[index:cursor]
            after_key = cursor
        else:
            out.append(char)
            index += 1
            continue
        cursor = after_key
        while cursor < length and body[cursor] in " \t":
            cursor += 1
        separator = ""
        if cursor < length and body[cursor] in ":=":
            separator = body[cursor]
            cursor += 1
        elif body.startswith("%3D", cursor) or body.startswith("%3d", cursor):
            separator = body[cursor : cursor + 3]
            cursor += 3
        if not separator:
            if char in "'\"":
                out.append(char)
                out.append(_scan_inner_text(key))
                out.append(char)
            else:
                out.append(body[start:after_key])
            index = after_key
            continue
        value_start = cursor
        while value_start < length and body[value_start] in " \t":
            value_start += 1
        normalized_key = _decode_key(key)
        sensitive = is_sensitive_key(key)
        if normalized_key == "code":
            context = _value_context(body, start, separator)
            value_end, value = _value_span(body, value_start, key, separator, context)
            if context == "query" and not (value.isdigit() and len(value) <= 3):
                out.append(body[start:value_start])
                out.append(_placeholder("query_secret"))
                index = value_end
                continue
        if normalized_key == "key" and not sensitive:
            context = _value_context(body, start, separator)
            value_end, value = _value_span(body, value_start, key, separator, context)
            if context == "query" and value not in {"value", "title", "disk1"}:
                out.append(body[start:value_start])
                out.append(_placeholder("query_secret"))
                index = value_end
                continue
        if not sensitive:
            if value_start < length and body[value_start] in "'\"":
                quote = body[value_start]
                value_end, value = _value_span(
                    body, value_start, key, separator, _value_context(body, start, separator)
                )
                out.append(body[start : value_start + 1])
                out.append(_scan_inner_text(value))
                if value_end - 1 >= value_start and body[value_end - 1] == quote:
                    out.append(quote)
                index = value_end
                continue
            if value_start < length and body[value_start] in "{[":
                value_end, value = _value_span(
                    body, value_start, key, separator, _value_context(body, start, separator)
                )
                out.append(body[start:value_start])
                out.append(_scan_key_values(value))
                index = value_end
                continue
            out.append(body[start:value_start])
            index = value_start
            continue
        context = _value_context(body, start, separator)
        value_end, value = _value_span(body, value_start, key, separator, context)
        if not _ordinary_value(key, value):
            if normalized_key in {"cookie", "set_cookie"}:
                inner = value
                out.append(body[start:value_start])
                if value_start < length and body[value_start] in "'\"":
                    quote = body[value_start]
                    out.append(quote)
                    out.append(_redact_cookie_value(inner))
                    out.append(quote)
                else:
                    out.append(_redact_cookie_value(inner))
                index = value_end
                continue
            kind = "query_secret" if context == "query" else "secret"
            out.append(body[start:value_start])
            if value_start < length and body[value_start] in "'\"":
                quote = body[value_start]
                out.append(quote)
                out.append(_placeholder(kind))
                out.append(quote)
            else:
                out.append(_placeholder(kind))
            index = value_end
            continue
        if value_start < length and body[value_start] in "'\"":
            quote = body[value_start]
            out.append(body[start : value_start + 1])
            out.append(_scan_inner_text(value))
            if value_end - 1 >= value_start and body[value_end - 1] == quote:
                out.append(quote)
            index = value_end
            continue
        if value_start < length and body[value_start] in "{[":
            out.append(body[start:value_start])
            out.append(_scan_key_values(value))
            index = value_end
            continue
        out.append(body[start:value_start])
        index = value_start
    return "".join(out)


def _luhn(digits: str) -> bool:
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


def _redact_simple_pii(body: str) -> str:
    if "@" in body and "." in body:
        index = 0
        while True:
            at = body.find("@", index)
            if at < 0:
                break
            left = at
            while left > 0 and (
                body[left - 1].isalnum() or body[left - 1] in "._%+-"
            ):
                left -= 1
            right = at + 1
            while right < len(body) and (
                body[right].isalnum() or body[right] in ".-"
            ):
                right += 1
            if left < at and right > at + 1 and "." in body[at + 1 : right]:
                placeholder = _placeholder("email")
                body = f"{body[:left]}{placeholder}{body[right:]}"
                index = left + len(placeholder)
            else:
                index = at + 1
    if not any(char in _DIGITS for char in body):
        return body
    index = 0
    while index < len(body):
        if body[index] not in _DIGITS:
            index += 1
            continue
        end = index
        digits = ""
        while end < len(body) and (body[end].isdigit() or body[end] in " -"):
            if body[end].isdigit():
                digits += body[end]
            end += 1
        if 13 <= len(digits) <= 19 and _luhn(digits):
            body = f"{body[:index]}{_placeholder('payment_card')}{body[end:]}"
            index += len(_placeholder("payment_card"))
            continue
        if (
            len(digits) == 9
            and body[index : index + 3].isdigit()
            and body[index + 3] == "-"
            and body[index + 6] == "-"
        ):
            body = f"{body[:index]}{_placeholder('ssn')}{body[index + 11:]}"
            index += len(_placeholder("ssn"))
            continue
        index = max(index + 1, end)
    return body

def _redact_password_flags(body: str) -> str:
    index = 0
    while True:
        found = body.find("--password", index)
        if found < 0:
            return body
        cursor = found + len("--password")
        if cursor < len(body) and body[cursor] not in " =":
            index = cursor
            continue
        if cursor < len(body) and body[cursor] == "=":
            cursor += 1
        while cursor < len(body) and body[cursor] in " \t":
            cursor += 1
        quote = ""
        quote_start = cursor
        if cursor < len(body) and body[cursor] in "'\"":
            quote = body[cursor]
            cursor += 1
        end = cursor
        while end < len(body) and body[end] not in " \t\r\n" and (
            not quote or body[end] != quote
        ):
            end += 1
        value = body[cursor:end]
        if value and value.lower() not in {"flag", "deprecated"} and not _ordinary_value("pass", value):
            replacement = (
                f"{quote}{_placeholder('command_password')}{quote}"
                if quote
                else _placeholder("command_password")
            )
            skip = 1 if quote and end < len(body) and body[end] == quote else 0
            body = f"{body[:quote_start]}{replacement}{body[end + skip:]}"
            return body
        index = end


def _scan_line(line: str, state: _State) -> str:
    body = line.rstrip("\r\n")
    newline = line[len(body):]
    if state.folded_header:
        state.folded_header = False
        if body.strip():
            return f"{_placeholder('authorization')}{newline}"
    pending, handled = _yaml_pending(line, state)
    if handled:
        return pending
    yaml_body = _yaml_scan(line, state)
    if yaml_body != line:
        return yaml_body
    body = line.rstrip("\r\n")
    newline = line[len(body):]
    header = _header_redaction(body)
    if header is not None:
        if header.rstrip().lower().endswith(
            ("bearer", "basic", "token", "digest", "negotiate", "ntlm")
        ):
            state.folded_header = True
        return f"{header}{newline}"
    body = _redact_urls(body)
    body = _redact_commands(body)
    body = _redact_password_flags(body)
    body = _redact_named_value_pairs(body)
    if body.lstrip().startswith(('{\\"', '[\\"')):
        body = _scan_key_values(body.replace('\\"', '"')).replace('"', '\\"')
    else:
        body = _scan_key_values(body)
    body = _redact_known_tokens(body)
    body = _redact_slack_webhooks(body)
    body = _redact_simple_pii(body)
    return f"{body}{newline}"


def redact_text(text: str) -> str:
    """Redact credentials and personal data from one string."""
    if not text:
        return text
    text = _redact_private_blocks(text)
    state = _State()
    lines = text.splitlines(keepends=True)
    return "".join(_scan_line(line, state) for line in lines)


def redact_value(value: Any, *, max_depth: int = 32) -> Any:
    """Recursively redact a JSON-compatible value."""
    if max_depth <= 0:
        return "[TRUNCATED:depth]"
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        name = None
        for key in ("name", "key"):
            if key in value:
                name = value[key]
                break
        named = isinstance(name, str) and is_sensitive_key(name) and "value" in value
        for key, item in value.items():
            text_key = str(key)
            normalized = _decode_key(text_key)
            if normalized in {"cookie", "set_cookie"}:
                cleaned[text_key] = _redact_cookie_value(str(item))
            elif normalized == "remote_user" and isinstance(item, str):
                cleaned[text_key] = _redact_remote_user(item)
            elif named and key == "value" or is_sensitive_key(text_key):
                cleaned[text_key] = _placeholder("secret")
            else:
                cleaned[text_key] = redact_value(item, max_depth=max_depth - 1)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [redact_value(item, max_depth=max_depth - 1) for item in value]
    if isinstance(value, float):
        if not math.isfinite(value):
            return "NaN" if math.isnan(value) else (
                "Infinity" if value > 0 else "-Infinity"
            )
        return value
    if value is None or isinstance(value, (bool, int)):
        return value
    return redact_text(str(value))


def _redact_remote_user(value: str) -> str:
    user, separator, password = value.partition(":")
    if separator and password:
        return f"{redact_text(user)}:{_placeholder('command_password')}"
    return redact_text(value)


class Redactor:
    """Stateless facade used by parsers and the ingest pipeline."""

    def text(self, value: str) -> str:
        return redact_text(value)

    def value(self, value: Any) -> Any:
        return redact_value(value)

    def mapping(self, value: Mapping[str, Any]) -> dict[str, Any]:
        return redact_value(value)
