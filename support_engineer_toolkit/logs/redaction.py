"""Deterministic, always-on redaction of credentials and personal data.

Redaction is a linear scan. It does not use nested or backtracking-prone
regular expressions. Each line is walked once and recognisers for headers,
URLs, commands, key/value pairs, and known token prefixes decide whether a
value is a secret.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
from bisect import bisect_right
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

PLACEHOLDER_PREFIX = "[REDACTED:"
# One entry of a flow mapping; entries never overlap, so scanning stays linear.
_FLOW_ENTRY_RE = re.compile(r"(?<=[{,])[^,{}\[\]]*")
_MAX_NESTING = 8
_PRIVATE_BEGIN_RE = re.compile(
    r"(?<!-)-{4,}\s*begin\s+[a-z0-9 ]{0,80}?private key[a-z0-9 ]{0,80}-{4,}", re.IGNORECASE
)
_PRIVATE_END_RE = re.compile(
    r"(?<!-)-{4,}\s*end\s+[a-z0-9 ]{0,80}?private key[a-z0-9 ]{0,80}-{4,}", re.IGNORECASE
)

# ``cat a.pem b.pem`` can join an END line to the next BEGIN line. The END
# pattern would take both runs of hyphens and hide the second BEGIN.
_PRIVATE_JOIN_RE = re.compile(
    r"((?<!-)-{4,}\s*end\s+[a-z0-9 ]{0,80}?private key[a-z0-9 ]{0,80}-{4,5})(?=-{4,}\s*begin)",
    re.IGNORECASE,
)
# An access key ID has a fixed shape, so it ends at the first other character.
_AWS_KEY_ID_RE = re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])")
_SLACK_WEBHOOK_RE = re.compile(
    r"""(hooks\.slack\.com/(?:services|workflows)/)[^ \t\r\n"'<>]*""", re.IGNORECASE
)
_NET_USE_RE = re.compile(r"\bnet(?:\.exe)?[ \t]+use\b", re.IGNORECASE)
# A word, keeping quoted parts together, as in ``/user:"corp\\my user"``. A
# single quote groups only when it opens at the start of a word (or after ``:``)
# and closes at the end of one, so that apostrophes split or join nothing.
_SHELL_WORD_RE = re.compile(r"""(?:(?<![^ \t\r\n:])'[^'\r\n]*'(?![^ \t\r\n])|"[^"\r\n]*"?|[^ \t\r\n"])+""")
_SHELL_SEPARATORS = frozenset(
    {"&", "&&", "|", "||", ";", ">", ">>", ">nul", "1>nul", "2>nul", "2>&1"}
)
# Quoted attribute values may hold ``>``. No part of a tag may hold ``<``, so an
# unclosed tag is not rescanned at every character.
_XML_TAG_RE = re.compile(
    r"""<[A-Za-z](?:[^<>"']|"[^"<\r\n]*"|'[^'<\r\n]*'){0,2000}>"""
)
_XML_NAME_ATTR_RE = re.compile(
    r"""\b(?:key|name)\s*=\s*(["'])([^"'\r\n]{1,100})\1""", re.IGNORECASE
)
_XML_VALUE_ATTR_RE = re.compile(
    r"""(\bvalue\s*=\s*(["']))(?!\[REDACTED:[a-z0-9_]+\]\2)(?:(?!\2)[^\r\n])+""", re.IGNORECASE
)
# A word that is nothing but a placeholder, so there is no secret left in it.
_WHOLE_PLACEHOLDER_RE = re.compile(r"""["']?\[REDACTED:[a-z0-9_]+\][.,;:)\]}"']*""")
# How many records an unclosed ``<add key="Password"`` tag is followed for.
_XML_OPEN_TAG_LINES = 5
# A flow mapping line, possibly behind YAML anchors or tags.
_ANCHORED_FLOW_RE = re.compile(r"\s*(?:[&!]\S*\s+)*\{")
# Field names that say the value is a social security number, with or without
# dashes. ``ssn`` must be its own word, so that ``issn`` or ``process_n`` are not
# caught. "Social security" cannot be mistaken, so it may follow other letters.
_SSN_KEY_RE = re.compile(
    r"(?:(?<![a-z0-9])ssn(?:_?(?:number|no|num))?|"
    r"social_?security(?:_?(?:number|no|num))?)s?$"
)
# The same word at a camelCase boundary, as in ``userSSN``.
_CAMEL_SSN_RE = re.compile(r"[a-z0-9](?:SSN|Ssn)(?:Number|Num|No)?s?$")
# Yes/no names such as ``has_ssn`` and ``isSocialSecurity`` hold no number.
_SSN_FLAG_RE = re.compile(r"(?:has|is)_?(?:ssn|social)")
# Answers to a yes/no question, none of which can be a social security number.
_YES_NO = frozenset({"yes", "no", "true", "false", "0", "1"})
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
    "convertto-securestring",
    "openssl",
    "kubectl",
    "echo",
)

_COMMAND_MARKERS = {
    "mysql": ("-p", "--password"),
    "mariadb": ("-p", "--password"),
    "mysqldump": ("-p", "--password"),
    "mariadb-dump": ("-p", "--password"),
    "sshpass": ("-p",),
    "docker login": ("-p", "--password"),
    "podman login": ("-p", "--password"),
    "helm registry login": ("-p", "--password"),
    "az login": ("-p", "--password"),
    "wget": ("--http-password",),
    "curl": ("-u", "--user"),
    "psexec": ("-p",),
    "htpasswd": ("-b",),
    "convertto-securestring": ("'", '"'),
    "openssl": ("-passout", "-passin"),
    "echo": ("--password-stdin",),
    "kubectl": ("--from-literal",),
}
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
    return key.strip().strip("'\"").lower().replace("-", "_").replace(" ", "_")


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
        if (
            key[index] == "\\"
            and index + 5 < len(key)
            and key[index + 1] == "u"
            and all(char in _HEX for char in key[index + 2 : index + 6])
        ):
            out.append(chr(int(key[index + 2 : index + 6], 16)))
            index += 6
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
    named_ssn = _SSN_KEY_RE.search(normalized) or _CAMEL_SSN_RE.search(key)
    if named_ssn and not _SSN_FLAG_RE.match(normalized):
        return True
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


def _names_ssn(key: str) -> bool:
    return bool(_SSN_KEY_RE.search(_decode_key(key)) or _CAMEL_SSN_RE.search(key))


def _ordinary_value(key: str, value: str) -> bool:
    normalized = _decode_key(key)
    text = value.strip().strip("'\"")
    lower = text.lower()
    if not text or PLACEHOLDER_PREFIX in text:
        return True
    if lower in _STATUS_VALUES:
        return True
    if lower.rstrip(",;") in _YES_NO and _names_ssn(key):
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
        first = lower.split(None, 1)[0].rstrip(";,.")
        return first in _STATUS_VALUES or lower.startswith(("reset ", "must ", "see ", "min ", "the ")) or lower in {
            "(none)",
            "<none>",
        }
    return False


def _basic_should_redact(token: str) -> bool:
    if not token or not any(char.isalnum() for char in token):
        return False
    if token.startswith(("-", "/")):
        return False
    if any(
        char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
        for char in token
    ):
        return any(char in "!@#$%^&*()[]{};:'\"<>?\\|`~" for char in token)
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
            pieces.append(_redact_simple_pii(_redact_known_tokens(part)))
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


def _has_text_beside_cookies(body: str) -> bool:
    """Whether a cookie header line holds anything that is not a cookie."""
    name, _, value = body.partition(":")
    if name.strip().lower() not in {"cookie", "set-cookie"}:
        return False
    for part in value.split(";"):
        key, separator, _ = part.strip().partition("=")
        if not separator:
            if key and key.lower() not in _COOKIE_ATTRS:
                return True
        elif any(char.isspace() or char == ":" for char in key.strip()):
            return True
    return False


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
    private_block: bool = False
    private_end_label: str = ""
    putty_lines_remaining: int = 0
    putty_active: bool = False
    xml_secret_lines: int = 0


RedactionState = _State


def _indent(body: str) -> int:
    return len(body) - len(body.lstrip(" \t"))


def _split_yaml_key(body: str) -> tuple[int, str, str, str] | None:
    indent = _indent(body)
    text = body[indent:]
    if text.startswith("- "):
        indent += 2
        text = text[2:]
    if text.startswith(("{", "[")):
        return None
    if not text or text[0] == "#":
        return None
    if text[0] in "'\"":
        quote = text[0]
        end = 1
        while end < len(text):
            if text[end] == "\\":
                end += 2
                continue
            if text[end] == quote:
                break
            end += 1
        if end >= len(text):
            return None
        key, cursor = text[1:end], end + 1
    else:
        if "=" not in text and not text.endswith(":") and ": " not in text and ":\t" not in text:
            return None
        # YAML permits spaces in plain keys. A colon followed by whitespace
        # (or end of line) is the mapping delimiter; earlier colons belong to
        # the key text only when followed by whitespace too.
        delimiter = -1
        for candidate, char in enumerate(text):
            if char in ":=" and (
                char == "=" or candidate + 1 == len(text) or text[candidate + 1] in " \t"
            ):
                delimiter = candidate
                break
        if delimiter < 0:
            return None
        # A mapping key this long cannot be a useful credential field. In
        # particular, avoid normalizing a whole megabyte of delimiter noise
        # such as ``a:a:a:`` as one YAML key.
        if delimiter > 256:
            return None
        key, cursor = text[:delimiter].strip(), delimiter
        if not key or key.startswith("-"):
            return None
    while cursor < len(text) and text[cursor] in " \t":
        cursor += 1
    if cursor >= len(text) or text[cursor] not in ":=":
        return None
    # In a YAML block mapping, ':' is a key separator only when it ends the
    # line or is followed by separation whitespace. Otherwise it belongs to
    # the plain scalar (for example, a password such as "abc:def").
    if text[cursor] == ":" and cursor + 1 < len(text) and text[cursor + 1] not in " \t":
        return None
    rest = text[cursor + 1 :]
    return indent, key, text[cursor], rest.strip()


def _yaml_block_indicator(rest: str) -> bool:
    """Recognize block scalar markers after YAML tags and anchor properties."""
    for item in rest.split():
        if item.startswith(("|", ">")):
            return True
        if not item.startswith(("!", "&")):
            return False
    return False


def _yaml_pending(line: str, state: _State) -> tuple[str, bool]:
    body = line.rstrip("\r\n")
    newline = line[len(body):]
    if not body.strip():
        return line, True
    indent = _indent(body)
    stripped = body.strip()
    # Comments stay comments under pending scalar/list keys. In a block scalar,
    # YAML treats the same line as literal content and it must be redacted.
    if stripped.startswith("#") and state.pending_mode != "block":
        return line, False
    if state.pending_key is not None and indent > state.pending_indent:
        if state.pending_mode == "block":
            if stripped.startswith("#"):
                return f"{body[:indent]}{_placeholder('secret')}{newline}", True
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
            elif _split_yaml_key(body) is None:
                return f"{body[:indent]}{_placeholder('secret')}{newline}", True
            state.pending_key = None
            return line, False
        if state.pending_mode == "scalar":
            if _split_yaml_key(body) is not None and not stripped.startswith("-"):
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
    if (
        state.data_indent is not None
        and _ANCHORED_FLOW_RE.match(body)
        and body.strip() != "{}"
        and _indent(body) > state.data_indent
    ):
        return f"{body[: _indent(body)]}{_placeholder('secret')}{newline}"
    parsed = _split_yaml_key(body)
    if parsed:
        indent, key, _separator, rest = parsed
        normalized = _decode_key(key)
        if normalized == "kind" and rest.strip().strip("'\"").lower() == "secret":
            state.secret_doc = True
            state.data_indent = None
        elif state.secret_doc and normalized in {"data", "stringdata"}:
            state.data_indent = indent
            # An inline value such as ``stringData: {config: x}`` holds the
            # secrets on this line. Anchors, tags and comments hold none.
            if rest != "{}" and any(word[0] not in "&!" for word in rest.split("#")[0].split()):
                return f"{body[: body.find(':') + 1]} {_placeholder('secret')}{newline}"
        elif state.data_indent is not None and indent <= state.data_indent:
            state.data_indent = None
        if state.data_indent is not None and indent > state.data_indent:
            if _yaml_block_indicator(rest):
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
            if _yaml_block_indicator(rest):
                state.pending_key = key
                state.pending_indent = indent
                state.pending_mode = "block"
                return f"{body[: body.find(':') + 1]} {_placeholder('secret')}{newline}"
            if rest:
                return f"{body[: body.find(':') + 1]} {_placeholder('secret')}{newline}"
            state.pending_key = key
            state.pending_indent = indent
            state.pending_mode = "scalar"
        if is_sensitive_key(key) or normalized in {"secrets", "passwords"}:
            if _yaml_block_indicator(rest):
                state.pending_key = key
                state.pending_indent = indent
                state.pending_mode = "block"
                return f"{body[: body.find(':') + 1]} {_placeholder('secret')}{newline}"
            if rest.startswith("&"):
                anchor, _, value = rest.partition(" ")
                if value:
                    return f"{body[: body.find(':') + 1]} {anchor} {_placeholder('secret')}{newline}"
                state.pending_key = key
                state.pending_indent = indent
                state.pending_mode = "scalar"
                return line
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


def _redact_private_blocks(text: str, state: _State | None = None) -> str:
    # JSONL often stores a multi-line message as escaped newline sequences.
    # Let the same line-count logic handle that representation, then restore
    # the JSON string delimiters without decoding or changing other escapes.
    if "\\n" in text and (
        "PuTTY-User-Key-File-" in text or _PRIVATE_BEGIN_RE.search(text) is not None
    ):
        expanded = text.replace("\\r\\n", "\r\n").replace("\\n", "\n")
        cleaned = _redact_private_blocks(expanded, state)
        return cleaned.replace("\r\n", "\\r\\n").replace("\n", "\\n")
    if "private key" in text.lower():
        text = _PRIVATE_JOIN_RE.sub(r"\1 ", text)
    if state is not None and state.private_block:
        lower = text.lower()
        end_match = _PRIVATE_END_RE.search(lower) if "private key" in lower else None
        if end_match is None:
            body = text.rstrip("\r\n")
            newline = text[len(body):]
            return f"{_placeholder('private_key')}{newline}"
        state.private_block = False
        # The rest of this record can hold further key blocks.
        rest = _redact_private_blocks(text[end_match.end():], state)
        return f"{_placeholder('private_key')}{rest}"
    out: list[str] = []
    index = 0
    lower_text = text.lower()
    has_private_key_label = "private key" in lower_text
    if not has_private_key_label:
        out.append(text)
        index = len(text)
    while index < len(text) and has_private_key_label:
        begin_match = _PRIVATE_BEGIN_RE.search(lower_text, index)
        if begin_match is None:
            out.append(text[index:])
            break
        begin = begin_match.start()
        header_end = begin_match.end()
        out.append(text[index:begin])
        end_match = _PRIVATE_END_RE.search(lower_text, header_end)
        if end_match is None:
            out.append(_placeholder("private_key"))
            if state is not None:
                state.private_block = True
            index = len(text)
            break
        out.append(_placeholder("private_key"))
        index = end_match.end()
    result = "".join(out)
    lines = result.splitlines(keepends=True)
    cleaned: list[str] = []
    putty = state.putty_active if state is not None else False
    for line in lines:
        body = line.rstrip("\r\n")
        newline = line[len(body):]
        # Prefixes are common in collected logs, so inspect the PPK label at
        # its position in the line instead of requiring column zero.
        header = re.search(r"PuTTY-User-Key-File-[^:\s]{1,16}\s*:", body)
        private_count = re.search(r"Private-Lines\s*:\s*(\d+)", body)
        if putty and state is not None and state.putty_lines_remaining:
            if re.search(r"Private-MAC\s*:", body):
                cleaned.append(line)
                state.putty_lines_remaining = 0
                state.putty_active = False
                putty = False
                continue
            if _putty_line_has_no_payload(body):
                cleaned.append(line)
                continue
        if state is not None and state.putty_lines_remaining:
            cleaned.append(f"{_placeholder('private_key')}{newline}")
            state.putty_lines_remaining -= 1
            putty = state.putty_lines_remaining > 0
            state.putty_active = putty
            continue
        if header:
            putty = True
            cleaned.append(line)
            continue
        if putty and private_count:
            # A corrupt header can declare thousands of digits, which int()
            # refuses to convert. Any count that large means "all the rest".
            digits = private_count.group(1)
            count = int(digits) if len(digits) <= 9 else 10**9
            if state is not None:
                state.putty_lines_remaining = count
                state.putty_active = count > 0
            putty = count > 0
            cleaned.append(line)
            continue
        if putty and re.search(r"Private-MAC\s*:", body):
            cleaned.append(line)
            putty = False
            if state is not None:
                state.putty_active = False
            continue
        cleaned.append(line)
    if state is not None:
        state.putty_active = putty
    return "".join(cleaned)


def _putty_line_has_no_payload(body: str) -> bool:
    """Whether a log record carries no message content to count as PPK data."""
    if not body.strip():
        return True
    message = body
    if body.lstrip().startswith("{"):
        try:
            record = json.loads(body)
        except (TypeError, ValueError, RecursionError):
            record = None
        if isinstance(record, dict) and isinstance(record.get("message"), str):
            message = record["message"]
    message = message.strip()
    message = re.sub(r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?\s*", "", message)
    message = re.sub(r"^\[?(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\]?\s*[:\]-]?\s*", "", message, flags=re.IGNORECASE)
    return not message.strip()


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
    if "@" not in body:
        return body
    index = 0
    out: list[str] = []
    while True:
        marker = body.find("://", index)
        if marker < 0:
            scheme_marker = body.find("//", index)
            if scheme_marker < 0 or (
                scheme_marker > 0 and body[scheme_marker - 1].isalnum()
            ):
                out.append(body[index:])
                return "".join(out)
            start = scheme_marker + 2
        else:
            start = marker + 3
        next_marker = body.find("://", start)
        run_end = len(body) if next_marker < 0 else next_marker
        at = body.rfind("@", start, run_end)
        if at < 0:
            out.append(body[index:start])
            index = start
            continue
        colon = body.find(":", start, at)
        if colon < 0:
            out.append(body[index : at + 1])
            index = at + 1
            continue
        # A host:port authority followed by a path is already complete. An
        # @ later in the log message (for example an email address) is not
        # userinfo for that URL. The numeric-port check is bounded to this
        # URL candidate and remains linear over the scanned text.
        port_colon = body.rfind(":", start, at)
        port_end = port_colon + 1
        while port_colon >= 0 and port_end < at and body[port_end].isdigit():
            port_end += 1
        hostname = body[start:port_colon] if port_colon >= 0 else ""
        bracketed_ipv6 = (
            len(hostname) >= 4
            and hostname[0] == "["
            and hostname[-1] == "]"
            and ":" in hostname[1:-1]
            and all(char in _HEX + ":." for char in hostname[1:-1])
        )
        plain_hostname = (
            bool(hostname)
            and not any(char.isspace() or char == "@" for char in hostname)
            and (bracketed_ipv6 or ":" not in hostname)
            and ("." in hostname or hostname.lower() == "localhost" or bracketed_ipv6)
        )
        if (
            port_colon >= 0
            and plain_hostname
            and port_end > port_colon + 1
            and (
                port_end == len(body)
                or body[port_end] in "/ \t\r\n"
            )
            and any(char.isspace() for char in body[port_end:at])
        ):
            out.append(body[index : at + 1])
            index = at + 1
            continue
        host = body[at + 1 :]
        if not host or host[0] in " \t\r\n\"'<>":
            out.append(body[index : at + 1])
            index = at + 1
            continue
        out.append(body[index:start])
        out.append(_placeholder("credentials"))
        index = at


def _token_at(body: str, index: int) -> tuple[int, int]:
    start = index
    while start > 0 and (body[start - 1].isalnum() or body[start - 1] in "_+/=-"):
        start -= 1
    end = index
    while end < len(body) and (body[end].isalnum() or body[end] in "_+/=-."):
        end += 1
    while start < end and not (body[start].isalnum() or body[start] == "_"):
        start += 1
    return start, end


def _redact_known_tokens(body: str) -> str:
    markers = (
        "AKIA",
        "ASIA",
        "AIza",
        "github_pat_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "glpat-",
        "xox",
        "sk_live_",
        "sk_test_",
        "sk-proj-",
        "sk-",
        "npm_",
        "SG.",
        "hf_",
        "eyJ",
        "Basic",
        "Bearer",
    )
    if not any(marker in body for marker in markers) and "secret" not in body.lower():
        return body
    out: list[str] = []
    index = 0
    while index < len(body):
        char = body[index]
        if char in "._+/=-":
            out.append(char)
            index += 1
            continue
        if not (char.isalnum() or char in "_+/=-."):
            out.append(char)
            index += 1
            continue
        if char not in "AaGgXxSsNnEeBbHh":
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
        # Sentence punctuation is a boundary, not part of an exact-shape key.
        core = token.rstrip(".,;:)]\"'")
        end -= len(token) - len(core)
        token = core
        if len(token) < 12 and token not in {"Basic", "Bearer"}:
            out.append(body[index:end])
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
        elif token.startswith("SG.") and token.count(".") == 2 and len(token) >= 50:
            replacement = _placeholder("sendgrid_key")
        elif token.startswith("hf_") and len(token) >= 33 and token[3:].isalnum():
            replacement = _placeholder("huggingface_token")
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
            out.append(body[index:start])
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
        out.append(body[index:end])
        index = end
    return "".join(out)


def _redact_slack_webhooks(body: str) -> str:
    return _SLACK_WEBHOOK_RE.sub(lambda match: match.group(1) + _placeholder("slack_webhook"), body)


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
        while end < len(body) and body[end] not in "\r\n":
            if quote and body[end] == quote:
                break
            if quote and body[end] == "\\" and end + 1 < len(body):
                end += 2
                continue
            if not quote and body[end] in " \t":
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
        while end < len(body) and body[end] not in "\r\n":
            if quote and body[end] == quote:
                break
            if quote and body[end] == "\\" and end + 1 < len(body):
                end += 2
                continue
            if not quote and body[end] in " \t":
                break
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


def _convert_secure(body: str, start: int) -> str:
    cursor = start + len("ConvertTo-SecureString")
    while cursor < len(body) and body[cursor] in " \t":
        cursor += 1
    if cursor < len(body) and body[cursor] in "'\"":
        quote = body[cursor]
        end = cursor + 1
        while end < len(body):
            if body[end] == "\\" and end + 1 < len(body):
                end += 2
                continue
            if body[end] == quote:
                return f"{body[:cursor]}{quote}{_placeholder('command_password')}{quote}{body[end + 1:]}"
            end += 1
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
    while end < len(body) and body[end] not in " \t\r\n":
        if quote and body[end] == quote:
            break
        if quote and body[end] == "\\" and end + 1 < len(body):
            end += 2
            continue
        end += 1
    if end > eq + 1:
        body = f"{body[: eq + 1]}{_placeholder('secret')}{body[end:]}"
    return body


def _redact_commands(body: str) -> str:
    lower = body.lower()
    matches: list[tuple[int, str]] = []
    for command in _COMMANDS:
        markers = _COMMAND_MARKERS.get(command)
        if markers and not any(marker in lower for marker in markers):
            continue
        if command == "echo" and ("--password-stdin" not in lower or "|" not in lower):
            continue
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
            if not (
                (before.isalnum() or before in "_-.\\/")
                or (after.isalnum() or after in "_-")
            ):
                matches.append((found, command))
            pos = found + len(command)
    if not matches:
        return body
    matches.sort()
    out: list[str] = []
    cursor = 0
    for number, (found, command) in enumerate(matches):
        if found < cursor:
            continue
        if command == "echo":
            segment_end = len(body)
        else:
            segment_end = (
                matches[number + 1][0] if number + 1 < len(matches) else len(body)
            )
        out.append(body[cursor:found])
        segment = body[found:segment_end]
        if command in {"mysql", "mariadb", "mysqldump", "mariadb-dump"}:
            start = 0
            while True:
                cleaned = _command_flag_value(
                    segment, start, ("-p", "--password"), ordinary_ok=True
                )
                if cleaned == segment:
                    break
                segment = cleaned
                marker = segment.find(_placeholder("command_password"), start)
                start = marker + len(_placeholder("command_password"))
        elif command == "sshpass":
            segment = _command_flag_value(segment, 0, ("-p",), ordinary_ok=False)
        elif command in {
            "docker login",
            "podman login",
            "helm registry login",
            "az login",
        }:
            segment = _command_flag_value(
                segment, 0, ("-p", "--password"), ordinary_ok=False
            )
        elif command == "wget":
            segment = _command_flag_value(
                segment, 0, ("--http-password",), ordinary_ok=False
            )
        elif command == "curl":
            segment = _curl_user(segment, 0)
        elif command == "psexec":
            segment = _command_flag_value(segment, 0, ("-p",), ordinary_ok=False)
        elif command == "htpasswd":
            segment = _htpasswd(segment, 0)
        elif command == "convertto-securestring":
            segment = _convert_secure(segment, 0)
        elif command == "openssl":
            segment = _openssl_pass(segment, 0)
        elif command == "echo":
            segment = _echo_stdin(segment, 0)
        elif command == "kubectl":
            segment = _from_literal(segment, 0)
        out.append(segment)
        cursor = segment_end
    out.append(body[cursor:])
    return "".join(out)

def _value_context(body: str, start: int, separator: str) -> str:
    cursor = start - 1
    while cursor >= 0 and body[cursor] in " \t":
        cursor -= 1
    previous = body[cursor] if cursor >= 0 else ""
    if previous and previous in "?&#":
        return "query"
    if previous == ";":
        return "ado"
    if separator.lower().startswith("%3d"):
        return "env"
    if separator == "=":
        return "env"
    if previous and previous in "{[,:":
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
            if body[end] == "&":
                probe = end + 1
                key_end = probe
                while key_end < len(body) and (body[key_end].isalnum() or body[key_end] in "_-\\"):
                    key_end += 1
                assign = key_end
                while assign < len(body) and body[assign] in " \t":
                    assign += 1
                if key_end > probe and assign < len(body) and body[assign] == "=":
                    break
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
        while end < len(body) and body[end] not in "\r\n#":
            if body[end] in "&;":
                probe = end + 1
                key_end = probe
                while key_end < len(body) and (body[key_end].isalnum() or body[key_end] in "_-\\"):
                    key_end += 1
                assign = key_end
                while assign < len(body) and body[assign] in " \t":
                    assign += 1
                if key_end > probe and assign < len(body) and body[assign] == "=":
                    return end, body[start:end].rstrip()
                end += 1
                continue
            if body[end] == ",":
                probe = end + 1
                while probe < len(body) and body[probe] in " \t":
                    probe += 1
                key_end = probe
                while key_end < len(body) and (body[key_end].isalnum() or body[key_end] in "_-\\"):
                    key_end += 1
                assign = key_end
                while assign < len(body) and body[assign] in " \t":
                    assign += 1
                if key_end > probe and assign < len(body) and body[assign] == "=":
                    return end, body[start:end].rstrip()
                end += 1
                continue
            if body[end] in " \t":
                probe = end
                while probe < len(body) and body[probe] in " \t":
                    probe += 1
                word_end = probe
                while word_end < len(body) and (body[word_end].isalnum() or body[word_end] in "_-./"):
                    word_end += 1
                word = body[probe:word_end].lower()
                if word in _ENV_COMMANDS:
                    return end, body[start:end].rstrip()
                # A following assignment begins a new value even without a
                # whitespace-delimited command (for example password=x token=y).
                key_end = probe
                while key_end < len(body) and (body[key_end].isalnum() or body[key_end] in "_-\\"):
                    key_end += 1
                assign = key_end
                while assign < len(body) and body[assign] in " \t":
                    assign += 1
                if key_end > probe and assign < len(body) and body[assign] == "=":
                    return end, body[start:end].rstrip()
                end = probe
                continue
            end += 1
        return end, body[start:end].rstrip()
    if context == "yaml":
        end = start
        while end < len(body) and body[end] not in "\r\n":
            if body[end] == ",":
                probe = end + 1
                while probe < len(body) and body[probe] in " \t":
                    probe += 1
                key_end = probe
                while key_end < len(body) and (body[key_end].isalnum() or body[key_end] in "_-\\"):
                    key_end += 1
                assign = key_end
                while assign < len(body) and body[assign] in " \t":
                    assign += 1
                if key_end > probe and assign < len(body) and body[assign] == "=":
                    return end, body[start:end].rstrip()
            end += 1
        return end, body[start:end]
    end = start
    while end < len(body) and body[end] not in " \t\r\n,}]":
        end += 1
    return end, body[start:end]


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


def _redact_yaml_flow_named_pairs(text: str) -> str:
    """Redact YAML flow ``name``/``value`` pairs, including unquoted keys."""
    if "{" not in text and "[" not in text:
        return text
    lowered = text.lower()
    has_sensitive_marker = any(
        marker in lowered
        for marker in (
            "pass", "pwd", "secret", "token", "api", "access", "private",
            "auth", "credential",
        )
    )
    has_named_fields = "name" in lowered and "value" in lowered
    if not has_sensitive_marker and not has_named_fields:
        return text
    # A name/value pair needs both fields and a nonempty scalar value. These
    # checks keep repeated, unfinished flow prefixes from making the regexes
    # retry at every opener. A closed nested value remains eligible below.
    has_scalar_value = has_named_fields and re.search(
        r"(?i)value\s*:\s*[^,{[}\]\s]", text
    ) is not None
    has_closed_value = has_named_fields and ("}" in text or "]" in text)
    if has_scalar_value or has_closed_value:
        pattern = re.compile(
        r"(?i)(?P<open>(?:^|[\[{,]\s*)['\"]?name['\"]?\s*:\s*)"
        r"(?P<name>['\"]?[^,'\"{[}\]]+?['\"]?)"
        r"(?P<middle>\s*,\s*['\"]?value['\"]?\s*:\s*)"
        r"(?P<value>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^,{[}\]]+)"
        )

        def replace(match: re.Match[str]) -> str:
            if not is_sensitive_key(match.group("name").strip().strip("'\"")):
                return match.group(0)
            value = match.group("value")
            quote = value[0] if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"" else ""
            replacement = f"{quote}{_placeholder('secret')}{quote}"
            return match.group("open") + match.group("name") + match.group("middle") + replacement

        text = pattern.sub(replace, text)
        reverse = re.compile(
        r"(?i)(?P<open>(?:^|[\[{,]\s*)['\"]?value['\"]?\s*:\s*)"
        r"(?P<value>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^,{[}\]]+)"
        r"(?P<middle>\s*,\s*['\"]?name['\"]?\s*:\s*)"
        r"(?P<name>\"[^\"]*\"|'[^']*'|[^,'\"{[}\]]+)"
        )

        def replace_reverse(match: re.Match[str]) -> str:
            if not is_sensitive_key(match.group("name").strip().strip("'\"")):
                return match.group(0)
            value = match.group("value")
            quote = value[0] if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"" else ""
            return (
                match.group("open")
                + f"{quote}{_placeholder('secret')}{quote}"
                + match.group("middle")
                + match.group("name")
            )

        text = reverse.sub(replace_reverse, text)
    return _redact_flow_spaced_keys(text)


def _redact_flow_spaced_keys(text: str) -> str:
    """Redact flow mapping entries whose sensitive key contains spaces."""
    out: list[str] = []
    cursor = 0
    for match in _FLOW_ENTRY_RE.finditer(text):
        entry = match.group(0)
        colon = entry.find(":")
        if colon < 0:
            continue
        key = entry[:colon].strip().strip("'\"")
        if " " not in key or len(key) > 256 or not is_sensitive_key(key):
            continue
        value = entry[colon + 1 :].strip()
        if not value:
            continue
        quote = value[0] if value[0] in "'\"" else ""
        out.append(text[cursor : match.start()])
        out.append(f"{entry[: colon + 1]} {quote}{_placeholder('secret')}{quote}")
        if quote and (len(value) < 2 or value[-1] != quote):
            # The quoted value runs past this entry (it holds a comma or a
            # bracket), so hide the rest of the line rather than guess its end.
            tail = text.rstrip("\r\n")
            closer = "}" if tail.endswith("}") else ""
            out.append(closer + text[len(tail) :])
            return "".join(out)
        cursor = match.end()
    out.append(text[cursor:])
    return "".join(out)


def _redact_sensitive_assignments(text: str) -> str:
    """Redact sensitive assignments even inside malformed nested structures.

    The structured scanner intentionally stops descending after a fixed nesting
    depth. A malformed outer value can therefore otherwise hide a plain
    ``password=...`` assignment later in the same line. This pass only looks for
    sensitive key tokens and leaves value parsing to the shared span logic.
    """
    # Most log lines contain no candidate sensitive key at all. Avoid a Python
    # character-by-character pass for those lines; these fragments cover every
    # substring family recognized by is_sensitive_key (false positives only
    # make the full scanner run).
    lowered = text.lower()
    if not any(
        fragment in lowered
        for fragment in (
            "pass", "pwd", "secret", "token", "api", "access", "private",
            "auth", "cookie", "session", "sid", "signature", "sig", "ticket",
            "saml", "pin", "credential", "key", "card", "cvv", "cvc", "ssn", "aws",
            "x_amz", "x_goog",
        )
    ):
        return text
    out: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if not (char.isalpha() or char == "_"):
            out.append(char)
            index += 1
            continue
        if index and (text[index - 1].isalnum() or text[index - 1] in "_-.%"):
            out.append(char)
            index += 1
            continue
        end = index + 1
        while end < length:
            if text[end].isalnum() or text[end] in "_-":
                end += 1
                continue
            if text[end] == "\\" and end + 5 < length and text[end + 1] == "u" and all(c in _HEX for c in text[end + 2:end + 6]):
                end += 6
                continue
            break
        key = text[index:end]
        cursor = end
        while cursor < length and text[cursor] in " \t":
            cursor += 1
        if cursor >= length or text[cursor] not in ":=":
            out.append(char)
            index += 1
            continue
        separator = text[cursor]
        value_start = cursor + 1
        while value_start < length and text[value_start] in " \t":
            value_start += 1
        if not is_sensitive_key(key):
            out.append(char)
            index += 1
            continue
        context = _value_context(text, index, separator)
        if context == "query" or _decode_key(key) in {
            "authorization",
            "proxy_authorization",
        }:
            out.append(char)
            index += 1
            continue
        value_end, value = _value_span(text, value_start, key, separator, context)
        if _ordinary_value(key, value):
            out.append(char)
            index += 1
            continue
        out.append(text[index:value_start])
        if value_start < length and text[value_start] in "'\"":
            quote = text[value_start]
            out.append(f"{quote}{_placeholder('secret')}{quote}")
        else:
            out.append(_placeholder("secret"))
        index = max(value_end, value_start + 1)
        if index < length and text[index] in "&;":
            delimiter = text[index]
            probe = index + 1
            if text.startswith("after=", probe):
                value_start = probe + len("after=")
                value_end = value_start
                while value_end < length and text[value_end] not in "&; \t\r\n":
                    value_end += 1
                out.append(delimiter + "after=" + _placeholder("secret"))
                index = value_end
    return "".join(out)



def _scan_escaped_json(value: str) -> str:
    """Scan JSON text that is escaped inside another JSON string.

    Unescaping is capped at four layers. At each layer we scan before removing
    the next escape layer, so we stop at the first representation the normal
    scanner understands instead of unescaping past it.
    """
    if '\\"' not in value:
        return value
    candidates: list[tuple[int, str, str]] = []
    decoded = value
    for layers in range(5):
        if "{" in decoded or "[" in decoded:
            cleaned = _scan_key_values(decoded)
            if cleaned != decoded:
                prefix = 0
                while (
                    prefix < len(decoded)
                    and prefix < len(cleaned)
                    and decoded[prefix] == cleaned[prefix]
                ):
                    prefix += 1
                suffix = 0
                while (
                    suffix < len(decoded) - prefix
                    and suffix < len(cleaned) - prefix
                    and decoded[-1 - suffix] == cleaned[-1 - suffix]
                ):
                    suffix += 1
                old = decoded[prefix : len(decoded) - suffix if suffix else None]
                new = cleaned[prefix : len(cleaned) - suffix if suffix else None]
                if old and old in value:
                    candidates.append((len(old), old, new))
        if '\\"' not in decoded or layers >= 4:
            break
        decoded = decoded.replace('\\"', '"')
    if not candidates:
        return value
    _length, old, new = min(candidates, key=lambda item: item[0])
    return value.replace(old, new, 1)


def _scan_key_values(body: str, depth: int = 0) -> str:
    if (
        "=" not in body
        and ":" not in body
        and "%3d" not in body
        and "%3D" not in body
    ):
        return body
    out: list[str] = []
    # Each frame is (text, index, end, depth, closing). Closing is appended
    # when the frame is exhausted, which lets quoted values nest without
    # Python recursion.
    stack: list[tuple[str, int, int, int, str]] = [(body, 0, len(body), depth, "")]
    while stack:
        current, index, end, frame_depth, closing = stack[-1]
        if index >= end:
            stack.pop()
            if closing:
                out.append(closing)
            continue
        char = current[index]
        start = index
        if char == "[" and current.startswith(PLACEHOLDER_PREFIX, index):
            close = current.find("]", index)
            if close >= 0:
                out.append(current[index : close + 1])
                stack[-1] = (current, close + 1, end, frame_depth, closing)
                continue
        if char in "'\"":
            quote = char
            key_end = index + 1
            while key_end < end:
                if current[key_end] == "\\":
                    key_end += 2
                    continue
                if current[key_end] == quote:
                    break
                key_end += 1
            if key_end >= end:
                out.append(current[index:])
                stack[-1] = (current, end, end, frame_depth, closing)
                continue
            key = current[index + 1 : key_end]
            cursor = key_end + 1
            after_key = key_end + 1
        elif char.isalpha() or char == "_":
            cursor = index
            while cursor < end:
                if current[cursor].isalnum() or current[cursor] in "_-[]":
                    cursor += 1
                    continue
                if (
                    current[cursor] == "%"
                    and cursor + 2 < end
                    and all(item in _HEX for item in current[cursor + 1 : cursor + 3])
                    and chr(int(current[cursor + 1 : cursor + 3], 16)).isalnum()
                ):
                    cursor += 3
                    continue
                break
            key = current[index:cursor]
            after_key = cursor
        else:
            out.append(char)
            stack[-1] = (current, index + 1, end, frame_depth, closing)
            continue
        cursor = after_key
        while cursor < end and current[cursor] in " \t":
            cursor += 1
        separator = ""
        if cursor < end and current[cursor] in ":=":
            separator = current[cursor]
            cursor += 1
        elif current.startswith("%3D", cursor) or current.startswith("%3d", cursor):
            separator = current[cursor : cursor + 3]
            cursor += 3
        if not separator:
            if char in "'\"":
                out.append(char)
                header = _header_redaction(key)
                if header is not None:
                    out.append(header)
                    out.append(char)
                elif frame_depth < _MAX_NESTING:
                    stack[-1] = (current, after_key, end, frame_depth, closing)
                    stack.append((key, 0, len(key), frame_depth + 1, char))
                    continue
                else:
                    out.append(key)
                    out.append(char)
            else:
                out.append(current[start:after_key])
            stack[-1] = (current, after_key, end, frame_depth, closing)
            continue
        value_start = cursor
        while value_start < end and current[value_start] in " \t":
            value_start += 1
        normalized_key = _decode_key(key)
        sensitive = is_sensitive_key(key)
        if normalized_key == "code":
            context = _value_context(current, start, separator)
            if context == "query":
                value_end, value = _value_span(
                    current, value_start, key, separator, context
                )
                if not (value.isdigit() and len(value) <= 3):
                    out.append(current[start:value_start])
                    out.append(_placeholder("query_secret"))
                    stack[-1] = (current, value_end, end, frame_depth, closing)
                    continue
        if normalized_key == "key" and not sensitive:
            context = _value_context(current, start, separator)
            if context == "query":
                value_end, value = _value_span(
                    current, value_start, key, separator, context
                )
                if value not in {"value", "title", "disk1"}:
                    out.append(current[start:value_start])
                    out.append(_placeholder("query_secret"))
                    stack[-1] = (current, value_end, end, frame_depth, closing)
                    continue
        if not sensitive:
            if value_start < end and current[value_start] in "'\"":
                quote = current[value_start]
                value_end, value = _value_span(
                    current, value_start, key, separator,
                    _value_context(current, start, separator),
                )
                escaped = _scan_escaped_json(value)
                if escaped != value:
                    out.append(current[start : value_start + 1])
                    out.append(escaped)
                    if value_end - 1 >= value_start and current[value_end - 1] == quote:
                        out.append(quote)
                    stack[-1] = (current, value_end, end, frame_depth, closing)
                    continue
                out.append(current[start : value_start + 1])
                header = _header_redaction(value)
                if header is not None:
                    out.append(header)
                    if value_end - 1 >= value_start and current[value_end - 1] == quote:
                        out.append(quote)
                elif frame_depth < _MAX_NESTING:
                    has_close = value_end - 1 >= value_start and current[value_end - 1] == quote
                    stack[-1] = (current, value_end, end, frame_depth, closing)
                    stack.append((value, 0, len(value), frame_depth + 1, quote if has_close else ""))
                    continue
                else:
                    out.append(value)
                    if value_end - 1 >= value_start and current[value_end - 1] == quote:
                        out.append(quote)
                stack[-1] = (current, value_end, end, frame_depth, closing)
                continue
            out.append(current[start:value_start])
            stack[-1] = (current, value_start, end, frame_depth, closing)
            continue
        context = _value_context(current, start, separator)
        value_end, value = _value_span(current, value_start, key, separator, context)
        if not _ordinary_value(key, value):
            if normalized_key in {"cookie", "set_cookie"}:
                inner = value
                out.append(current[start:value_start])
                if value_start < end and current[value_start] in "'\"":
                    quote = current[value_start]
                    out.append(quote)
                    out.append(_redact_cookie_value(inner))
                    out.append(quote)
                else:
                    out.append(_redact_cookie_value(inner))
                stack[-1] = (current, value_end, end, frame_depth, closing)
                continue
            kind = "query_secret" if context == "query" else "secret"
            out.append(current[start:value_start])
            if value_start < end and current[value_start] in "'\"":
                quote = current[value_start]
                out.append(quote)
                out.append(_placeholder(kind))
                out.append(quote)
            else:
                out.append(_placeholder(kind))
            stack[-1] = (current, value_end, end, frame_depth, closing)
            continue
        if value_start < end and current[value_start] in "'\"":
            quote = current[value_start]
            out.append(current[start : value_start + 1])
            header = _header_redaction(value)
            if header is not None:
                out.append(header)
                if value_end - 1 >= value_start and current[value_end - 1] == quote:
                    out.append(quote)
            elif frame_depth < _MAX_NESTING:
                has_close = value_end - 1 >= value_start and current[value_end - 1] == quote
                stack[-1] = (current, value_end, end, frame_depth, closing)
                stack.append((value, 0, len(value), frame_depth + 1, quote if has_close else ""))
                continue
            else:
                out.append(value)
                if value_end - 1 >= value_start and current[value_end - 1] == quote:
                    out.append(quote)
            stack[-1] = (current, value_end, end, frame_depth, closing)
            continue
        out.append(current[start:value_start])
        stack[-1] = (current, value_start, end, frame_depth, closing)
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
        replacements: list[tuple[int, int, str]] = []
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
                replacements.append((left, right, _placeholder("email")))
                index = right
            else:
                index = at + 1
        if replacements:
            out: list[str] = []
            cursor = 0
            for start, end, replacement in replacements:
                out.extend((body[cursor:start], replacement))
                cursor = end
            out.append(body[cursor:])
            body = "".join(out)
    if not any(char in _DIGITS for char in body):
        return body
    ssn_replacements: list[tuple[int, int, str]] = []
    card_replacements: list[tuple[int, int, str]] = []
    card_layouts = {(4, 4, 4, 4), (4, 6, 5), (4, 4, 5), (4, 6, 4), (4, 4, 4, 4, 3)}
    index = 0
    while index < len(body):
        if body[index] not in _DIGITS:
            index += 1
            continue
        start = index
        # Inspect a maximal number/space/hyphen span once, then examine only
        # bounded group windows. This keeps long lines linear.
        end = index
        while end < len(body) and (body[end] in _DIGITS or body[end] in " -"):
            end += 1
        groups: list[tuple[int, int, str]] = []
        cursor = start
        while cursor < end:
            if body[cursor] not in _DIGITS:
                cursor += 1
                continue
            group_start = cursor
            while cursor < end and body[cursor] in _DIGITS:
                cursor += 1
            groups.append((group_start, cursor, body[group_start:cursor]))

        # SSNs have an unambiguous exact shape and can occur within a larger span.
        cursor = start
        while cursor + 11 <= end:
            if (body[cursor:cursor + 3].isdigit() and body[cursor + 3] == "-"
                    and body[cursor + 4:cursor + 6].isdigit() and body[cursor + 6] == "-"
                    and body[cursor + 7:cursor + 11].isdigit()):
                ssn_replacements.append((cursor, cursor + 11, _placeholder("ssn")))
                cursor += 11
            else:
                cursor += 1

        for group_index, (group_start, group_end, group) in enumerate(groups):
            # Unseparated cards are candidates on their own. A grouped format
            # uses only its defined group shapes, so neighboring identifiers do
            # not get combined into one failed candidate.
            candidates = [(group_start, group_end, group)] if 13 <= len(group) <= 19 else []
            for layout in card_layouts:
                window = groups[group_index:group_index + len(layout)]
                if len(window) == len(layout) and tuple(len(item[2]) for item in window) == layout:
                    candidate = "".join(item[2] for item in window)
                    if _luhn(candidate):
                        candidates.append((window[0][0], window[-1][1], candidate))
            for cand_start, cand_end, digits in candidates:
                if 13 <= len(digits) <= 19 and _luhn(digits):
                    card_replacements.append((cand_start, cand_end, _placeholder("payment_card")))

        index = max(end, index + 1)

    # Keep non-overlapping matches; earlier candidates win within a span.
    card_replacements.sort(key=lambda replacement: (replacement[0], -replacement[1]))
    if not ssn_replacements and not card_replacements:
        return body
    output: list[str] = []
    position = 0
    # Both lists are in source order; merge them in linear time.
    ssn_index = card_index = 0
    while ssn_index < len(ssn_replacements) or card_index < len(card_replacements):
        if card_index >= len(card_replacements) or (
            ssn_index < len(ssn_replacements)
            and ssn_replacements[ssn_index][0] <= card_replacements[card_index][0]
        ):
            start, end, placeholder = ssn_replacements[ssn_index]
            ssn_index += 1
        else:
            start, end, placeholder = card_replacements[card_index]
            card_index += 1
        if start < position:
            continue
        output.extend((body[position:start], placeholder))
        position = end
    output.append(body[position:])
    return "".join(output)

def _names_share(word: str) -> bool:
    return word.lstrip("\"'").startswith(("\\\\", "//", "%", "$"))


def _net_use_secrets(words: list[re.Match[str]]) -> list[re.Match[str]]:
    """The words after one ``net use`` that may be its password."""
    found = []
    # The second word, unless it is visibly the share or a switch.
    if len(words) > 1 and not (
        _names_share(words[1][0])
        or words[1][0].startswith(("/", "-"))
        or _WHOLE_PLACEHOLDER_RE.fullmatch(words[1][0])
    ):
        found.append(words[1])
    for index, word in enumerate(words):
        if _names_share(word[0]):
            for later in words[index + 1 :]:
                if _WHOLE_PLACEHOLDER_RE.fullmatch(later[0]):
                    break  # already hidden: the words after it are not passwords
                if later[0] != "*" and not later[0].startswith("/"):
                    if later not in found:
                        found.append(later)
                    break
            break
    return found


def _net_use_commands(body: str, found: list[re.Match[str]]) -> list[re.Match[str]]:
    """Every ``net use`` that is not part of a quoted share name."""
    commands: list[re.Match[str]] = []
    quotes = 0
    opening = -1
    seen = 0
    for command in found:
        # Only look at the text since the last match, to stay linear.
        quotes += body.count('"', seen, command.start())
        last = body.rfind('"', seen, command.start())
        opening = opening if last < 0 else last
        seen = command.start()
        if commands and quotes % 2 and _names_share(body[opening + 1 : opening + 3]):
            continue
        commands.append(command)
    return commands


def _net_use_spans(body: str, commands: list[re.Match[str]]) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for number, command in enumerate(commands):
        limit = commands[number + 1].start() if number + 1 < len(commands) else len(body)
        words: list[re.Match[str]] = []
        for word in _SHELL_WORD_RE.finditer(body, command.end(), limit):
            if word[0] in _SHELL_SEPARATORS:
                break
            words.append(word)
        spans.extend(secret.span() for secret in _net_use_secrets(words))
    return spans


def _redact_net_use(body: str) -> str:
    """``net use [drive] \\\\server\\share [password] [/switches]``, every time it appears."""
    commands = list(_NET_USE_RE.finditer(body))
    spans = _net_use_spans(body, commands)
    unquoted = _net_use_commands(body, commands)
    if len(unquoted) < len(commands):
        # Quotes cannot be trusted to tell a share name from a command, so both
        # readings are hidden: the second never replaces the first.
        spans += _net_use_spans(body, unquoted)
    merged: list[list[int]] = []
    for start, end in sorted(spans):
        if merged and start < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    # Join once: rebuilding the line for every password is quadratic.
    pieces: list[str] = []
    cursor = 0
    for start, end in merged:
        pieces += (body[cursor:start], _placeholder("command_password"))
        cursor = end
    pieces.append(body[cursor:])
    return "".join(pieces)


def _redact_xml_attribute_tag(match: re.Match[str]) -> str:
    """``<add key="Password" value="..."/>``, in either order and either quote."""
    tag = match[0]
    if not _names_secret(tag):
        return tag
    return _hide_xml_values(tag)


def _names_secret(tag: str) -> bool:
    return any(is_sensitive_key(name[2]) for name in _XML_NAME_ATTR_RE.finditer(tag))


def _hide_xml_values(text: str) -> str:
    return _XML_VALUE_ATTR_RE.sub(lambda value: value[1] + _placeholder("secret"), text)


def _follow_open_xml_tag(line: str, state: _State) -> str:
    """Hide the value of a secret tag that goes on into later records."""
    if state.xml_secret_lines:
        line = _hide_xml_values(line)
        state.xml_secret_lines = 0 if ">" in line else state.xml_secret_lines - 1
    start = line.rfind("<")
    if start < 0 or not line[start + 1 : start + 2].isalpha():
        return line
    tail = line[start:]
    if _XML_TAG_RE.match(tail) or not _names_secret(tail):
        return line
    state.xml_secret_lines = _XML_OPEN_TAG_LINES
    return line[:start] + _hide_xml_values(tail)


def _redact_xml_elements(text: str) -> str:
    lower = text.lower()
    if "</" not in lower:
        return text
    closing_positions: dict[str, list[int]] = {}
    scan = 0
    while True:
        close_start = lower.find("</", scan)
        if close_start < 0:
            break
        name_start = close_start + 2
        name_end = name_start
        while name_end < len(lower) and (lower[name_end].isalnum() or lower[name_end] in "_:-"):
            name_end += 1
        if name_end > name_start and name_end < len(lower) and lower[name_end] == ">":
            closing_positions.setdefault(lower[name_start:name_end], []).append(close_start)
        scan = max(name_end, close_start + 2)
    out: list[str] = []
    index = 0
    while index < len(text):
        start = text.find("<", index)
        if start < 0:
            out.append(text[index:])
            break
        out.append(text[index:start])
        cursor = start + 1
        closing = cursor < len(text) and text[cursor] == "/"
        if closing:
            cursor += 1
        name_start = cursor
        while cursor < len(text) and (text[cursor].isalnum() or text[cursor] in "_:-"):
            cursor += 1
        name = text[name_start:cursor]
        tag_end = text.find(">", cursor)
        if (
            not name
            or closing
            or tag_end < 0
            or text[tag_end - 1] == "/"
            or not is_sensitive_key(name)
        ):
            out.append(text[start : tag_end + 1] if tag_end >= 0 else text[start:])
            index = tag_end + 1 if tag_end >= 0 else len(text)
            continue
        close_tag = f"</{name.lower()}>"
        positions = closing_positions.get(name.lower(), [])
        close_index = bisect_right(positions, tag_end)
        if close_index >= len(positions):
            out.append(text[start : tag_end + 1])
            index = tag_end + 1
            continue
        close = positions[close_index]
        content = text[tag_end + 1 : close] if close - tag_end <= 8 else ""
        answer = content.strip().lower() in _YES_NO and _names_ssn(name)
        out.append(text[start : tag_end + 1])
        out.append(content if answer else _placeholder("secret"))
        out.append(text[close : close + len(close_tag)])
        index = close + len(close_tag)
    return "".join(out)

def _redact_password_flags(body: str) -> str:
    index = 0
    copied_through = 0
    pieces: list[str] = []
    while True:
        found = body.find("--password", index)
        if found < 0:
            if not pieces:
                return body
            pieces.append(body[copied_through:])
            return "".join(pieces)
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
        while end < len(body) and body[end] not in "\r\n":
            if quote and body[end] == quote:
                break
            if quote and body[end] == "\\" and end + 1 < len(body):
                end += 2
                continue
            if not quote and body[end] in " \t":
                break
            end += 1
        value = body[cursor:end]
        if value and value.lower() not in {"flag", "deprecated"} and not _ordinary_value("pass", value):
            replacement = (
                f"{quote}{_placeholder('command_password')}{quote}"
                if quote
                else _placeholder("command_password")
            )
            skip = 1 if quote and end < len(body) and body[end] == quote else 0
            pieces.extend((body[copied_through:quote_start], replacement))
            copied_through = end + skip
            index = copied_through
            continue
        index = end


def _scan_line(line: str, state: _State) -> str:
    body = line.rstrip("\r\n")
    newline = line[len(body):]
    pass_through_header = False
    if state.folded_header:
        state.folded_header = False
        if body.strip():
            return f"{_placeholder('authorization')}{newline}"
    pending, handled = _yaml_pending(line, state)
    if handled:
        return pending
    yaml_body = _yaml_scan(line, state)
    if yaml_body != line:
        # YAML can redact one scalar while leaving adjacent material on the
        # same line. Keep the transformed line moving through generic scanners.
        line = yaml_body
    body = line.rstrip("\r\n")
    newline = line[len(body):]
    header = _header_redaction(body)
    if header is not None:
        if _has_text_beside_cookies(body):
            # Which words are secret cannot be told apart here, so the whole
            # value is hidden. Folding is judged on the redacted header, so
            # that a hidden value does not swallow the next record.
            if header.rstrip().lower().endswith(
                ("bearer", "basic", "token", "digest", "negotiate", "ntlm")
            ):
                state.folded_header = True
            return f"{body[: body.find(':') + 1]} {_placeholder('secret')}{newline}"
        if header != body:
            if header.rstrip().lower().endswith(
                ("bearer", "basic", "token", "digest", "negotiate", "ntlm")
            ):
                state.folded_header = True
            return f"{header}{newline}"
        # An unrecognized or status-like Authorization value is not proven
        # safe. Continue through assignment, token, and PII scanners.
        pass_through_header = True
        if body.rstrip().lower().endswith(
            ("bearer", "basic", "token", "digest", "negotiate", "ntlm")
        ):
            state.folded_header = True
    body = _redact_yaml_flow_named_pairs(body)
    body = _redact_sensitive_assignments(body)
    body = _redact_urls(body)
    body = _redact_net_use(body)
    body = _redact_commands(body)
    body = _redact_xml_elements(body)
    body = _XML_TAG_RE.sub(_redact_xml_attribute_tag, body)
    body = _redact_password_flags(body)
    body = _redact_named_value_pairs(body)
    if body.lstrip().startswith(('{\\"', '[\\"')):
        body = _scan_key_values(body.replace('\\"', '"')).replace('"', '\\"')
    else:
        if pass_through_header:
            colon = body.find(":")
            if colon >= 0:
                body = body[: colon + 1] + _scan_key_values(body[colon + 1 :])
        else:
            body = _scan_key_values(body)
    body = _redact_known_tokens(body)
    body = _redact_slack_webhooks(body)
    body = _redact_simple_pii(body)
    # Last, so that whole secrets and addresses are never split first.
    body = _AWS_KEY_ID_RE.sub(_placeholder("aws_access_key_id"), body)
    return f"{body}{newline}"


def redact_text(
    text: str, *, state: RedactionState | None = None
) -> str:
    """Redact credentials and personal data from one string.

    Passing a state carries pending multi-line secret context between calls,
    which is what the ingest pipeline uses across consecutive records.
    """
    if not text:
        return text
    active = state if state is not None else RedactionState()
    text = _redact_private_blocks(text, active)
    if "\n" in text:
        # A tag may name its secret on one line and give it on another.
        text = _XML_TAG_RE.sub(_redact_xml_attribute_tag, text)
    lines = text.splitlines(keepends=True)
    return "".join(
        _follow_open_xml_tag(_scan_line(line, active), active) for line in lines
    )


def _is_numeric_card(value: float) -> bool:
    """Whether a number, as opposed to text, is a payment card number.

    Cards start with 2 to 6. Millisecond and nanosecond timestamps start with 1,
    and some of them pass the checksum, so they are not taken for cards.
    """
    if not 10**12 <= value < 10**19 or value != int(value):
        return False
    digits = str(int(value))
    return digits[0] in "23456" and _luhn(digits)


def redact_value(value: Any, *, max_depth: int = 32) -> Any:
    """Recursively redact a JSON-compatible value."""
    if max_depth <= 0:
        return "[TRUNCATED:depth]"
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        next_suffix: dict[str, int] = {}
        name = None
        for key in ("name", "key"):
            if key in value:
                name = value[key]
                break
        named = isinstance(name, str) and is_sensitive_key(name) and "value" in value
        for key, item in value.items():
            text_key = str(key)
            normalized = _decode_key(text_key)
            emitted_key = redact_text(text_key)
            if emitted_key in cleaned:
                base_key = emitted_key
                suffix = next_suffix.get(base_key, 2)
                candidate = f"{base_key} [{suffix}]"
                while candidate in cleaned:
                    suffix += 1
                    candidate = f"{base_key} [{suffix}]"
                emitted_key = candidate
                next_suffix[base_key] = suffix + 1
            if _names_ssn(text_key) and str(item).strip().lower() in _YES_NO:
                # A yes/no answer such as ``userHasSSN`` holds no number.
                cleaned[emitted_key] = item
            elif normalized in {"cookie", "set_cookie"}:
                cleaned[emitted_key] = _redact_cookie_value(str(item))
            elif normalized == "remote_user" and isinstance(item, str):
                cleaned[emitted_key] = _redact_remote_user(item)
            elif named and key == "value" or is_sensitive_key(text_key):
                cleaned[emitted_key] = _placeholder("secret")
            else:
                cleaned[emitted_key] = redact_value(item, max_depth=max_depth - 1)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [redact_value(item, max_depth=max_depth - 1) for item in value]
    if isinstance(value, float):
        if not math.isfinite(value):
            return "NaN" if math.isnan(value) else (
                "Infinity" if value > 0 else "-Infinity"
            )
        return _placeholder("payment_card") if _is_numeric_card(value) else value
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return _placeholder("payment_card") if _is_numeric_card(value) else value
    return redact_text(str(value))


def _redact_remote_user(value: str) -> str:
    user, separator, password = value.partition(":")
    if separator and password:
        return f"{redact_text(user)}:{_placeholder('command_password')}"
    return redact_text(value)


class Redactor:
    """Facade used by parsers and the ingest pipeline."""

    def text(self, value: str, *, state: RedactionState | None = None) -> str:
        return redact_text(value, state=state)

    def value(self, value: Any) -> Any:
        return redact_value(value)

    def mapping(self, value: Mapping[str, Any]) -> dict[str, Any]:
        return redact_value(value)
