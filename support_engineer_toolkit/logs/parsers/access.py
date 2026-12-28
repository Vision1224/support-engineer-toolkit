"""Apache / NGINX common and combined access-log parser."""

from __future__ import annotations

import re

from ..model import LogRecord
from ..severity import severity_from_http_status
from ..timezones import TimestampError, parse_apache_timestamp
from .base import ParseContext, ParseError, nil

ACCESS_COMBINED = "access-combined"
ACCESS_COMMON = "access-common"

ACCESS_RE = re.compile(
    r'^(?P<remote>\S+) (?P<ident>\S+) (?P<user>\S+) '
    r'\[(?P<ts>[^\]]+)\] '
    r'"(?P<request>(?:\\.|[^"\\])*)" '
    r'(?P<status>\d{3}) (?P<bytes>\S+)'
    r'(?: "(?P<referer>(?:\\.|[^"\\])*)" "(?P<agent>(?:\\.|[^"\\])*)")?$'
)


def _unescape(value: str) -> str:
    return value.replace('\\"', '"').replace("\\\\", "\\")


class AccessLogParser:
    name = "access"
    source_format = ACCESS_COMMON

    def parse(self, line: str, context: ParseContext) -> LogRecord:
        match = ACCESS_RE.match(line)
        if not match:
            raise ParseError("unparseable", "line is not a common or combined access log")
        try:
            timestamp = parse_apache_timestamp(match.group("ts"))
        except TimestampError as exc:
            raise ParseError(exc.code, exc.detail) from None

        request = _unescape(match.group("request"))
        status = int(match.group("status"))
        combined = match.group("referer") is not None

        fields: dict[str, object] = {
            "remote_addr": match.group("remote"),
            "http_status": status,
        }
        ident = nil(match.group("ident"))
        if ident is not None:
            fields["ident"] = ident
        user = nil(match.group("user"))
        if user is not None:
            fields["remote_user"] = user
        raw_bytes = match.group("bytes")
        if raw_bytes.isdigit():
            fields["bytes"] = int(raw_bytes)

        parts = request.split(" ", 2)
        if len(parts) == 3:
            fields["http_method"] = parts[0]
            fields["path"] = parts[1]
            fields["protocol"] = parts[2]
        elif request and request != "-":
            fields["request"] = request

        if combined:
            referer = nil(_unescape(match.group("referer") or ""))
            agent = nil(_unescape(match.group("agent") or ""))
            if referer is not None:
                fields["referer"] = referer
            if agent is not None:
                fields["user_agent"] = agent

        return LogRecord(
            timestamp=timestamp,
            source_format=ACCESS_COMBINED if combined else ACCESS_COMMON,
            message=request,
            severity=severity_from_http_status(status),
            fields=fields,
        )
