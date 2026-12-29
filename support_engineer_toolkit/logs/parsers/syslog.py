"""RFC 5424 and RFC 3164 syslog parsers."""

from __future__ import annotations

import re

from ..model import LogRecord
from ..severity import severity_from_priority
from ..timezones import TimestampError, parse_rfc3164_timestamp
from .base import (
    ParseContext,
    ParseError,
    clean_message,
    nil,
    parse_pid,
    timestamp_or_error,
)

RFC5424 = "syslog-rfc5424"
RFC3164 = "syslog-rfc3164"

RFC5424_RE = re.compile(r"^<(?P<pri>\d{1,3})>(?P<version>\d{1,3}) (?P<rest>.*)$")
RFC3164_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<ts>[A-Za-z]{3}[ ]+\d{1,2} \d{2}:\d{2}:\d{2}) (?P<rest>.*)$"
)
_TAG_RE = re.compile(r"^(?P<app>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?: ?(?P<message>.*)$", re.DOTALL)
_SD_NAME_RE = re.compile(r"[^\s=\]]+")


def _parse_priority(text: str) -> tuple[int, str, int]:
    priority = int(text)
    if not 0 <= priority <= 191:
        raise ParseError("invalid_priority", "syslog priority must be between 0 and 191")
    return priority, severity_from_priority(priority), priority // 8


def _parse_sd_element(text: str, start: int) -> tuple[str, dict[str, str], int]:
    """Parse one ``[id param="value"]`` element; return (id, params, next index)."""
    index = start + 1
    match = _SD_NAME_RE.match(text, index)
    if not match:
        raise ParseError("unparseable", "structured data element has no identifier")
    element_id = match.group(0)
    index = match.end()
    params: dict[str, str] = {}
    while True:
        while index < len(text) and text[index] == " ":
            index += 1
        if index >= len(text):
            raise ParseError("unparseable", "structured data element is not closed")
        if text[index] == "]":
            return element_id, params, index + 1
        name_match = _SD_NAME_RE.match(text, index)
        if not name_match:
            raise ParseError("unparseable", "structured data parameter has no name")
        name = name_match.group(0)
        index = name_match.end()
        if index >= len(text) or text[index] != "=":
            raise ParseError("unparseable", "structured data parameter is missing '='")
        index += 1
        if index >= len(text) or text[index] != '"':
            raise ParseError("unparseable", "structured data parameter is missing a quote")
        index += 1
        value: list[str] = []
        while index < len(text):
            char = text[index]
            if char == "\\" and index + 1 < len(text):
                value.append(text[index + 1])
                index += 2
                continue
            if char == '"':
                index += 1
                break
            value.append(char)
            index += 1
        else:
            raise ParseError("unparseable", "structured data parameter is not closed")
        params[name] = "".join(value)


def _parse_structured_data(text: str) -> tuple[dict[str, dict[str, str]], str]:
    if not text.startswith("["):
        raise ParseError("unparseable", "structured data must start with '['")
    data: dict[str, dict[str, str]] = {}
    index = 0
    while index < len(text) and text[index] == "[":
        element_id, params, index = _parse_sd_element(text, index)
        data[element_id] = params
    if index < len(text) and text[index] != " ":
        raise ParseError("unparseable", "structured data is followed by unexpected text")
    return data, text[index:]


class Rfc5424Parser:
    name = "rfc5424"
    source_format = RFC5424

    def parse(self, line: str, context: ParseContext) -> LogRecord:
        match = RFC5424_RE.match(line)
        if not match:
            raise ParseError("unparseable", "line does not start with '<PRI>VERSION'")
        _priority, severity, facility = _parse_priority(match.group("pri"))
        raw_version = match.group("version")
        if len(raw_version) > 1 and raw_version.startswith("0"):
            raise ParseError("unparseable", "RFC 5424 version has a leading zero")
        version = int(raw_version)
        if version != 1:
            raise ParseError("unsupported_version", f"unsupported RFC 5424 version: {version}")

        parts = match.group("rest").split(" ", 5)
        if len(parts) != 6:
            raise ParseError("unparseable", "RFC 5424 header must contain six fields")
        raw_ts, raw_host, raw_app, raw_procid, raw_msgid, tail = parts

        if raw_ts.strip() == "-":
            raise ParseError("missing_timestamp", "RFC 5424 record has a nil timestamp")
        timestamp = timestamp_or_error(raw_ts, context)

        fields: dict[str, object] = {"facility": facility, "version": version}
        if tail.startswith("-"):
            message = tail[1:]
            structured: dict[str, dict[str, str]] = {}
        elif tail.startswith("["):
            structured, message = _parse_structured_data(tail)
            if structured:
                fields["structured_data"] = structured
        else:
            raise ParseError("unparseable", "RFC 5424 structured data must start with '-' or '['")

        pid = parse_pid(raw_procid)
        if pid is None and nil(raw_procid) is not None:
            fields["procid"] = raw_procid
        return LogRecord(
            timestamp=timestamp,
            source_format=self.source_format,
            message=clean_message(message),
            severity=severity,
            host=nil(raw_host),
            app=nil(raw_app),
            pid=pid,
            message_id=nil(raw_msgid),
            fields=fields,
        )


class Rfc3164Parser:
    name = "rfc3164"
    source_format = RFC3164

    def parse(self, line: str, context: ParseContext) -> LogRecord:
        match = RFC3164_RE.match(line)
        if not match:
            raise ParseError("unparseable", "line does not start with '<PRI>Mon dd HH:MM:SS'")
        _priority, severity, facility = _parse_priority(match.group("pri"))
        try:
            timestamp = parse_rfc3164_timestamp(
                match.group("ts"),
                assume_year=context.assume_year,
                default_tz=context.default_tz,
                ambiguous=context.ambiguous,
            )
        except TimestampError as exc:
            raise ParseError(exc.code, exc.detail) from None

        rest = match.group("rest")
        host_token, _, remainder = rest.partition(" ")
        host = nil(host_token)
        if host is None:
            raise ParseError("unparseable", "RFC 3164 record has no hostname")

        app: str | None = None
        pid: int | None = None
        message = remainder
        tag_match = _TAG_RE.match(remainder)
        if tag_match and tag_match.group("app"):
            app = tag_match.group("app")
            pid = parse_pid(tag_match.group("pid"))
            message = tag_match.group("message")
        return LogRecord(
            timestamp=timestamp,
            source_format=self.source_format,
            message=clean_message(message),
            severity=severity,
            host=host,
            app=app,
            pid=pid,
            fields={"facility": facility},
        )
