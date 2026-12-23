"""JSON Lines parser with ECS-friendly key aliases."""

from __future__ import annotations

import json
from typing import Any

from ..model import LogRecord
from ..severity import normalize_severity
from .base import ParseContext, ParseError, nil, parse_pid, timestamp_or_error

JSONL = "jsonl"

_TIMESTAMP_PATHS = ("timestamp", "@timestamp", "time", "ts", "datetime", "date")
_SEVERITY_PATHS = (
    "severity",
    "level",
    "log.level",
    "loglevel",
    "levelname",
    "level_name",
    "severity_text",
)
_MESSAGE_PATHS = ("message", "msg", "event.original", "text")
_HOST_PATHS = ("host", "hostname", "host.name", "server", "host_name")
_APP_PATHS = ("app", "application", "service", "service.name", "logger", "logger_name", "service_name")
_PID_PATHS = ("pid", "process.pid", "proc_id", "process_id")
_MESSAGE_ID_PATHS = ("message_id", "msgid", "event.id", "event_id")


def _lookup(document: dict[str, Any], path: str) -> tuple[bool, Any]:
    # Loggers disagree: some emit nested objects, others literal dotted keys.
    if path in document:
        return True, document[path]
    current: Any = document
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return False, None
        current = current[part]
    return True, current


def _remove(document: dict[str, Any], path: str) -> None:
    if path in document:
        del document[path]
        return
    parts = path.split(".")
    stack: list[tuple[dict[str, Any], str]] = []
    current: Any = document
    for part in parts[:-1]:
        if not isinstance(current, dict) or part not in current:
            return
        stack.append((current, part))
        current = current[part]
    if isinstance(current, dict):
        current.pop(parts[-1], None)
    for parent, key in reversed(stack):
        child = parent.get(key)
        if isinstance(child, dict) and not child:
            parent.pop(key, None)


def _stringify(value: Any) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return str(value)


class JsonLinesParser:
    name = "jsonl"
    source_format = JSONL

    def parse(self, line: str, context: ParseContext) -> LogRecord:
        try:
            document = json.loads(line)
        except json.JSONDecodeError:
            raise ParseError("unparseable_json", "line is not valid JSON") from None
        if not isinstance(document, dict):
            raise ParseError("unparseable_json", "top-level JSON value is not an object")

        consumed: list[str] = []

        timestamp_value: Any = None
        for path in _TIMESTAMP_PATHS:
            found, value = _lookup(document, path)
            if found:
                timestamp_value = value
                consumed.append(path)
                break
        else:
            raise ParseError("missing_timestamp", "JSON record has no timestamp field")
        timestamp = timestamp_or_error(timestamp_value, context)

        severity = "unknown"
        for path in _SEVERITY_PATHS:
            found, value = _lookup(document, path)
            if found:
                severity = normalize_severity(value)
                consumed.append(path)
                break

        message = ""
        for path in _MESSAGE_PATHS:
            found, value = _lookup(document, path)
            if found and not isinstance(value, (dict, list)):
                message = _stringify(value)
                consumed.append(path)
                break

        host: str | None = None
        for path in _HOST_PATHS:
            found, value = _lookup(document, path)
            if found and not isinstance(value, (dict, list)):
                host = nil(_stringify(value))
                consumed.append(path)
                break

        app: str | None = None
        for path in _APP_PATHS:
            found, value = _lookup(document, path)
            if found and not isinstance(value, (dict, list)):
                app = nil(_stringify(value))
                consumed.append(path)
                break

        pid: int | None = None
        for path in _PID_PATHS:
            found, value = _lookup(document, path)
            if found:
                parsed = parse_pid(value if isinstance(value, int) else _stringify(value))
                if parsed is not None:
                    pid = parsed
                    consumed.append(path)
                    break

        message_id: str | None = None
        for path in _MESSAGE_ID_PATHS:
            found, value = _lookup(document, path)
            if found and not isinstance(value, (dict, list)):
                message_id = nil(_stringify(value))
                consumed.append(path)
                break

        fields = dict(document)
        for path in consumed:
            _remove(fields, path)

        return LogRecord(
            timestamp=timestamp,
            source_format=self.source_format,
            message=message,
            severity=severity,
            host=host,
            app=app,
            pid=pid,
            message_id=message_id,
            fields=fields,
        )
