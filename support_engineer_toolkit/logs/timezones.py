"""Timezone-aware timestamp parsing with a single deterministic policy.

Policy
------
* Aware inputs are converted to UTC.
* Naive inputs are interpreted in ``default_tz``. A local time that does not
  exist because of a DST spring-forward gap is rejected with a
  ``nonexistent_local_time`` diagnostic instead of being silently shifted.
* A local time that occurs twice during a DST fall-back overlap is rejected
  with ``ambiguous_local_time`` unless the caller selects ``ambiguous=
  "earliest"`` or ``ambiguous="latest"``.
* Output is fixed-width RFC 3339 with microseconds, e.g.
  ``2024-05-01T12:34:56.789000Z``.
* No local timezone, locale, or clock is consulted implicitly.
"""

from __future__ import annotations

import math
import re
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from functools import lru_cache
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

_MONTHS = {
    "jan": 1,
    "feb": 2,
    "mar": 3,
    "apr": 4,
    "may": 5,
    "jun": 6,
    "jul": 7,
    "aug": 8,
    "sep": 9,
    "oct": 10,
    "nov": 11,
    "dec": 12,
}

_RFC3164_RE = re.compile(
    r"^(?P<mon>[A-Za-z]{3})[ ]+(?P<day>\d{1,2}) "
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})$"
)
_APACHE_RE = re.compile(
    r"^(?P<day>\d{2})/(?P<mon>[A-Za-z]{3})/(?P<year>\d{4}):"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2}) "
    r"(?P<sign>[+-])(?P<offhour>\d{2})(?P<offminute>\d{2})$"
)
_EPOCH_TEXT_RE = re.compile(r"^-?\d{10,19}(?:\.\d+)?$")


class TimestampError(ValueError):
    """Raised when a timestamp cannot be normalized.

    ``code`` is a stable diagnostic code, not a human sentence.
    """

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


@lru_cache(maxsize=64)
def resolve_timezone(name: str) -> tzinfo:
    """Resolve an IANA timezone name, ``UTC``, or a fixed UTC offset."""
    token = name.strip()
    if token.upper() in {"UTC", "Z", "GMT"}:
        return UTC
    match = re.fullmatch(r"(?P<sign>[+-])(?P<hour>\d{2})(?::?(?P<minute>\d{2}))?", token)
    if match:
        hours = int(match.group("hour"))
        minutes = int(match.group("minute") or 0)
        if hours > 23 or minutes > 59:
            raise TimestampError("invalid_timezone", "offset out of range")
        delta = timedelta(hours=hours, minutes=minutes)
        return timezone(-delta if match.group("sign") == "-" else delta)
    try:
        return ZoneInfo(token)
    except (ZoneInfoNotFoundError, ValueError):
        raise TimestampError("invalid_timezone", f"unknown timezone: {name}") from None


def format_utc(moment: datetime) -> str:
    """Serialize an aware datetime as fixed-width UTC RFC 3339."""
    utc = moment.astimezone(UTC)
    return (
        f"{utc.year:04d}-{utc.month:02d}-{utc.day:02d}"
        f"T{utc.hour:02d}:{utc.minute:02d}:{utc.second:02d}"
        f".{utc.microsecond:06d}Z"
    )


def _zone_name(zone: tzinfo) -> str:
    key = getattr(zone, "key", None)
    return key if isinstance(key, str) else str(zone)


def _classify_local(naive: datetime, zone: tzinfo) -> str:
    """Return ``unique``, ``ambiguous``, or ``nonexistent`` for a wall time.

    ``fold`` only changes the offset at a DST transition, so equal offsets mean
    the wall time is unambiguous. At a transition, a round trip through UTC
    either returns the same wall time (fall-back overlap) or does not
    (spring-forward gap).
    """
    first = naive.replace(tzinfo=zone, fold=0)
    second = naive.replace(tzinfo=zone, fold=1)
    if first.utcoffset() == second.utcoffset():
        return "unique"
    if first.astimezone(UTC).astimezone(zone).replace(tzinfo=None) != naive:
        return "nonexistent"
    return "ambiguous"


def _attach_local(naive: datetime, zone: tzinfo, ambiguous: str) -> datetime:
    status = _classify_local(naive, zone)
    if status == "nonexistent":
        raise TimestampError(
            "nonexistent_local_time",
            f"local time does not exist in {_zone_name(zone)} (DST gap)",
        )
    if status == "ambiguous":
        if ambiguous == "earliest":
            fold = 0
        elif ambiguous == "latest":
            fold = 1
        else:
            raise TimestampError(
                "ambiguous_local_time",
                f"local time occurs twice in {_zone_name(zone)} (DST overlap); "
                "use --ambiguous-time earliest|latest to choose",
            )
    else:
        fold = 0
    return naive.replace(tzinfo=zone, fold=fold)


def _from_epoch(number: float) -> datetime:
    if not math.isfinite(number):
        raise TimestampError("invalid_timestamp", "epoch value is not finite")
    magnitude = abs(number)
    if magnitude < 1e11:
        seconds = number
    elif magnitude < 1e14:
        seconds = number / 1e3
    elif magnitude < 1e17:
        seconds = number / 1e6
    else:
        seconds = number / 1e9
    try:
        return datetime.fromtimestamp(seconds, tz=UTC)
    except (OverflowError, OSError, ValueError):
        raise TimestampError("invalid_timestamp", "epoch value out of range") from None


def _parse_text(text: str, *, ambiguous: str = "reject") -> datetime:
    value = text.strip()
    if not value:
        raise TimestampError("missing_timestamp", "timestamp is empty")
    if value.endswith("z"):
        value = value[:-1] + "Z"
    if _EPOCH_TEXT_RE.fullmatch(value):
        return _from_epoch(float(value))
    for suffix in (" UTC", " GMT", " utc", " gmt"):
        if value.endswith(suffix):
            value = value[: -len(suffix)] + "+00:00"
            break
    # ISO 8601 permits a comma as the decimal separator.
    if "," in value:
        head, _, tail = value.partition(",")
        if tail and tail[0].isdigit():
            value = head + "." + tail
    # ``2024-05-01T12:34:56 America/New_York`` is accepted as a convenience.
    named = re.fullmatch(r"(?P<stamp>.+?)[ ]+(?P<zone>[A-Za-z_]+/[A-Za-z0-9_+\-/]+)", value)
    zone: tzinfo | None = None
    if named:
        value = named.group("stamp")
        zone = resolve_timezone(named.group("zone"))
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise TimestampError("invalid_timestamp", "not an ISO 8601 timestamp") from None
    if zone is not None:
        if parsed.tzinfo is not None:
            raise TimestampError("invalid_timestamp", "timestamp has both an offset and a zone")
        parsed = _attach_local(parsed, zone, ambiguous)
    return parsed


def parse_timestamp(
    value: object,
    *,
    default_tz: str | tzinfo = "UTC",
    allow_missing: bool = False,
    ambiguous: str = "reject",
) -> datetime:
    """Normalize ``value`` to an aware UTC datetime.

    ``value`` may be an ISO 8601 string, an epoch number, or a datetime.
    ``allow_missing`` returns ``None`` for ``None``/``-``/empty input; otherwise
    those raise :class:`TimestampError` with code ``missing_timestamp``.

    A naive value that falls in a DST spring-forward gap raises
    ``nonexistent_local_time``. A naive value in a fall-back overlap raises
    ``ambiguous_local_time`` unless ``ambiguous`` is ``earliest`` or ``latest``.
    """
    if value is None or (isinstance(value, str) and value.strip() in {"", "-"}):
        if allow_missing:
            return None  # type: ignore[return-value]
        raise TimestampError("missing_timestamp", "timestamp is absent")
    if isinstance(value, bool):
        raise TimestampError("invalid_timestamp", "boolean is not a timestamp")
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, (int, float)):
        parsed = _from_epoch(float(value))
    elif isinstance(value, str):
        parsed = _parse_text(value, ambiguous=ambiguous)
    else:
        raise TimestampError("invalid_timestamp", f"unsupported timestamp type: {type(value).__name__}")

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        zone = default_tz if isinstance(default_tz, tzinfo) else resolve_timezone(default_tz)
        parsed = _attach_local(parsed, zone, ambiguous)
    try:
        return parsed.astimezone(UTC)
    except (OverflowError, OSError, ValueError):
        raise TimestampError("invalid_timestamp", "timestamp out of range") from None


def parse_rfc3164_timestamp(
    text: str,
    *,
    assume_year: int | None,
    default_tz: str | tzinfo = "UTC",
    ambiguous: str = "reject",
) -> datetime:
    """Parse ``Mon dd HH:MM:SS`` using an explicit year and timezone.

    RFC 3164 timestamps carry neither a year nor an offset. Requiring both
    explicitly is what keeps the result reproducible; guessing from the clock
    would make output depend on when it ran. DST gaps and overlaps are handled
    the same way as other naive timestamps.
    """
    match = _RFC3164_RE.match(text.strip())
    if not match:
        raise TimestampError("invalid_timestamp", "not an RFC 3164 timestamp")
    month = _MONTHS.get(match.group("mon").lower())
    if month is None:
        raise TimestampError("invalid_timestamp", "unknown month name")
    if assume_year is None:
        raise TimestampError("missing_year", "RFC 3164 timestamps require --assume-year")
    try:
        naive = datetime(
            assume_year,
            month,
            int(match.group("day")),
            int(match.group("hour")),
            int(match.group("minute")),
            int(match.group("second")),
        )
    except ValueError as exc:
        raise TimestampError("invalid_timestamp", f"invalid RFC 3164 date: {exc}") from None
    zone = default_tz if isinstance(default_tz, tzinfo) else resolve_timezone(default_tz)
    return _attach_local(naive, zone, ambiguous).astimezone(UTC)


def parse_apache_timestamp(text: str) -> datetime:
    """Parse ``dd/Mon/yyyy:HH:MM:SS +HHMM`` without consulting the locale."""
    match = _APACHE_RE.match(text.strip())
    if not match:
        raise TimestampError("invalid_timestamp", "not an access-log timestamp")
    month = _MONTHS.get(match.group("mon").lower())
    if month is None:
        raise TimestampError("invalid_timestamp", "unknown month name")
    hours = int(match.group("offhour"))
    minutes = int(match.group("offminute"))
    if hours > 23 or minutes > 59:
        raise TimestampError("invalid_timestamp", "access-log offset out of range")
    delta = timedelta(hours=hours, minutes=minutes)
    offset = timezone(-delta if match.group("sign") == "-" else delta)
    try:
        naive = datetime(
            int(match.group("year")),
            month,
            int(match.group("day")),
            int(match.group("hour")),
            int(match.group("minute")),
            int(match.group("second")),
            tzinfo=offset,
        )
    except ValueError as exc:
        raise TimestampError("invalid_timestamp", f"invalid access-log date: {exc}") from None
    return naive.astimezone(UTC)
