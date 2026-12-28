from __future__ import annotations

from datetime import UTC, datetime
from zoneinfo import ZoneInfo

import pytest

from support_engineer_toolkit.logs.timezones import (
    TimestampError,
    format_utc,
    parse_apache_timestamp,
    parse_rfc3164_timestamp,
    parse_timestamp,
    resolve_timezone,
)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2024-05-01T12:34:56Z", "2024-05-01T12:34:56.000000Z"),
        ("2024-05-01T08:34:56-04:00", "2024-05-01T12:34:56.000000Z"),
        ("2024-05-01T12:34:56+0000", "2024-05-01T12:34:56.000000Z"),
        ("2024-05-01T12:34:56+00", "2024-05-01T12:34:56.000000Z"),
        ("2024-05-01 12:34:56,789", "2024-05-01T12:34:56.789000Z"),
        ("2024-05-01T12:34:56.123456789Z", "2024-05-01T12:34:56.123456Z"),
        ("2024-05-01T12:34:56 UTC", "2024-05-01T12:34:56.000000Z"),
        ("2024-05-01T12:34:56 GMT", "2024-05-01T12:34:56.000000Z"),
        ("2024-05-01T12:34:56 America/New_York", "2024-05-01T16:34:56.000000Z"),
        ("1714565220", "2024-05-01T12:07:00.000000Z"),
        (1714565220, "2024-05-01T12:07:00.000000Z"),
        (1714565220000, "2024-05-01T12:07:00.000000Z"),
        (1714565220000000, "2024-05-01T12:07:00.000000Z"),
    ],
)
def test_iso_and_epoch_normalization(value, expected):
    assert format_utc(parse_timestamp(value)) == expected


def test_naive_timestamp_uses_explicit_default_zone():
    normalized = parse_timestamp("2024-01-15T12:00:00", default_tz="America/New_York")
    assert format_utc(normalized) == "2024-01-15T17:00:00.000000Z"


def test_dst_overlap_requires_an_explicit_choice():
    with pytest.raises(TimestampError) as excinfo:
        parse_timestamp("2024-11-03T01:30:00", default_tz="America/New_York")
    assert excinfo.value.code == "ambiguous_local_time"

    earliest = parse_timestamp(
        "2024-11-03T01:30:00", default_tz="America/New_York", ambiguous="earliest"
    )
    assert format_utc(earliest) == "2024-11-03T05:30:00.000000Z"
    latest = parse_timestamp(
        "2024-11-03T01:30:00", default_tz="America/New_York", ambiguous="latest"
    )
    assert format_utc(latest) == "2024-11-03T06:30:00.000000Z"

    aware_second = datetime(
        2024, 11, 3, 1, 30, tzinfo=ZoneInfo("America/New_York"), fold=1
    )
    assert format_utc(parse_timestamp(aware_second)) == "2024-11-03T06:30:00.000000Z"


def test_aware_datetime_input_is_converted_to_utc():
    moment = datetime(2024, 5, 1, 8, 0, tzinfo=UTC)
    assert format_utc(parse_timestamp(moment)) == "2024-05-01T08:00:00.000000Z"


def test_output_has_fixed_width_microseconds():
    normalized = parse_timestamp("2024-05-01T12:00:00Z")
    text = format_utc(normalized)
    assert len(text) == len("2024-05-01T12:00:00.000000Z")
    assert text.endswith(".000000Z")


@pytest.mark.parametrize(
    ("value", "code"),
    [
        ("", "missing_timestamp"),
        ("-", "missing_timestamp"),
        (None, "missing_timestamp"),
        ("not-a-time", "invalid_timestamp"),
        ("2024-05-01T12:34:56+24:00", "invalid_timestamp"),
        (float("nan"), "invalid_timestamp"),
        (float("inf"), "invalid_timestamp"),
        (True, "invalid_timestamp"),
        ([], "invalid_timestamp"),
    ],
)
def test_invalid_timestamps_raise_stable_codes(value, code):
    with pytest.raises(TimestampError) as excinfo:
        parse_timestamp(value)
    assert excinfo.value.code == code


def test_unknown_default_timezone_is_rejected():
    with pytest.raises(TimestampError) as excinfo:
        parse_timestamp("2024-05-01T12:00:00", default_tz="Mars/Olympus")
    assert excinfo.value.code == "invalid_timezone"


def test_fixed_offset_timezone_names_resolve():
    assert resolve_timezone("+05:30").utcoffset(None).total_seconds() == 5.5 * 3600
    assert resolve_timezone("-08:00").utcoffset(None).total_seconds() == -8 * 3600


def test_rfc3164_requires_explicit_year():
    with pytest.raises(TimestampError) as excinfo:
        parse_rfc3164_timestamp("Oct 11 22:14:15", assume_year=None)
    assert excinfo.value.code == "missing_year"


def test_rfc3164_month_mapping_is_locale_independent():
    assert format_utc(parse_rfc3164_timestamp("Oct 11 22:14:15", assume_year=2024)) == (
        "2024-10-11T22:14:15.000000Z"
    )
    assert format_utc(parse_rfc3164_timestamp("Feb  5 01:02:03", assume_year=2024)) == (
        "2024-02-05T01:02:03.000000Z"
    )


def test_rfc3164_applies_default_zone():
    normalized = parse_rfc3164_timestamp(
        "Oct 11 22:14:15", assume_year=2024, default_tz="America/New_York"
    )
    assert format_utc(normalized) == "2024-10-12T02:14:15.000000Z"


@pytest.mark.parametrize("text", ["Feb 30 01:02:03", "Foo 11 22:14:15", "Oct 11 25:00:00"])
def test_rfc3164_invalid_dates_are_rejected(text):
    with pytest.raises(TimestampError) as excinfo:
        parse_rfc3164_timestamp(text, assume_year=2024)
    assert excinfo.value.code == "invalid_timestamp"


def test_apache_timestamp_offsets():
    assert format_utc(parse_apache_timestamp("10/Oct/2000:13:55:36 -0700")) == (
        "2000-10-10T20:55:36.000000Z"
    )
    assert format_utc(parse_apache_timestamp("01/May/2024:12:34:56 +0000")) == (
        "2024-05-01T12:34:56.000000Z"
    )


@pytest.mark.parametrize("text", ["32/Foo/2024:99:99:99 +0000", "01/May/2024:12:34:56 +2400"])
def test_apache_timestamp_rejects_invalid_values(text):
    with pytest.raises(TimestampError) as excinfo:
        parse_apache_timestamp(text)
    assert excinfo.value.code == "invalid_timestamp"
