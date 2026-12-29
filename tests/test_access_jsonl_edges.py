from __future__ import annotations

import math
from datetime import UTC, datetime

import pytest

from support_engineer_toolkit.logs import Limits
from support_engineer_toolkit.logs.parsers import ParseError
from support_engineer_toolkit.logs.parsers.access import ACCESS_COMBINED, ACCESS_COMMON


def _access_line(
    *,
    remote: str = "192.0.2.10",
    ident: str = "-",
    user: str = "-",
    timestamp: str = "01/May/2024:12:34:56 +0000",
    request: str = "GET / HTTP/1.1",
    status: str = "200",
    size: str = "1",
    combined: bool = False,
    referer: str = "-",
    agent: str = "synthetic-agent",
) -> str:
    line = f'{remote} {ident} {user} [{timestamp}] "{request}" {status} {size}'
    if combined:
        line += f' "{referer}" "{agent}"'
    return line


def test_access_empty_request_and_zero_bytes(parse_one):
    record = parse_one(
        "access",
        _access_line(request="", status="204", size="0"),
    )
    assert record.source_format == ACCESS_COMMON
    assert record.message == ""
    assert record.severity == "info"
    assert record.fields == {
        "remote_addr": "192.0.2.10",
        "http_status": 204,
        "bytes": 0,
    }


def test_access_ident_present_and_user_dash(parse_one):
    record = parse_one(
        "access",
        _access_line(ident="client-ident", user="-", size="123"),
    )
    assert record.fields["ident"] == "client-ident"
    assert "remote_user" not in record.fields
    assert record.fields["bytes"] == 123


def test_access_dash_request_has_no_request_field(parse_one):
    record = parse_one("access", _access_line(request="-"))
    assert record.message == "-"
    assert "request" not in record.fields
    assert "http_method" not in record.fields


def test_access_two_token_request_falls_back_to_request_field(parse_one):
    record = parse_one("access", _access_line(request="BROKEN /only-two"))
    assert record.message == "BROKEN /only-two"
    assert record.fields["request"] == "BROKEN /only-two"
    assert "http_method" not in record.fields
    assert "path" not in record.fields
    assert "protocol" not in record.fields


def test_access_combined_empty_referer_and_agent_are_omitted(parse_one):
    record = parse_one(
        "access",
        _access_line(combined=True, referer="", agent=""),
    )
    assert record.source_format == ACCESS_COMBINED
    assert "referer" not in record.fields
    assert "user_agent" not in record.fields


def test_access_combined_dash_referer_and_agent_are_omitted(parse_one):
    record = parse_one(
        "access",
        _access_line(combined=True, referer="-", agent="-"),
    )
    assert record.source_format == ACCESS_COMBINED
    assert "referer" not in record.fields
    assert "user_agent" not in record.fields


def test_access_combined_unescapes_quotes_and_backslashes(parse_one):
    line = (
        r"2001:db8::1 ident alice [01/May/2024:12:34:56 +0000] "
        r'"GET /a\\b\"c HTTP/1.1" 200 5 '
        r'"https://example.test/\"r\"" "agent \\\"quoted\\\""'
    )
    record = parse_one("access", line)
    assert record.message == r'GET /a\b"c HTTP/1.1'
    assert record.fields["remote_addr"] == "2001:db8::1"
    assert record.fields["ident"] == "ident"
    assert record.fields["remote_user"] == "alice"
    assert record.fields["path"] == r'/a\b"c'
    assert record.fields["referer"] == 'https://example.test/"r"'
    assert record.fields["user_agent"] == r"agent \"quoted\""


def test_access_leap_day_and_negative_offset(parse_one):
    record = parse_one(
        "access",
        _access_line(timestamp="29/Feb/2024:23:30:00 -0500"),
    )
    assert record.timestamp == datetime(2024, 3, 1, 4, 30, tzinfo=UTC)


def test_access_lowercase_month_is_accepted(parse_one):
    record = parse_one(
        "access",
        _access_line(timestamp="01/may/2024:00:00:00 +0000"),
    )
    assert record.timestamp == datetime(2024, 5, 1, tzinfo=UTC)


def test_access_offset_upper_boundary(parse_one):
    record = parse_one(
        "access",
        _access_line(timestamp="01/May/2024:00:00:00 +2359"),
    )
    assert record.timestamp == datetime(2024, 4, 30, 0, 1, tzinfo=UTC)


@pytest.mark.parametrize(
    ("timestamp", "code"),
    [
        ("00/May/2024:12:00:00 +0000", "invalid_timestamp"),
        ("30/Feb/2024:12:00:00 +0000", "invalid_timestamp"),
        ("01/Foo/2024:12:00:00 +0000", "invalid_timestamp"),
        ("01/May/2024:12:00:00 +2400", "invalid_timestamp"),
        ("01/May/2024:12:00:00 +0060", "invalid_timestamp"),
        ("01/May/2024:12:00:00", "invalid_timestamp"),
        ("01/May/2024:24:00:00 +0000", "invalid_timestamp"),
    ],
)
def test_access_invalid_timestamp_boundaries(parse_one, timestamp, code):
    with pytest.raises(ParseError) as excinfo:
        parse_one("access", _access_line(timestamp=timestamp))
    assert excinfo.value.code == code


@pytest.mark.parametrize(
    ("status", "severity"),
    [
        ("099", "unknown"),
        ("100", "debug"),
        ("199", "debug"),
        ("200", "info"),
        ("299", "info"),
        ("300", "notice"),
        ("399", "notice"),
        ("400", "warning"),
        ("499", "warning"),
        ("500", "error"),
        ("599", "error"),
        ("600", "unknown"),
        ("999", "unknown"),
    ],
)
def test_access_status_class_boundaries(parse_one, status, severity):
    record = parse_one("access", _access_line(status=status))
    assert record.severity == severity
    assert record.fields["http_status"] == int(status)


@pytest.mark.parametrize("size", ["-", "abc", "12.5", "+5"])
def test_access_non_numeric_bytes_are_omitted(parse_one, size):
    record = parse_one("access", _access_line(size=size))
    assert "bytes" not in record.fields


@pytest.mark.xfail(
    strict=True,
    reason=(
        "access.py uses str.isdigit() then int(); Unicode superscript digits such as "
        "'²' satisfy isdigit() but make int() raise ValueError instead of treating "
        "the bytes token as non-numeric"
    ),
)
def test_access_unicode_superscript_bytes_does_not_crash(parse_one):
    record = parse_one("access", _access_line(size="²"))
    assert "bytes" not in record.fields


@pytest.mark.parametrize(
    "line",
    [
        "",
        "not an access log",
        _access_line().replace(" 200 ", " 20 "),
        _access_line().replace(" 200 ", " 2000 "),
        _access_line().rsplit(" ", 1)[0],
        _access_line() + " extra",
        _access_line(combined=True).split(' "-" ')[0] + ' "-"',
        _access_line().replace(" ", "\t"),
        _access_line().replace('"GET / HTTP/1.1"', '"GET / HTTP/1.1'),
        _access_line() + " ",
    ],
)
def test_access_malformed_structure(parse_one, line):
    with pytest.raises(ParseError) as excinfo:
        parse_one("access", line)
    assert excinfo.value.code == "unparseable"


def test_jsonl_empty_and_top_level_non_objects(parse_one):
    for line in [
        "",
        "   ",
        "[1,2,3]",
        '"text"',
        "42",
        "true",
        "null",
    ]:
        with pytest.raises(ParseError) as excinfo:
            parse_one("jsonl", line)
        assert excinfo.value.code == "unparseable_json"


@pytest.mark.parametrize(
    "line",
    [
        '{"timestamp":',
        '{"timestamp":"2024-05-01T12:00:00Z",}',
        '{"timestamp":"2024-05-01T12:00:00Z","message":"x"} trailing',
        "{'timestamp':'2024-05-01T12:00:00Z'}",
        '{"timestamp":"2024-05-01T12:00:00Z","message":"line\nbreak"}',
        '{"timestamp":"2024-05-01T12:00:00Z",}',
    ],
)
def test_jsonl_unparseable_json_shapes(parse_one, line):
    with pytest.raises(ParseError) as excinfo:
        parse_one("jsonl", line)
    assert excinfo.value.code == "unparseable_json"


@pytest.mark.parametrize(
    ("document", "code"),
    [
        ('{"level":"info"}', "missing_timestamp"),
        ('{"timestamp":null}', "missing_timestamp"),
        ('{"timestamp":"-"}', "missing_timestamp"),
        ('{"timestamp":""}', "missing_timestamp"),
        ('{"timestamp":"   "}', "missing_timestamp"),
        ('{"timestamp":true}', "invalid_timestamp"),
        ('{"timestamp":[]}', "invalid_timestamp"),
        ('{"timestamp":"not-a-time"}', "invalid_timestamp"),
        ('{"timestamp":"2024-02-30T12:00:00Z"}', "invalid_timestamp"),
    ],
)
def test_jsonl_timestamp_error_codes(parse_one, document, code):
    with pytest.raises(ParseError) as excinfo:
        parse_one("jsonl", document)
    assert excinfo.value.code == code


def test_jsonl_dst_gap_and_ambiguous_policy(parse_one):
    with pytest.raises(ParseError) as excinfo:
        parse_one(
            "jsonl",
            '{"timestamp":"2026-03-08T02:30:00"}',
            default_tz="America/Denver",
        )
    assert excinfo.value.code == "nonexistent_local_time"

    with pytest.raises(ParseError) as excinfo:
        parse_one(
            "jsonl",
            '{"timestamp":"2026-11-01T01:30:00"}',
            default_tz="America/Denver",
        )
    assert excinfo.value.code == "ambiguous_local_time"

    earliest = parse_one(
        "jsonl",
        '{"timestamp":"2026-11-01T01:30:00"}',
        default_tz="America/Denver",
        ambiguous="earliest",
    )
    latest = parse_one(
        "jsonl",
        '{"timestamp":"2026-11-01T01:30:00"}',
        default_tz="America/Denver",
        ambiguous="latest",
    )
    assert earliest.timestamp == datetime(2026, 11, 1, 7, 30, tzinfo=UTC)
    assert latest.timestamp == datetime(2026, 11, 1, 8, 30, tzinfo=UTC)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("0", datetime(1970, 1, 1, tzinfo=UTC)),
        ("-1", datetime(1969, 12, 31, 23, 59, 59, tzinfo=UTC)),
        ("1714564802.5", datetime(2024, 5, 1, 12, 0, 2, 500000, tzinfo=UTC)),
    ],
)
def test_jsonl_epoch_boundaries(parse_one, value, expected):
    record = parse_one("jsonl", f'{{"timestamp":{value},"message":"x"}}')
    assert record.timestamp == expected


def test_jsonl_alias_precedence_leaves_later_aliases_as_fields(parse_one):
    record = parse_one(
        "jsonl",
        '{"timestamp":"2024-05-01T12:00:00Z",'
        '"@timestamp":"2030-01-01T00:00:00Z",'
        '"severity":"warn","level":"error",'
        '"message":"first","msg":"second",'
        '"host":"h1","hostname":"h2",'
        '"app":"a1","application":"a2",'
        '"pid":10,"process.pid":20,'
        '"message_id":"m1","event.id":"m2"}',
    )
    assert record.timestamp == datetime(2024, 5, 1, 12, tzinfo=UTC)
    assert record.severity == "warning"
    assert record.message == "first"
    assert record.host == "h1"
    assert record.app == "a1"
    assert record.pid == 10
    assert record.message_id == "m1"
    assert record.fields == {
        "@timestamp": "2030-01-01T00:00:00Z",
        "level": "error",
        "msg": "second",
        "hostname": "h2",
        "application": "a2",
        "process.pid": 20,
        "event.id": "m2",
    }


def test_jsonl_literal_dotted_key_wins_and_nested_value_stays(parse_one):
    record = parse_one(
        "jsonl",
        '{"timestamp":"2024-05-01T12:00:00Z",'
        '"log.level":"warn","log":{"level":"error","other":1},'
        '"service.name":"literal","service":{"name":"nested"},'
        '"message":"x"}',
    )
    assert record.severity == "warning"
    assert record.app == "literal"
    assert record.fields == {
        "log": {"level": "error", "other": 1},
        "service": {"name": "nested"},
    }


def test_jsonl_nested_alias_removal_preserves_siblings(parse_one):
    record = parse_one(
        "jsonl",
        '{"timestamp":"2024-05-01T12:00:00Z",'
        '"log":{"level":"debug"},'
        '"host":{"name":"api-1","region":"west"},'
        '"service":{"name":"billing"},'
        '"process":{"pid":"77","ppid":1},'
        '"message":"x"}',
    )
    assert record.severity == "debug"
    assert record.host == "api-1"
    assert record.app == "billing"
    assert record.pid == 77
    assert record.fields == {
        "host": {"region": "west"},
        "process": {"ppid": 1},
    }


def test_jsonl_non_dict_intermediate_nodes_do_not_crash(parse_one):
    record = parse_one(
        "jsonl",
        '{"timestamp":"2024-05-01T12:00:00Z",'
        '"log":"scalar","process":["not","dict"],"host":{"name":"ok"}}',
    )
    assert record.severity == "unknown"
    assert record.host == "ok"
    assert record.message == ""
    assert record.fields == {"log": "scalar", "process": ["not", "dict"]}


def test_jsonl_scalar_values_are_stringified(parse_one):
    record = parse_one(
        "jsonl",
        '{"timestamp":"2024-05-01T12:00:00Z",'
        '"message":42,"host":false,"app":0,"message_id":123}',
    )
    assert record.message == "42"
    assert record.host == "False"
    assert record.app == "0"
    assert record.message_id == "123"
    assert record.fields == {}


def test_jsonl_nil_values_are_consumed_and_removed(parse_one):
    record = parse_one(
        "jsonl",
        '{"timestamp":"2024-05-01T12:00:00Z",'
        '"message":null,"host":" - ","app":"","message_id":"-"}',
    )
    assert record.message == ""
    assert record.host is None
    assert record.app is None
    assert record.message_id is None
    assert record.fields == {}


def test_jsonl_complex_message_is_skipped_for_later_alias(parse_one):
    record = parse_one(
        "jsonl",
        '{"timestamp":"2024-05-01T12:00:00Z",'
        '"message":{"code":1},"msg":["no"],"event.original":"fallback"}',
    )
    assert record.message == "fallback"
    assert record.fields == {"message": {"code": 1}, "msg": ["no"]}


def test_jsonl_only_complex_message_stays_in_fields(parse_one):
    record = parse_one(
        "jsonl",
        '{"timestamp":"2024-05-01T12:00:00Z","message":[{"a":1}]}',
    )
    assert record.message == ""
    assert record.fields == {"message": [{"a": 1}]}


@pytest.mark.parametrize(
    ("raw_value", "expected_pid", "retained"),
    [
        ("0", 0, False),
        ('"0"', 0, False),
        ('" 123 "', 123, False),
        ('"0012"', 12, False),
        ("-1", None, True),
        ('"+5"', None, True),
        ("1.5", None, True),
        ("true", None, True),
        ("{}", None, True),
        ('{"pid":"7"}', 7, False),
    ],
)
def test_jsonl_pid_boundaries(parse_one, raw_value, expected_pid, retained):
    if raw_value.startswith("{"):
        doc = (
            '{"timestamp":"2024-05-01T12:00:00Z",'
            f'"process":{raw_value},"message":"x"}}'
        )
    else:
        doc = f'{{"timestamp":"2024-05-01T12:00:00Z","pid":{raw_value},"message":"x"}}'
    record = parse_one("jsonl", doc)
    assert record.pid == expected_pid
    if retained:
        key = "process" if raw_value.startswith("{") else "pid"
        assert key in record.fields
    else:
        assert record.fields == {}


@pytest.mark.xfail(
    strict=True,
    reason=(
        "base.parse_pid uses str.isdigit() then int(); a JSON pid such as '²' passes "
        "isdigit() but int() raises ValueError through JsonLinesParser.parse instead "
        "of returning None"
    ),
)
def test_jsonl_unicode_superscript_pid_does_not_crash(parse_one):
    record = parse_one(
        "jsonl",
        '{"timestamp":"2024-05-01T12:00:00Z","pid":"²","message":"x"}',
    )
    assert record.pid is None
    assert record.fields == {"pid": "²"}


@pytest.mark.parametrize(
    ("raw_value", "expected"),
    [
        ('"WARN"', "warning"),
        ('" 3 "', "error"),
        ("3", "error"),
        ("7", "debug"),
        ("8", "unknown"),
        ("-1", "unknown"),
        ("true", "unknown"),
        ('"fatal"', "critical"),
        ('""', "unknown"),
        ('{"level":"warn"}', "unknown"),
    ],
)
def test_jsonl_severity_variants(parse_one, raw_value, expected):
    record = parse_one(
        "jsonl",
        f'{{"timestamp":"2024-05-01T12:00:00Z","severity":{raw_value},"message":"x"}}',
    )
    assert record.severity == expected


def test_jsonl_duplicate_keys_use_last_value(parse_one):
    record = parse_one(
        "jsonl",
        '{"timestamp":"2024-05-01T12:00:00Z","timestamp":"2025-06-01T12:00:00Z",'
        '"message":"first","message":"second"}',
    )
    assert record.timestamp == datetime(2025, 6, 1, 12, tzinfo=UTC)
    assert record.message == "second"
    assert record.fields == {}


def test_jsonl_unused_dotted_and_nested_fields_are_retained(parse_one):
    record = parse_one(
        "jsonl",
        '{"timestamp":"2024-05-01T12:00:00Z","message":"x",'
        '"a.b":1,"nested":{"items":[1,2],"ok":true},'
        '"flag":false,"nothing":null,"ratio":1.5}',
    )
    assert record.fields == {
        "a.b": 1,
        "nested": {"items": [1, 2], "ok": True},
        "flag": False,
        "nothing": None,
        "ratio": 1.5,
    }


def test_jsonl_unicode_and_escapes(parse_one):
    record = parse_one(
        "jsonl",
        '{"timestamp":"2024-05-01T12:00:00Z",'
        '"message":"caf\\u00e9 \\"x\\"\\\\y","emoji":"\\ud83d\\ude00"}',
    )
    assert record.message == 'café "x"\\y'
    assert record.fields == {"emoji": "😀"}


def test_jsonl_whitespace_padding_is_accepted(parse_one):
    record = parse_one(
        "jsonl",
        '  \t{"timestamp":"2024-05-01T12:00:00Z","message":"x"}  \n',
    )
    assert record.message == "x"
    assert record.timestamp == datetime(2024, 5, 1, 12, tzinfo=UTC)


def test_jsonl_nonfinite_numbers_are_preserved(parse_one):
    record = parse_one(
        "jsonl",
        '{"timestamp":"2024-05-01T12:00:00Z","message":"x",'
        '"nan":NaN,"positive":Infinity,"negative":-Infinity}',
    )
    assert math.isnan(record.fields["nan"])
    assert record.fields["positive"] == math.inf
    assert record.fields["negative"] == -math.inf


def test_pipeline_access_mixed_malformed_continues(ingest_text):
    lines = [
        _access_line(request="GET /one HTTP/1.1", status="200", size="10"),
        _access_line(timestamp="30/Feb/2024:12:00:00 +0000"),
        "not an access log",
        _access_line(
            request="POST /two HTTP/1.1",
            status="503",
            size="-",
            combined=True,
            referer="https://example.test/",
            agent="synthetic",
        ),
    ]
    result = ingest_text("\n".join(lines) + "\n", format="access")
    assert [record.message for record in result.records] == [
        "GET /one HTTP/1.1",
        "POST /two HTTP/1.1",
    ]
    assert [record.sequence for record in result.records] == [0, 1]
    assert result.stats.lines_read == 4
    assert result.stats.malformed == 2
    assert result.diagnostics.counts() == {
        "invalid_timestamp": 1,
        "unparseable": 1,
    }


def test_pipeline_access_auto_detection_and_malformed(ingest_text):
    lines = [
        _access_line(status="200"),
        _access_line(status="200") + " junk",
        _access_line(timestamp="01/May/2024:12:00:00 +2500"),
    ]
    result = ingest_text("\n".join(lines) + "\n")
    assert len(result.records) == 1
    assert result.records[0].source_format == ACCESS_COMMON
    assert result.diagnostics.counts() == {
        "unknown_format": 1,
        "invalid_timestamp": 1,
    }


def test_pipeline_jsonl_mixed_malformed_continues(ingest_text):
    lines = [
        '{"timestamp":"2024-05-01T12:00:00Z","message":"ok-1"}',
        "not json",
        "[1,2,3]",
        '{"level":"info"}',
        '{"timestamp":"not-a-time","message":"bad"}',
        '{"timestamp":"2024-05-01T12:00:01Z","message":"ok-2"}',
    ]
    result = ingest_text("\n".join(lines) + "\n", format="jsonl")
    assert [record.message for record in result.records] == ["ok-1", "ok-2"]
    assert result.stats.lines_read == 6
    assert result.stats.malformed == 4
    assert result.diagnostics.counts() == {
        "unparseable_json": 2,
        "missing_timestamp": 1,
        "invalid_timestamp": 1,
    }


def test_pipeline_jsonl_auto_detection_with_whitespace_and_truncated_json(ingest_text):
    lines = [
        '   {"timestamp":"2024-05-01T12:00:00Z","message":"padded"}',
        '{"timestamp":',
    ]
    result = ingest_text("\n".join(lines) + "\n")
    assert [record.message for record in result.records] == ["padded"]
    assert result.records[0].source_format == "jsonl"
    assert result.diagnostics.counts() == {"unparseable_json": 1}


def test_pipeline_bom_is_removed_for_jsonl_and_access_autodetect(ingest_text):
    payload = (
        "\ufeff"
        + '{"timestamp":"2024-05-01T12:00:00Z","message":"bom-json"}'
        + "\n\ufeff"
        + _access_line(request="GET /bom HTTP/1.1")
        + "\n"
    )
    result = ingest_text(payload)
    assert [record.message for record in result.records] == [
        "bom-json",
        "GET /bom HTTP/1.1",
    ]
    assert [record.source_format for record in result.records] == [
        "jsonl",
        ACCESS_COMMON,
    ]
    assert result.stats.malformed == 0


@pytest.mark.parametrize("format_name", ["jsonl", "access"])
def test_pipeline_exact_line_limit_for_supported_parsers(ingest_text, format_name):
    line = (
        '{"timestamp":"2024-05-01T12:00:00Z","message":"exact"}'
        if format_name == "jsonl"
        else _access_line(request="GET /exact HTTP/1.1")
    )
    accepted = ingest_text(
        line + "\n",
        name=f"{format_name}-exact.log",
        format=format_name,
        limits=Limits(max_line_bytes=len(line)),
    )
    assert len(accepted.records) == 1
    assert accepted.stats.malformed == 0

    rejected = ingest_text(
        line + "\n",
        name=f"{format_name}-long.log",
        format=format_name,
        limits=Limits(max_line_bytes=len(line) - 1),
    )
    assert rejected.records == []
    assert rejected.stats.malformed == 1
    assert rejected.diagnostics.counts() == {"line_too_long": 1}
