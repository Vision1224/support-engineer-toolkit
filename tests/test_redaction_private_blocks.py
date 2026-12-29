from __future__ import annotations

import time

import pytest

from support_engineer_toolkit.logs.pipeline import _truncate_value
from support_engineer_toolkit.logs.redaction import RedactionState, redact_text
from support_engineer_toolkit.logs.severity import normalize_severity


def test_putty_private_lines_count_survives_metadata_and_records():
    state = RedactionState()
    records = [
        "2026-01-01 PuTTY-User-Key-File-3: ssh-ed25519\r\n",
        "2026-01-01 Encryption: aes256-cbc\r\n",
        "2026-01-01 Comment: deployment key\r\n",
        "2026-01-01 Public-Lines: 1\r\n",
        "2026-01-01 AAAApublic\r\n",
        "2026-01-01 Private-Lines: 3\r\n",
        "2026-01-01 Zq7PrivatePayloadOne\r\n",
        "2026-01-01 Zq7PrivatePayloadTwo\r\n",
        "2026-01-01 Zq7PrivatePayloadThree\r\n",
        "2026-01-01 Private-MAC: abcdef\r\n",
        "later harmless message\r\n",
    ]
    cleaned = "".join(redact_text(record, state=state) for record in records)
    for secret in ("Zq7PrivatePayloadOne", "Zq7PrivatePayloadTwo", "Zq7PrivatePayloadThree"):
        assert secret not in cleaned
    assert "Encryption: aes256-cbc" in cleaned
    assert "Private-MAC: abcdef" in cleaned
    assert "later harmless message" in cleaned
    assert cleaned.count("[REDACTED:private_key]") == 3


def test_putty_private_line_count_skips_empty_records_and_stops_at_private_mac():
    state = RedactionState()
    records = [
        "PuTTY-User-Key-File-3: ssh-ed25519\r\n",
        "Private-Lines: 3\r\n",
        "A\r\n",
        "\r\n",
        '{"message":""}\r\n',
        '{"message":"2026-01-01 INFO "}\r\n',
        "B\r\n",
        "Private-MAC: abcdef\r\n",
        "AfterMacPayload\r\n",
        "later harmless message\r\n",
    ]

    cleaned = "".join(redact_text(record, state=state) for record in records)

    assert "A\r\n" not in cleaned
    assert "B\r\n" not in cleaned
    assert '{"message":""}\r\n' in cleaned
    assert '{"message":"2026-01-01 INFO "}\r\n' in cleaned
    assert "Private-MAC: abcdef" in cleaned
    assert "AfterMacPayload\r\n" in cleaned
    assert "later harmless message" in cleaned
    assert cleaned.count("[REDACTED:private_key]") == 2


@pytest.mark.parametrize("version", ["2", "3"])
def test_putty_private_payload_lines_are_redacted_in_message(version):
    text = (
        f"PuTTY-User-Key-File-{version}: ssh-rsa\n"
        "Encryption: none\n"
        "Comment: test\n"
        "Public-Lines: 1\n"
        "AAAApublic\n"
        "Private-Lines: 2\n"
        "Zq7PrivatePayloadOne\n"
        "Zq7PrivatePayloadTwo\n"
        "Private-MAC: abcdef\n"
        "later harmless message\n"
    )
    cleaned = redact_text(text)
    assert "Zq7PrivatePayloadOne" not in cleaned
    assert "Zq7PrivatePayloadTwo" not in cleaned
    assert "Private-MAC: abcdef" in cleaned
    assert "later harmless message" in cleaned


def test_putty_private_payload_lines_are_redacted_in_escaped_jsonl_message():
    text = (
        '{"message":"PuTTY-User-Key-File-3: ssh-ed25519\\n'
        "Encryption: aes256-cbc\\nPrivate-Lines: 2\\n"
        'Zq7JsonlPrivateOne\\nZq7JsonlPrivateTwo\\n'
        'Private-MAC: abcdef\\nlater harmless message"}'
    )
    cleaned = redact_text(text)
    assert "Zq7JsonlPrivateOne" not in cleaned
    assert "Zq7JsonlPrivateTwo" not in cleaned
    assert "Private-MAC: abcdef" in cleaned
    assert "later harmless message" in cleaned


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("ERROR could not reset password: user not found", "ERROR could not reset password: [REDACTED:secret]"),
        ("Checking token: ok", "Checking token: ok"),
        ("ERROR password reset failed: account unavailable", "ERROR password reset failed: account unavailable"),
        ("Checking api key: configured", "Checking api key: configured"),
        ("The access token: expired", "The access token: expired"),
        ("Password: authentication service unavailable", "Password: [REDACTED:secret]"),
        ("status: ok", "status: ok"),
    ],
)
def test_plain_space_key_parser_matches_previous_prose_behavior(text, expected):
    assert redact_text(text) == expected


@pytest.mark.parametrize(
    ("begin", "end"),
    [
        ("-----BEGIN OPENSSH PRIVATE KEY-----", "-----END OPENSSH PRIVATE KEY-----"),
        ("---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----", "---- END SSH2 ENCRYPTED PRIVATE KEY ----"),
        ("-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----END PGP PRIVATE KEY BLOCK-----"),
        ("-----BEGIN ENCRYPTED PRIVATE KEY-----", "-----END ENCRYPTED PRIVATE KEY-----"),
    ],
)
def test_private_key_blocks_keep_redacting_across_records_with_prefixes(begin, end):
    state = RedactionState()
    cleaned = "".join(
        redact_text(line, state=state)
        for line in (
            f"prefix {begin}\r\n",
            "prefix Proc-Type: 4,ENCRYPTED\r\n",
            "prefix DEK-Info: AES-256-CBC,1234\r\n",
            "prefix Zq7PrivatePayload\r\n",
            f"prefix {end}\r\n",
            "later harmless message\r\n",
        )
    )
    assert "Zq7PrivatePayload" not in cleaned
    assert "later harmless message" in cleaned



def test_second_key_block_after_a_cross_record_close_is_redacted():
    state = RedactionState()
    redact_text("-----BEGIN PRIVATE KEY-----", state=state)
    cleaned = redact_text(
        "-----END PRIVATE KEY-----\n-----BEGIN PRIVATE KEY-----\n"
        "Zq7SecondBlock\n-----END PRIVATE KEY-----\nafter",
        state=state,
    )
    assert "Zq7SecondBlock" not in cleaned
    assert cleaned.endswith("after")


def test_oversized_putty_line_count_does_not_raise():
    text = "PuTTY-User-Key-File-3: ssh-rsa\nPrivate-Lines: " + "9" * 5000 + "\nZq7PuttyData"
    assert "Zq7PuttyData" not in redact_text(text, state=RedactionState())


@pytest.mark.parametrize("level", ["9" * 5000, "\u00b2", "8"])
def test_odd_numeric_severity_is_unknown(level):
    assert normalize_severity(level) == "unknown"


@pytest.mark.parametrize("tail", [" private key", " -----begin ", "  begin   private key"])
def test_long_hyphen_run_is_scanned_in_linear_time(tail):
    started = time.perf_counter()
    redact_text("-" * 200_000 + tail)
    assert time.perf_counter() - started < 10


def test_many_colliding_field_names_stay_distinct_and_fast():
    record = {f"abcdefgh{index}": index for index in range(20_000)}
    started = time.perf_counter()
    bounded = _truncate_value(record, 8)
    assert time.perf_counter() - started < 10
    assert sorted(bounded.values()) == list(range(20_000))
    assert all(len(key) <= 8 for key in bounded)


@pytest.mark.parametrize(
    "text",
    ['{database password: "Zq7Flow,Zq7Tail", keep: 1}', "{a: 1, api key: Zq7Flow}"],
)
def test_flow_entries_with_spaced_keys_are_redacted(text):
    cleaned = redact_text(text)
    assert "Zq7" not in cleaned
    assert cleaned.endswith("}")


@pytest.mark.parametrize("unit", [":", "name: ", "value: "])
def test_repeated_flow_delimiters_are_scanned_in_linear_time(unit):
    started = time.perf_counter()
    redact_text("{" + unit * (200_000 // len(unit)))
    assert time.perf_counter() - started < 10


@pytest.mark.parametrize("field", ["data", "stringData"])
def test_inline_secret_data_mapping_is_redacted(field):
    cleaned = redact_text("kind: Secret\n" + field + ": {config: Zq7Inline}\n", state=RedactionState())
    assert "Zq7Inline" not in cleaned
