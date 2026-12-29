"""Card numbers stored as numbers, and social security numbers known by field name."""

from __future__ import annotations

import json

import pytest

from support_engineer_toolkit.logs.cli import main
from support_engineer_toolkit.logs.redaction import redact_text, redact_value

_CARD = 4111111111111111


@pytest.mark.parametrize("card", [_CARD, 378282246310005, 5555555555554444, float(_CARD)])
def test_card_number_stored_as_a_number_is_hidden(card):
    cleaned = redact_value({"card": card, "nested": {"n": [card]}})
    assert cleaned == {
        "card": "[REDACTED:payment_card]",
        "nested": {"n": ["[REDACTED:payment_card]"]},
    }


@pytest.mark.parametrize(
    "number",
    [
        True,
        200,
        4111111111111112,  # fails the card checksum
        1700000000006,  # millisecond timestamp that passes the checksum
        1700000000000000009,  # nanosecond timestamp that passes the checksum
        -_CARD,
        1.5,
        float("inf"),
        10**400,
    ],
)
def test_other_numbers_are_left_alone(number):
    cleaned = redact_value({"n": number})["n"]
    assert cleaned == ("Infinity" if number == float("inf") else number)


@pytest.mark.parametrize(
    "name",
    [
        "ssn",
        "SSN",
        "user_ssn",
        "social_security",
        "socialSecurityNumber",
        "Social-Security-No",
        "employee_social_security_number",
        "employeeSocialSecurityNumber",
        "userSSN",
        "customerSsn",
    ],
)
def test_field_named_for_a_social_security_number_is_hidden(name):
    for value in (123456789, "123456789"):
        assert "123456789" not in str(redact_value({name: value}))
    assert "123456789" not in redact_text(f"{name}=123456789")
    assert "123456789" not in redact_text(json.dumps({name: 123456789}))


def test_nine_digits_without_such_a_name_stay():
    assert redact_value({"order": 123456789}) == {"order": 123456789}
    assert redact_text("order 123456789") == "order 123456789"


def test_ingest_hides_numeric_card_and_social_security_fields(tmp_path, capsys):
    source = tmp_path / "a.jsonl"
    record = {"timestamp": "2024-01-01T00:00:00Z", "message": "m", "card": _CARD,
              "social_security": 123456789}
    source.write_text(json.dumps(record) + "\n", encoding="utf-8")
    assert main(["ingest", str(source)]) == 0
    output = capsys.readouterr().out
    assert str(_CARD) not in output
    assert "123456789" not in output


@pytest.mark.parametrize(
    "name", ["issn", "eissn", "process_n", "processN", "loss_n", "class_n", "assn_no", "has_ssn", "ISSN", "eISSN",
             "hasSSN", "isSsn", "hasSocialSecurityNumber"]
)
def test_names_that_only_look_alike_are_left_alone(name):
    assert redact_value({name: 123456789}) == {name: 123456789}
    assert redact_text(f"{name}=123456789") == f"{name}=123456789"


@pytest.mark.parametrize(
    "line",
    [
        "Authorization: CustomScheme Zq7SecretValue99",
        "Authorization: Zq7SecretValue99",
        "Proxy-Authorization: Foo Zq7SecretValue99",
        "Authorization: CustomScheme ZQSECRETVALUE",
    ],
)
def test_unfamiliar_authorization_scheme_is_hidden(line):
    assert redact_text(line).endswith(": [REDACTED:authorization]")


@pytest.mark.parametrize(
    "line",
    ["Authorization: header missing", "Authorization: none", "Authorization: check did not run"],
)
def test_prose_after_an_authorization_label_stays(line):
    assert redact_text(line) == line
