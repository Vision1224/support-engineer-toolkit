"""Adversarial coverage for every class promised by README redaction policy."""
from __future__ import annotations

import pytest

from support_engineer_toolkit.logs.redaction import (
    RedactionState,
    redact_text,
    redact_value,
)

CASES = [
    # Plain text assignments, separators, punctuation, and adjacent identifiers.
    ("password='alpha beta' user=visible", "alpha beta", "visible"),
    ("password=alpha,beta;token=second&host=visible", "alpha,beta", "host=visible"),
    ("db_password: /private/path@host, next=visible", "/private/path@host", "visible"),
    ("API\\u005fKEY=unicodeSecret42", "unicodeSecret42", None),
    # JSON and key spellings; repeated values and escaped string containers.
    ('{"password":"one","password":"two","keep":"visible"}', "one", "visible"),
    ('{"db\\u005fpassword":"hiddenValue"}', "hiddenValue", None),
    ('{"message":"{\\"api_key\\":\\"nestedSecret33\\"}"}', "nestedSecret33", None),
    # YAML scalar, block, list, comment gap, anchors, and env name/value pairs.
    ("password: alpha beta\n", "alpha beta", None),
    ("password: >-\n  blockSecret\n  continued\n", "blockSecret", None),
    ("passwords:\n  - firstSecret\n  - secondSecret\n", "firstSecret", None),
    ("password:\n  # copied note\n  nextLineSecret\n", "nextLineSecret", None),
    ("password: &pw anchorSecret\n", "anchorSecret", None),
    ("- name: DB_PASSWORD\n  value: listSecret\n", "listSecret", None),
    ("# password=commentSecret\n", "commentSecret", None),
    # XML elements including attributes, nesting, and namespace/case styles.
    ("<password>xmlSecret</password>", "xmlSecret", None),
    ("<ns:ApiKey>xmlNestedSecret</ns:ApiKey>", "xmlNestedSecret", None),
    # Headers and folded credentials.
    ("Authorization: Basic dXNlcjpwYXNz\n", "dXNlcjpwYXNz", None),
    ("Cookie: sid=cookieSecret; Path=/; Secure", "cookieSecret", "/"),
    # URLs with encoded delimiters, userinfo punctuation, and query values.
    ("redis://:p@ss/w@host/db?token=urlSecret&keep=yes", "p@ss/w", "keep=yes"),
    ("https://x.invalid/?password%3DurlEncodedSecret", "urlEncodedSecret", None),
    # Command flag forms, quoting, and environment assignments.
    ("mysql -p 'cmd secret' -e status", "cmd secret", "status"),
    ("curl --user=user:cmd@secret https://x.invalid", "cmd@secret", "https://"),
    ("docker login --password=flagSecret", "flagSecret", None),
    ("PGPASSWORD=envSecret psql -c select", "envSecret", "select"),
    ("kubectl create secret generic x --from-literal=token=literalSecret", "literalSecret", None),
    # Mapping keys and nested data.
    ("mapping", "", ""),
]


@pytest.mark.parametrize("text,secret,keep", CASES, ids=[f"case-{i}" for i in range(len(CASES))])
def test_promised_classes(text: str, secret: str, keep: str | None) -> None:
    if text == "mapping":
        cleaned = redact_value({"password": "mappingSecret", "password_count": 3, "ok": "plain"})
        assert cleaned["password"] == "[REDACTED:secret]"
        assert cleaned["password_count"] == 3
        assert cleaned["ok"] == "plain"
        return
    cleaned = redact_text(text)
    if secret:
        assert secret not in cleaned
    if keep:
        assert keep in cleaned


def test_long_secret_value_does_not_hide_following_assignment() -> None:
    text = "password=" + "x" * 200_000 + " token=tailSecret"
    cleaned = redact_text(text)
    assert "tailSecret" not in cleaned


def test_assignment_boundary_preserves_and_redacts_adjacent_fields() -> None:
    cleaned = redact_text("password=firstSecret token=secondSecret host=web-1")
    assert cleaned == (
        "password=[REDACTED:secret] token=[REDACTED:secret] host=web-1"
    )


@pytest.mark.parametrize(
    "text,secrets",
    [
        ("Authorization: ghp_" + "A" * 36, ("ghp_" + "A" * 36,)),
        (
            "Authorization: failed user=alice@example.com password=SecretHere",
            ("alice@example.com", "SecretHere"),
        ),
    ],
)
def test_unrecognized_authorization_still_runs_other_scanners(
    text: str, secrets: tuple[str, ...]
) -> None:
    cleaned = redact_text(text)
    for secret in secrets:
        assert secret not in cleaned


def test_yaml_comment_between_pending_key_and_value_is_kept() -> None:
    cleaned = redact_text("password:\n  # copied note\n  nextLineSecret\n")
    assert "# copied note" in cleaned
    assert "nextLineSecret" not in cleaned


def test_many_unclosed_xml_secret_tags_do_not_rescan_the_suffix() -> None:
    text = "<password>x" * 20_000 + "</other>"
    assert redact_text(text) == text


def test_state_crosses_records_and_resets_for_other_identity_scope() -> None:
    state = RedactionState()
    first = redact_text("-----BEGIN PRIVATE KEY-----\n", state=state)
    second = redact_text("materialSecret\n", state=state)
    assert "materialSecret" not in first + second


def test_idempotence_and_harmless_prose() -> None:
    value = "user changed password: success; token_count=12; code=200"
    cleaned = redact_text(value)
    assert redact_text(cleaned) == cleaned
    assert cleaned == value
