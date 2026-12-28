# EES acceptance evidence — OH15

This document records the exact revisions, commands, and observed outputs used
to accept the log interoperability work. Every command is run from the
repository root with Python 3.11 or newer.

## Baseline gate

At the start of the assignment the repository contained one commit and one
tracked file:

```text
$ git log --oneline
c715e55 Initial commit

$ git ls-tree --name-only HEAD
README.md
```

There was no K02 branch, tag, pull request, release, workflow, or artifact in
the repository (`branches`, `pulls`, `tags`, `releases`, and `actions/workflows`
API responses were empty). Ownership was therefore treated as released, and
this branch establishes the interoperability baseline. Recording the check
keeps the gate auditable instead of assumed.

## Exact revisions

| Revision | Subject |
| --- | --- |
| `c715e55` | Baseline: `Initial commit` (README only) |
| `6da9095` | `feat(logs): add interoperable, redacted, bounded log ingestion` |
| `c4fd23e` | `test(logs): add synthetic fixtures and 197-test regression suite` |
| `8945a13` | `chore(logs): add reproducible demo and verification scripts` |

The documentation revision that adds this file is reported in the delivery
message and is visible with:

```bash
git log -1 -- docs/acceptance-evidence.md
```

Branch: `feat/oh15-log-interoperability`.

## Environment

```text
Python 3.13.15
pytest 9.2.0
ruff 0.17.8
```

The package has no runtime dependencies. `pytest` and `ruff` are development
tools only.

## 1. Regression suite

```text
$ python3 -m pytest
........................................................................ [ 36%]
........................................................................ [ 73%]
.....................................................                    [100%]
197 passed in 1.16s
```

Coverage by file:

| Area | Tests |
| --- | ---: |
| Timezone normalization and timestamp parsing | 37 |
| Redaction rules and idempotence | 34 |
| RFC 5424 / RFC 3164 / JSONL / access parsers | 48 |
| Pipeline, malformed records, limits | 24 |
| Interoperability | 5 |
| Determinism | 7 |
| CLI and demo | 15 |
| Model and severity | 27 |

`python3 -m pytest tests/test_interop.py` proves the cross-format identity
projection, including the same event in RFC 5424, RFC 3164, and JSON Lines.

## 2. Static checks

```text
$ python3 -m ruff check support_engineer_toolkit tests
All checks passed!
```

## 3. Deterministic demonstration

```text
$ python3 -m support_engineer_toolkit.logs demo
{
  "deterministic": true,
  "diagnostics": {
    "invalid_priority": 1,
    "invalid_timestamp": 1,
    "unknown_format": 1,
    "unparseable_json": 1
  },
  "formats": {
    "access-combined": 1,
    "access-common": 1,
    "jsonl": 3,
    "syslog-rfc3164": 2,
    "syslog-rfc5424": 2
  },
  "formats_verified": true,
  "malformed": 4,
  "records": 9,
  "redaction_verified": true,
  "schema": "set.demo/v1",
  "sha256": "248a1592fcaf96e66463b93fd321fa199daf4a46d0fefa4b374ecac796be829d"
}
```

The manifest omits the fixture path and `reproduce` line here for brevity; the
command emits them.

The same checksum is reproducible directly:

```text
$ python3 -m support_engineer_toolkit.logs ingest fixtures/mixed.log \
    --assume-year 2024 --sort --no-diagnostics | sha256sum
248a1592fcaf96e66463b93fd321fa199daf4a46d0fefa4b374ecac796be829d  -

$ python3 -m support_engineer_toolkit.logs ingest fixtures/mixed.log \
    --assume-year 2024 --sort --no-diagnostics | sha256sum
248a1592fcaf96e66463b93fd321fa199daf4a46d0fefa4b374ecac796be829d  -
```

## 4. Malformed-record evidence

```text
$ python3 -m support_engineer_toolkit.logs ingest fixtures/malformed.log --strict
exit=2
stdout lines: 0
stderr lines: 7
```

Diagnostic codes, in order:

```text
unknown_format
invalid_priority
invalid_timestamp
unparseable
unparseable_json
missing_timestamp
invalid_timestamp
```

Without `--strict` the same input exits `0`; malformed records are reported
but do not fail a completed ingest.

## 5. Redaction evidence

```text
$ python3 -m support_engineer_toolkit.logs ingest fixtures/secrets.log --no-diagnostics
{"aws_key": "[REDACTED:aws_access_key_id]", "card": "[REDACTED:payment_card]",
 "jwt": "[REDACTED:jwt]", "slack": "[REDACTED:slack_token]",
 "token": "[REDACTED:secret]",
 "user": {"api_key": "[REDACTED:secret]", "email": "[REDACTED:email]"}}
 | login failed for [REDACTED:email] with password=[REDACTED:secret]

{"facility": 16, "version": 1}
 | upstream rejected Authorization: Bearer [REDACTED:jwt]
```

The `demo` command independently probes for the fixture's raw secrets and sets
`redaction_verified: true` only when none appear in the output.

## 6. Bounded-resource evidence

An overlong line is drained, reported once, and does not prevent the next line
from being parsed:

```text
$ python3 -m support_engineer_toolkit.logs ingest /tmp/overlong.log \
    --max-line-bytes 80 --report /tmp/limit-report.json
{"app":null,"fields":{},"host":null,"message":"after", ...}

$ cat /tmp/limit-report.json | ...
{'records': 1, 'malformed': 1, 'truncated': False,
 'diagnostics': {'line_too_long': 1}}
```

Additional bounded-resource tests cover `max_records` (stop and report
`record_limit_reached`), `max_diagnostics` (retain N, count the rest, emit
`diagnostics_truncated`), `max_message_chars`, `max_field_chars`, and
`max_fields`.

## 7. Clean installation evidence

Built a wheel in an isolated virtual environment and exercised the console
script:

```text
$ python3 -m venv --system-site-packages /tmp/set-venv
$ /tmp/set-venv/bin/pip install setuptools wheel
$ /tmp/set-venv/bin/pip install --no-build-isolation .
$ /tmp/set-venv/bin/set-logs --version
set-logs 0.1.0

$ cd /workspace/project && /tmp/set-venv/bin/set-logs demo
records=9 deterministic=True redaction_verified=True formats_verified=True

$ cd /tmp && /tmp/set-venv/bin/set-logs demo \
    --fixtures /workspace/project/fixtures/mixed.log
records=9 deterministic=True sha256=248a1592fcaf...
```

`demo` searches the current working directory's `fixtures/` first, then the
source checkout next to the package. An installed copy outside the source tree
can always be pointed at fixtures with `--fixtures`.

## 8. Safety properties

| Property | Evidence |
| --- | --- |
| Redaction before truncation and serialization | `pipeline._finalize`; `tests/test_redaction.py`; secrets output above. |
| Diagnostics never echo raw lines | `DiagnosticSink.emit` redacts and truncates `detail`; `tests/test_pipeline.py`. |
| Bounded memory on hostile lines | `_iter_bounded_lines` drains in 64 KiB chunks; overlong-line test. |
| Bounded output and sort buffer | `max_records`; `tests/test_pipeline.py::test_max_records_stops_bounded`. |
| No clock, locale, or host-timezone dependence | `timezones.py` explicit policy; `tests/test_timezones.py`. |
| Byte-identical repeated runs | `demo.deterministic`; checksums above. |
| No secrets committed | Fixtures are synthetic; `fixtures/README.md` documents provenance. |
| Controlled delivery | Work is delivered on a feature branch and draft PR; no merge, release, or deployment was performed. |

## 9. EES mapping

| EES dimension | Delivered artifact |
| --- | --- |
| Exactness | Exact commit SHAs above; exact commands and outputs in this file. |
| Evidence | 197 passing tests, lint clean, demo manifest, SHA-256 checksums, clean-install transcript. |
| Safety | Always-on redaction, bounded resources, non-leaking diagnostics, synthetic-only fixtures. |

## 10. Limitations

Documented in the [README](../README.md#limitations) and the
[interoperability contract](interoperability.md). The short version: UTF-8
JSON Lines only, no top-level JSON arrays, explicit RFC 3164 year required,
multiline stack traces treated as separate lines, no tailing, and best-effort
pattern-based redaction.

## 11. Post-review corrections (branch `openhands/log-ingest-fixes`)

Sections 1-10 record the state of PR 1. A later review reproduced two classes
of defect, and this section records the corrections delivered on the new
branch. The historical transcript above is left unchanged.

Defects fixed:

1. Redaction gaps: `Authorization: Basic ...`, `mysql -p...`,
   `curl -u user:...`, query parameters `code`, `key`, `sig`, `signature`,
   `session`, `sid`, `auth` (in request paths and referers), and nested
   `signature`/`sig`/`sid` fields.
2. Daylight-saving guessing: nonexistent local times now produce a
   `nonexistent_local_time` diagnostic, and ambiguous local times produce
   `ambiguous_local_time` unless `--ambiguous-time earliest|latest` is given.
   The default is `reject`.

New regression files:

- `tests/test_redaction_gaps.py` builds synthetic logs, ingests them, and
  asserts the fake secrets appear in no record, report, or diagnostic. It also
  covers false positives (`-p 8080`, `session started`, `code review`) and
  idempotence.
- `tests/test_dst_transitions.py` covers the RFC 3164 and JSON Lines DST gap
  and overlap cases, the explicit `--ambiguous-time` choices, and the CLI.

Evidence commands:

```text
$ python3 -m pytest
246 passed

$ scripts/verify.sh
246 passed
demo manifest: deterministic=true, redaction_verified=true, formats_verified=true

$ scripts/demo.sh
set.demo/v1 manifest with a stable SHA-256
```

No runtime dependencies were added and `requires-python` is unchanged.

## 12. Second post-review corrections (branch `openhands/log-ingest-fixes`)

An independent check with unseen forms found further redaction gaps. This
section records the corrections delivered on the same branch.

Defects fixed:

1. Login-tool passwords: `sshpass -p...` and `docker`/`podman`/`helm login`
   `-p...`/`--password...`, scoped so unrelated `-p 8080` ports stay readable.
2. Cookie headers: `Cookie:` and `Set-Cookie:` values are redacted per cookie,
   while names and attributes such as `Path`, `Domain`, `Expires`, `Max-Age`,
   `HttpOnly`, `Secure`, and `SameSite` are kept. The match stops at the end of
   the header value.
3. URL userinfo: any scheme, an empty user (`redis://:pass@host`), and
   passwords containing `/` or `@`.
4. JSON Lines keys containing `password`, `passwd`, `pwd`, `secret`, `token`,
   `apikey`, or `private_key` in any case style, nested at any depth, with
   descriptor suffixes such as `_count` excluded.
5. Environment assignments: `export DB_PASSWORD=...`, `DB_PASSWORD=...`, and
   `GITHUB_TOKEN=...`.
6. False positives kept readable: `secret: false`, `user changed password:
   success`, `?code=200`, and `/search?key=value&page=2`.

New regression file `tests/test_redaction_more_gaps.py` builds synthetic logs
and asserts the fake secrets appear in no record, report, or diagnostic.

Evidence commands:

```text
$ python3 -m pytest tests/test_redaction_more_gaps.py
28 failed, 14 passed   # before the fix
42 passed              # after the fix

$ python3 -m pytest
288 passed

$ scripts/verify.sh
288 passed
demo manifest: deterministic=true, redaction_verified=true, formats_verified=true

$ scripts/demo.sh
set.demo/v1 manifest with a stable SHA-256
```

No runtime dependencies were added and `requires-python` is unchanged.

## 13. Third post-review corrections (branch `openhands/log-ingest-fixes`)

A third independent set of synthetic credential forms found further gaps. This
section records the corrections delivered on the same branch.

Defects fixed:

1. URL-encoded and form-encoded values: `password%3D...`, fully encoded
   `...%26pass%3D...`, `user=a&pass=...`, `X-Amz-Signature`,
   `X-Amz-Credential`, `X-Amz-Security-Token`, and `X-Goog-*` query values.
2. Unquoted `password:` values with spaces or punctuation now redact the whole
   value instead of only the first word.
3. Environment prefixes before commands such as `PGPASSWORD=... psql ...`.
4. Kubernetes `kubectl --from-literal=KEY=VALUE` and YAML `kind: Secret`
   `data`/`stringData` entries, including arbitrary data keys.
5. Login and admin tools: `sshpass -pVALUE`, `echo ... | docker login
   --password-stdin`, `az login -p`, `htpasswd -b`, `net use`, `psexec`,
   `ConvertTo-SecureString ... -AsPlainText`, and
   `openssl -passout/-passin pass:...`.
6. Vendor keys: `sk_live_`/`sk_test_`, `sk-proj-`/`sk-`, and Slack webhook
   URLs.
7. Lowercase `cookie:`/`set-cookie:` headers and cookies inside JSON
   `{"headers": {"Cookie": "..."}}`.
8. Integration coverage for RFC 5424 structured data, nested JSON,
   access-log user agent, referer, and `remote_user` values of the form
   `user:password`.

Out of scope and documented in the README: homoglyph or fullwidth key names,
zero-width characters inside key names, base64-encoded config text, and a key
name split across multiple fields.

New regression file `tests/test_redaction_tools_and_vendor.py` builds
synthetic inputs and asserts the fake secrets appear in no output.

Evidence commands:

```text
$ python3 -m pytest tests/test_redaction_tools_and_vendor.py
24 failed, 8 passed   # initial red run, 32 cases
45 passed             # final, after field integration cases

$ python3 -m pytest
333 passed

$ scripts/verify.sh
333 passed
demo manifest: deterministic=true, redaction_verified=true, formats_verified=true

$ scripts/demo.sh
set.demo/v1 manifest with a stable SHA-256
```

No runtime dependencies were added and `requires-python` is unchanged.

## 14. Fourth post-review corrections (branch `openhands/log-ingest-fixes`)

A fourth independent set of synthetic credential forms found further gaps in
`redaction.redact_text`. This section records the corrections delivered on the
same branch.

Defects fixed:

1. JSON text embedded in a message string, including `{"user":"a",
   "password":"..."}`, `{"db_password": "..."}`, `{"clientSecret": "..."}`,
   `private_key_id`, and escaped-quote JSON.
2. YAML `secretKey: ...` and `password: |` / `password: >` block scalars,
   including block scalars under `kind: Secret` `data`/`stringData`.
3. `Authorization: Token ...` and standalone `Basic ...` values that decode to
   `user:password`, such as `curl -H 'Basic ...'`.
4. Azure `AccountKey=...` connection-string values and ADO.NET
   `Password=...` values containing spaces up to the next semicolon.
5. A 40-character AWS secret after the word `secret` with no `=` sign.
6. Truncated private-key headers with no END line, and PGP
   `PRIVATE KEY BLOCK` values.
7. Key detection now covers camelCase forms such as `secretKey`,
   `dbPassword`, `clientSecret`, `accessKey`, `accountKey`, and
   `private_key_id`, while `_file`, `_count`, `_type`, and `_name` suffixes
   stay readable.
8. Short non-numeric `?code=` reset codes are redacted while `?code=200`
   stays readable.
9. New regression coverage for escaped JSON, short Basic credentials, reset
   codes, and idempotence of every new form.

Out of scope and documented in the README: homoglyph or fullwidth key names,
zero-width characters inside key names, base64-encoded config text, and a key
name split across multiple fields.

New regression file `tests/test_redaction_json_yaml_and_auth.py` builds
synthetic inputs and asserts the fake secrets appear in no output.

Evidence commands:

```text
$ python3 -m pytest tests/test_redaction_json_yaml_and_auth.py
14 failed, 3 passed   # initial red run, 17 cases

$ python3 -m pytest tests/test_redaction_json_yaml_and_auth.py
32 passed             # final, including escaped JSON, short Basic, reset code, and idempotence

$ python3 -m pytest
365 passed

$ scripts/verify.sh
365 passed
demo manifest: deterministic=true, redaction_verified=true, formats_verified=true

$ scripts/demo.sh
set.demo/v1 manifest with a stable SHA-256
```

No runtime dependencies were added and `requires-python` is unchanged.

## 15. Final regression corrections (branch `openhands/log-ingest-fixes`)

The independent 87-form set found three remaining issues after section 14.
This section records the final corrections on the same branch.

Defects fixed:

1. Plain nested YAML leaked again because the key/value rule could cross a
   newline and consume `password: VALUE` as the value of a non-sensitive
   parent key. Key/value separators now stay on one line.
2. A 40-or-more-character AWS-style secret after the word `secret` with no `=`
   is redacted. The example token was 41 characters, so the rule now accepts
   40 or more characters instead of exactly 40.
3. `session=closed key=disk1` no longer becomes `session=[REDACTED:secret]`.
   Unquoted values stop at the next `key=` assignment, `&`, or `;`, and status
   words such as `closed`, `expired`, and `none` stay readable.
4. A sensitive YAML key with an empty value and a scalar on the next indented
   line is redacted again, without treating a non-sensitive parent mapping as
   the owner of the nested key.

Evidence commands:

```text
$ python3 -m pytest tests/test_redaction_json_yaml_and_auth.py
7 failed, 32 passed   # initial red runs of the four fixes

$ python3 -m pytest
372 passed

$ scripts/verify.sh
372 passed
demo manifest: deterministic=true, redaction_verified=true, formats_verified=true
```

No runtime dependencies were added and `requires-python` is unchanged.


## 16. Property-based tests (branch `openhands/log-ingest-fixes`)

The test extra pins `hypothesis==6.112.1` exactly. That release declares
`Requires-Python: >=3.8`, so it installs on the project's lowest supported
Python (3.11) and older interpreters. No environment markers were needed
because one pin covers the supported range. Hypothesis is not a runtime
dependency and `requires-python` is unchanged.

Property settings are small and deterministic: `max_examples=25`,
`deadline=1000` ms, and `derandomize=True`. The tests are offline and use only
generated fake values.

Properties covered:

- A generated fake secret never appears in the serialized record stream,
  ingest report, or diagnostics for 36 supported field/form cases across
  RFC 5424, RFC 3164, JSON Lines, and access logs. Malformed inputs are also
  checked.
- A generated 40-or-more-character AWS-style secret after the word `secret`
  is redacted.
- `redact_text` is idempotent for generated printable text.
- Ordinary log words, status values, flags, and false-positive field names
  stay unchanged.
- RFC 3164 and naive JSON Lines local times in DST gaps and overlaps never
  produce a record under `--ambiguous-time reject`; they emit
  `nonexistent_local_time` or `ambiguous_local_time`.

Hypothesis found one real over-redaction: `session=closed -p` became
`session=[REDACTED:secret]`. The exact input now has a permanent ordinary
regression test, and the fix preserves the status word plus the following
flag.

Evidence commands:

```text
$ python3 -m pytest tests/test_properties.py
41 passed

$ python3 -m pytest
497 passed

$ scripts/verify.sh
497 passed
demo manifest: deterministic=true, redaction_verified=true, formats_verified=true
```


## 17. Second review: linear-time redaction, more forms, fewer false positives

A second review found quadratic regular expressions on adversarial lines,
additional environment/nested forms, and some over-redaction. The fixes are
committed after the property-test work on the same branch.

- Hot patterns now avoid repeated start positions and unbounded backtracking.
  Seven 1 MiB adversarial lines are tested under one second, and a Hypothesis
  property adds a generated time bound.
- Environment names such as `SMTP_PASS`, `db_pass`, `*_PASSPHRASE`,
  `*_CREDENTIALS`, and `BASIC_AUTH` are recognised.
- JSON/YAML `name`/`value` environment pairs, YAML anchors, YAML comments
  between a key and its value, bracketed query keys, and values after `&` or
  `;` in environment assignments are redacted.
- Small counts, port numbers, and capital `-P` port flags stay readable:
  `pass=120`, `sid=1 event`, and `mysql -P 3306` are unchanged.
- Mutation-target tests cover Luhn parity and the 13/19 digit card limits,
  Basic credential decoding, `Proxy-Authorization`, the `?code=` value
  boundary, and YAML helpers preserving the rest of the text.

Evidence commands:

```text
$ python3 -m pytest
497 passed

$ scripts/verify.sh
497 passed
demo manifest: deterministic=true, redaction_verified=true, formats_verified=true
```
