# Support Engineer Toolkit

Interoperable log ingestion for support engineering. The toolkit turns
RFC 5424 syslog, RFC 3164 syslog, JSON Lines, and Apache/NGINX access logs
into one deterministic, redacted JSON Lines stream.

This repository currently ships the `logs` capability.
It has no runtime dependencies beyond Python 3.11+.

**Remove secrets from logs before you share them.** Redaction is pattern based, so
read the output before you send it (see [Limitations](https://github.com/Vision1224/support-engineer-toolkit#limitations)).

```bash
pip install "git+https://github.com/Vision1224/support-engineer-toolkit@v0.1.0"
set-logs ingest app.log --output clean.jsonl
```

It reads syslog, JSON Lines and Apache/NGINX access logs. Lines in other formats are
reported and left out of the output, and older RFC 3164 syslog needs `--assume-year`.

## Quick start

Run these from a copy of this repository:

```bash
git clone https://github.com/Vision1224/support-engineer-toolkit.git
cd support-engineer-toolkit

# Self-verifying demonstration over the synthetic fixtures.
python -m support_engineer_toolkit.logs demo

# Normalize a mixed-format file, oldest first.
python -m support_engineer_toolkit.logs ingest fixtures/mixed.log \
  --assume-year 2024 --sort

# Read stdin and write a report.
cat fixtures/app.jsonl | python -m support_engineer_toolkit.logs ingest \
  --report /tmp/ingest-report.json
```

Install the console script if you prefer `set-logs`:

```bash
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install .
set-logs demo
```

Windows has no system timezone database. To use named timezones such as
`America/Denver` there, install with `python -m pip install ".[tz]"`.

## What it guarantees

- **One schema for every format.** Each accepted line becomes a canonical
  `set.log/v1` record with a UTC timestamp, normalized severity, provenance,
  message, and preserved format-specific fields.
- **Timezone normalization.** Aware timestamps are converted to UTC. Naive
  timestamps use an explicit `--default-tz`; the local machine clock is never
  consulted. A local time that does not exist because of a DST spring-forward
  gap is rejected with a diagnostic, and a local time that occurs twice during
  a fall-back overlap is rejected unless `--ambiguous-time` chooses a
  resolution. Output is fixed-width RFC 3339 with microseconds.
- **Malformed input is isolated.** A bad line produces one structured
  diagnostic and never stops the stream. Diagnostics are bounded, redacted,
  and never contain the raw line.
- **Redaction is always on.** Credentials, tokens, private keys, email
  addresses, SSNs, and Luhn-valid payment-card numbers are replaced before
  truncation and serialization. This includes `Authorization: Basic ...`,
  `mysql -p...`, `curl -u user:...`, and query-string secrets such as
  `?code=`, `?sid=`, and `?signature=`. Redaction is pattern based and
  idempotent; see [Redaction](https://github.com/Vision1224/support-engineer-toolkit#redaction) for the exact limits.
- **Resources are bounded.** Line length, record count, diagnostic count,
  message length, field length, and field count all have hard ceilings.
  Overlong lines are drained in fixed-size chunks, not buffered.
- **Output is deterministic.** Sorted JSON keys, fixed timestamp precision,
  stable sequencing, and no locale- or clock-dependent behavior. The same
  input and options produce byte-identical output.

## Supported formats

| `--format` | `source_format` | Timestamp handling |
| --- | --- | --- |
| `rfc5424` | `syslog-rfc5424` | RFC 5424 timestamp, including `Z`, offsets, and fractional seconds. A nil timestamp is rejected. |
| `rfc3164` | `syslog-rfc3164` | `Mon dd HH:MM:SS` with explicit `--assume-year` and `--default-tz`. Missing year is a diagnostic, never a guess. |
| `jsonl` | `jsonl` | ISO 8601 strings, epoch seconds/milliseconds/microseconds/nanoseconds, and naive strings interpreted in `--default-tz` (DST gaps and overlaps are diagnosed). |
| `access` | `access-combined`, `access-common` | Apache/NGINX `dd/Mon/yyyy:HH:MM:SS +HHMM`; severity is derived from the HTTP status. |
| `auto` | detected per line | RFC 5424, then RFC 3164, then JSON Lines, then access log. |
| `syslog` | detected per line | Restricts auto-detection to the two syslog formats. |

JSON Lines accepts both nested keys (`{"log": {"level": "warn"}}`) and literal
dotted keys (`{"log.level": "warn"}`). Common aliases such as `@timestamp`,
`ts`, `time`, `msg`, `service.name`, `host.name`, and `process.pid` are
recognized.

## Canonical record

```json
{
  "app": "checkout",
  "fields": {
    "facility": 16,
    "structured_data": {"trace@32473": {"trace_id": "abc123"}},
    "version": 1
  },
  "host": "web-01",
  "message": "order created",
  "message_id": "REQ-1",
  "pid": 1000,
  "schema": "set.log/v1",
  "sequence": 0,
  "severity": "info",
  "severity_code": 6,
  "source_format": "syslog-rfc5424",
  "timestamp": "2024-05-01T12:00:00.000000Z"
}
```

`sequence` is the accepted-record index in output order. When `--sort` is
used, records are ordered by `(timestamp, original sequence)` and renumbered.

### Interoperability projection

`LogRecord.identity()` returns the format-independent view used to prove
interoperability:

```text
timestamp, severity, host, app, pid, message
```

The same logical event written as RFC 5424, RFC 3164, and JSON Lines produces
the same projection. Combined and common access logs likewise match. See
`tests/test_interop.py`.

## Timezone policy

- Aware inputs (`Z`, `+HH:MM`, `+HHMM`, `+HH`, named zones) are converted to UTC.
- Naive inputs use `--default-tz` (default `UTC`). The host clock and host
  timezone are never consulted.
- **DST spring-forward gap.** A naive local time that does not exist (for
  example `Mar  8 02:30:00` in `America/Denver` for 2026) produces a
  `nonexistent_local_time` diagnostic instead of a record. No shifted
  timestamp is invented.
- **DST fall-back overlap.** A naive local time that occurs twice (for example
  `Nov  1 01:30:00` in `America/Denver` for 2026) produces an
  `ambiguous_local_time` diagnostic by default. Pass
  `--ambiguous-time earliest` or `--ambiguous-time latest` to choose the first
  or second occurrence explicitly. `--ambiguous-time reject` is the default.
- RFC 3164 has no year. `--assume-year` is required; without it those records
  produce a `missing_year` diagnostic.
- Epoch thresholds: `< 1e11` seconds, `< 1e14` milliseconds, `< 1e17`
  microseconds, otherwise nanoseconds.
- Output format is always `YYYY-MM-DDTHH:MM:SS.ffffffZ`.

An input that already carries an explicit offset is never treated as ambiguous;
a `fold` value on an aware datetime is respected as-is.

## Malformed-record handling

Every rejected line produces one JSON diagnostic on stderr:

```json
{"code":"invalid_timestamp","detail":"not an ISO 8601 timestamp","line":3,"source":"fixtures/malformed.log","schema":"set.diagnostic/v1"}
```

Stable codes include:

| Code | Meaning |
| --- | --- |
| `unknown_format` | No parser matched the line. |
| `line_too_long` | The line exceeded `--max-line-bytes` and was drained. |
| `invalid_utf8` | The line was not valid UTF-8. |
| `invalid_priority` | Syslog PRI was outside 0-191. |
| `unsupported_version` | RFC 5424 version was not 1. |
| `missing_timestamp` | The format requires a timestamp and none was present. |
| `missing_year` | RFC 3164 input was read without `--assume-year`. |
| `invalid_timestamp` | A timestamp could not be normalized. |
| `nonexistent_local_time` | A naive local time falls in a DST spring-forward gap. |
| `ambiguous_local_time` | A naive local time occurs twice in a DST fall-back overlap and `--ambiguous-time reject` (the default) is in effect. |
| `unparseable` | The line matched the format but was structurally invalid. |
| `unparseable_json` | The line was not a JSON object. |
| `record_limit_reached` | `--max-records` stopped ingestion. |
| `fields_truncated` | `--max-fields` dropped extra fields. |
| `no_records` | An input gave no records and no other diagnostic, such as an empty or blank file. |
| `diagnostics_truncated` | The diagnostic ceiling was reached. |

Use `--strict` to exit with status `2` when any record is malformed. Without
`--strict`, malformed records are reported but the exit status is `0`.

## Redaction

Redaction runs before truncation and serialization. Placeholders are stable:

| Placeholder | Forms replaced |
| --- | --- |
| `[REDACTED:secret]` | `password=...`, `pass=...`, `token=...`, `--password=...`, `export DB_PASSWORD=...`, `PGPASSWORD=... psql`, `GITHUB_TOKEN=...`, `SMTP_PASS=...`, `db_pass=...`, `*_PASSPHRASE=...`, `*_CREDENTIALS=...`, `BASIC_AUTH=...`, `kubectl --from-literal=KEY=...`, `kind: Secret` `data`/`stringData` values, nested `api_key`/`secret` fields, JSON text such as `{"db_password": "..."}` and `{"private_key_id": "..."}`, JSON/YAML `name`/`value` environment pairs such as `[{"name":"DB_PASSWORD","value":"..."}]`, YAML `secretKey: ...` and `password: \|`/`>` block scalars, YAML anchors on secret values, a YAML comment between a key and its indented value, Azure `AccountKey=...`, ADO.NET `Password=...` values, and XML elements named like `password`, `token`, or `secret` such as `<password>...</password>` |
| `[REDACTED:authorization]` | `Authorization: Basic ...`, `Proxy-Authorization: Digest ...`, `Negotiate`, `NTLM`, `Authorization: Token ...`, and standalone `Basic ...` values that decode to `user:password` (for example `curl -H 'Basic ...'`) |
| `[REDACTED:bearer_token]` | `Bearer ...` |
| `[REDACTED:command_password]` | `mysql -p...`, `sshpass -p...`, `docker`/`podman`/`helm registry login`, `az login`, `psexec`, `htpasswd -b`, `net use`, `ConvertTo-SecureString ... -AsPlainText`, `openssl -passout/-passin pass:...`, `echo ... \| docker login --password-stdin`, `--password value`, `curl -u user:...`, `curl --user=user:...`, access-log `remote_user` values of the form `user:password` |
| `[REDACTED:cookie]` | values in `Cookie:` and `Set-Cookie:` headers; names and attributes such as `Path`, `Domain`, `Expires`, `Max-Age`, `HttpOnly`, `Secure`, `SameSite` are kept |
| `[REDACTED:query_secret]` | `?token=`, `?password=`, `?pass=`, `?secret=`, `?api_key=`, `?code=`, `?key=`, `?sig=`, `?signature=`, `?session=`, `?sid=`, `?auth=`, bracketed keys such as `?user[password]=`, `X-Amz-Signature`, `X-Amz-Credential`, `X-Amz-Security-Token`, `X-Goog-Signature`, `X-Goog-Credential`, percent-encoded `password%3D...`; `code` values are redacted unless they are short numeric status codes such as `?code=200`, and `key` only when the value looks secret-like, so `?key=value` stays readable |
| `[REDACTED:stripe_key]` | `sk_live_...`, `sk_test_...` |
| `[REDACTED:openai_key]` | `sk-proj-...`, `sk-...` |
| `[REDACTED:slack_webhook]` | `https://hooks.slack.com/services/...` and `.../workflows/...` |
| `[REDACTED:aws_access_key_id]` | `AKIA...`, `ASIA...` |
| `[REDACTED:aws_secret_access_key]` | a 40-or-more-character AWS secret after the word `secret` with no `=` sign |
| `[REDACTED:github_token]` | `ghp_...`, `github_pat_...` |
| `[REDACTED:slack_token]` | `xoxb-...` |
| `[REDACTED:google_api_key]` | `AIza...` |
| `[REDACTED:jwt]` | three-part JWTs |
| `[REDACTED:credentials]` | URL userinfo for any scheme, including an empty user (`redis://:pass@host`) and passwords containing `/` or `@` |
| `[REDACTED:email]` | email addresses |
| `[REDACTED:ssn]` | `123-45-6789`. Without dashes, a field named like `ssn` or `social_security` is replaced with `[REDACTED:secret]` |
| `[REDACTED:payment_card]` | Luhn-valid 13-19 digit numbers. A JSON number is treated as a card only if it also starts with 2 to 6, so a large ID or byte count that passes the check is hidden too. The process ID field is not checked |
| `[REDACTED:private_key]` | PEM private-key blocks, including a truncated header with no END line and PGP `PRIVATE KEY BLOCK` |

Field names that contain `password`, `passwd`, `pwd`, `secret`, `token`,
`apikey`, `accessKey`, `accountKey`, `private_key`, or `private_key_id` in any
case style (`secretKey`, `dbPassword`, `clientSecret`, `client_secret`,
`APIKEY`), or that are exactly `pass`, are replaced wholesale, including in
nested JSON and RFC 5424 structured data, and plain nested YAML, including
YAML values on the next indented line. The same key detection applies to JSON
text embedded in a message string, including JSON escaped inside another JSON
string and keys written with `\uXXXX` escapes. Escaped JSON is unescaped for
scanning up to four layers; deeper nesting is left unchanged. Unquoted values
stop at the next `key=` assignment, `&`, or `;`, so `session=closed key=disk1`
keeps both fields. Status words such as `closed`, `expired`, and `none` stay
readable. Descriptor suffixes such as `_count`,
`_type`, `_name`, and `_file` are excluded, so `token_count` and
`--password-file` stay readable. `Cookie` and
`Set-Cookie` field values are parsed like their header forms so cookie names
and attributes survive. Generic field names such as `code` and `key` are not
treated as secret by name because they are often ordinary identifiers. A
`mysql -p...` or `sshpass -p...` value is redacted only inside those commands,
so an unrelated `-p 8080` stays readable; capital `-P` is a port flag. Small
counts and port numbers for `pass`, `sid`, and `session` stay readable (for
example `pass=120`, `sid=1 event`), while larger values are redacted.
`secret: false` and prose such as `user changed password: success` stay
readable.

**Redaction is pattern based.** It recognises the forms above and cannot
guarantee that every possible secret shape is found. It is defense in depth,
not a substitute for keeping secrets out of logs at the source. New secret
formats need a new rule and a test. Diagnostics are redacted too and never
include the raw input line.

Redaction is idempotent: `redact(redact(x)) == redact(x)` for every rule.
Consecutive records from the same source stream share pending multi-line
secret state only when the next record has the same file, host, program, and
pid. This keeps YAML values and PEM blocks split across records redacted
without carrying state into another sender. The state is reset on a blank or
malformed line, a format change, a new source, or any change to those identity
fields.
The patterns are linear-time. The test suite exercises adversarial lines built
from repeated quotes, separators, brackets, key words, commands, letters, and
base64. Timing uses the fastest of up to five runs at 256 KiB and 1 MiB, leaving out time
spent waiting for a CPU on Linux; it fails at 3 s
or more, or at 0.25 s or more with 6x or more growth. Nested values are scanned
iteratively with a fixed nesting limit.

## Bounded resources

| Option | Default | Effect |
| --- | --- | --- |
| `--max-line-bytes` | 1,048,576 | Maximum content bytes per line; longer lines are drained and skipped. |
| `--max-records` | 1,000,000 | Maximum accepted records; also bounds the sort buffer. |
| `--max-diagnostics` | 1,000 | Maximum diagnostics retained; the rest are counted. |
| `--max-message-chars` | 65,536 | Maximum message length after redaction. |
| `--max-field-chars` | 16,384 | Maximum length of any field string or key. |
| `--max-fields` | 128 | Maximum top-level fields retained per record. |

The CLI streams records to stdout or `--output` as they are produced unless
`--sort` is requested. Sorting buffers at most `--max-records` records.
Nested values are depth-limited during redaction and truncation.

## Determinism

- JSON keys are sorted at every level.
- Timestamps use exactly six fractional digits and `Z`.
- Non-finite JSON numbers become `"NaN"`, `"Infinity"`, or `"-Infinity"`.
- Text is written as UTF-8 with `\n` line endings.
- No locale-dependent month names, no current-time fallback, no random order.
- `demo` runs the ingest twice and publishes a SHA-256 of the output.

## CLI reference

```text
set-logs ingest [PATHS ...] [options]
set-logs demo [options]

  --format {auto,rfc5424,rfc3164,syslog,jsonl,access}
  --default-tz IANA
  --assume-year YYYY
  --ambiguous-time {reject,earliest,latest}
  --sort
  --strict
  --output PATH            '-' means stdout (default)
  --report PATH            deterministic JSON report
  --no-diagnostics
  --max-line-bytes N
  --max-records N
  --max-diagnostics N
  --max-message-chars N
  --max-field-chars N
  --max-fields N
```

Exit status: `0` success, `1` operational or configuration error, `2` strict
mode with malformed records or a CLI usage error.

## Fixtures

All fixtures are synthetic and documented in [`fixtures/README.md`](https://github.com/Vision1224/support-engineer-toolkit/blob/main/fixtures/README.md).
They contain no production or customer data. IP addresses use RFC 5737
documentation ranges; domains use `example.com`; credentials are intentionally
fake and non-functional.

## Tests

```bash
python -m pip install -e '.[test]'
python -m pytest
```

The test extra pins `hypothesis==6.112.1`; it is not a runtime dependency.

The suite covers parser format handling, timezone normalization, malformed
records, cross-format interoperability, redaction, resource limits, CLI
behavior, and byte-level determinism. Some tests measure speed and can fail on
a busy machine; run those again by themselves.

## Limitations

- Input is UTF-8 only; UTF-16/UTF-32 and binary logs are out of scope.
- JSON Lines is supported, not a single top-level JSON array.
- RFC 3164 requires an explicit year and timezone; there is no rollover
  heuristic.
- Naive local times in a DST spring-forward gap are rejected. Naive local times
  in a fall-back overlap require `--ambiguous-time earliest|latest`; the
  default rejects them. Timestamps that carry an explicit offset are never
  ambiguous.
- Access logs have no application message; the request line is used as
  `message` and the structured HTTP fields are preserved.
- Multiline stack traces are treated as separate lines.
- There is no tailing, rotation handling, or remote collection.
- Redaction is pattern-based and best-effort; it is not a substitute for
  keeping secrets out of logs at the source. Cookie attributes outside the
  standard set are redacted as cookie values. A URL that already carries
  userinfo and also has an unencoded `@` in its path is ambiguous; the
  redactor removes the credential but may keep only the final path segment.
- Out of scope for this pattern-based redactor: homoglyph and fullwidth key
  names, zero-width characters inside key names, base64-encoded config text,
  and a key name split across multiple fields. These need source-side
  hygiene or a dedicated decoder.
- Sorting is bounded by `--max-records`; for larger historical merges, sort
  externally after ingest.

## Known gaps

Check output before you share it. These cases are known:

- In `http://localhost:6379 secret@cache`, the text after the port and space is
  not treated as part of the URL, so it stays.
- An access key ID followed by `/` and its secret key hides only the ID unless
  the word `secret` comes before them.
- `--password value` is recognised; `--passwd value` is not.
- An unfamiliar `Authorization` scheme is not recognised, so the value in
  `Authorization: CustomScheme SECRET` stays.
- A social security number written without dashes is hidden only when its field
  name says what it is, such as `ssn`, `ssn_num` or `social_security`. Other
  spellings such as `userssn` or `ssn_value`, and the words in free text
  (`social security number: 123456789`), are not recognised.
- A cookie header line that ends in a bare word such as `Bearer` hides the next
  line too. If that line was `kind: Secret`, the values after it are not
  recognised as secret values.

These cases hide more than needed:

- A URL with a port inside compact JSON, followed later by an email address,
  can hide the fields between them.
- A cookie header line with other text in it is hidden as a whole.

## Repository layout

```text
support_engineer_toolkit/logs/
  model.py          canonical LogRecord and schema
  severity.py       severity vocabulary and mappings
  timezones.py      timestamp parsing and UTC normalization
  redaction.py      deterministic secret/PII redaction
  limits.py         bounded-resource ceilings
  diagnostics.py    bounded structured diagnostics
  parsers/          RFC 5424, RFC 3164, JSONL, access, detection
  pipeline.py       streaming ingest, finalization, serialization
  cli.py            ingest and demo commands
tests/              regression tests
fixtures/           documented synthetic inputs
docs/               interoperability contract and release notes
```

## License

MIT. See [`LICENSE`](https://github.com/Vision1224/support-engineer-toolkit/blob/main/LICENSE).
