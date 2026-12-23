# Support Engineer Toolkit

Interoperable log ingestion for support engineering. The toolkit turns
RFC 5424 syslog, RFC 3164 syslog, JSON Lines, and Apache/NGINX access logs
into one deterministic, redacted JSON Lines stream.

This repository currently ships the `logs` capability (assignment OH15).
It has no runtime dependencies beyond Python 3.11+.

## Quick start

```bash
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
python -m pip install -e .
set-logs demo
```

## What it guarantees

- **One schema for every format.** Each accepted line becomes a canonical
  `set.log/v1` record with a UTC timestamp, normalized severity, provenance,
  message, and preserved format-specific fields.
- **Timezone normalization.** Aware timestamps are converted to UTC. Naive
  timestamps use an explicit `--default-tz`; the local machine clock is never
  consulted. Output is fixed-width RFC 3339 with microseconds.
- **Malformed input is isolated.** A bad line produces one structured
  diagnostic and never stops the stream. Diagnostics are bounded, redacted,
  and never contain the raw line.
- **Redaction is always on.** Credentials, tokens, private keys, email
  addresses, SSNs, and Luhn-valid payment-card numbers are replaced before
  truncation and serialization. Redaction is idempotent.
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
| `jsonl` | `jsonl` | ISO 8601 strings, epoch seconds/milliseconds/microseconds/nanoseconds, and naive strings interpreted in `--default-tz`. |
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
- Naive inputs use `--default-tz` (default `UTC`) with `fold=0` during a DST
  fall-back overlap. This choice is deterministic and documented rather than
  dependent on the host.
- RFC 3164 has no year. `--assume-year` is required; without it those records
  produce a `missing_year` diagnostic.
- Epoch thresholds: `< 1e11` seconds, `< 1e14` milliseconds, `< 1e17`
  microseconds, otherwise nanoseconds.
- Output format is always `YYYY-MM-DDTHH:MM:SS.ffffffZ`.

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
| `unparseable` | The line matched the format but was structurally invalid. |
| `unparseable_json` | The line was not a JSON object. |
| `record_limit_reached` | `--max-records` stopped ingestion. |
| `fields_truncated` | `--max-fields` dropped extra fields. |
| `diagnostics_truncated` | The diagnostic ceiling was reached. |

Use `--strict` to exit with status `2` when any record is malformed. Without
`--strict`, malformed records are reported but the exit status is `0`.

## Redaction

Redaction runs before truncation and serialization. Placeholders are stable:

| Placeholder | Examples |
| --- | --- |
| `[REDACTED:secret]` | `password=...`, `token=...`, nested `api_key` fields |
| `[REDACTED:aws_access_key_id]` | `AKIA...` |
| `[REDACTED:github_token]` | `ghp_...`, `github_pat_...` |
| `[REDACTED:slack_token]` | `xoxb-...` |
| `[REDACTED:google_api_key]` | `AIza...` |
| `[REDACTED:jwt]` | three-part JWTs |
| `[REDACTED:bearer_token]` | `Bearer ...` |
| `[REDACTED:credentials]` | `https://user:pass@host` |
| `[REDACTED:query_secret]` | `?token=...` |
| `[REDACTED:email]` | email addresses |
| `[REDACTED:ssn]` | `123-45-6789` |
| `[REDACTED:payment_card]` | Luhn-valid 13-19 digit numbers |
| `[REDACTED:private_key]` | PEM private-key blocks |

Redaction is best-effort defense in depth, not a guarantee that every possible
secret shape is recognized. Diagnostics are redacted too and never include the
raw input line.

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

All fixtures are synthetic and documented in [`fixtures/README.md`](fixtures/README.md).
They contain no production or customer data. IP addresses use RFC 5737
documentation ranges; domains use `example.com`; credentials are intentionally
fake and non-functional.

## Tests

```bash
python -m pytest
```

The suite covers parser format handling, timezone normalization, malformed
records, cross-format interoperability, redaction, resource limits, CLI
behavior, and byte-level determinism. See
[`docs/acceptance-evidence.md`](docs/acceptance-evidence.md) for the recorded
EES evidence.

## Limitations

- Input is UTF-8 only; UTF-16/UTF-32 and binary logs are out of scope.
- JSON Lines is supported, not a single top-level JSON array.
- RFC 3164 requires an explicit year and timezone; there is no rollover
  heuristic.
- Access logs have no application message; the request line is used as
  `message` and the structured HTTP fields are preserved.
- Multiline stack traces are treated as separate lines.
- There is no tailing, rotation handling, or remote collection.
- Redaction is pattern-based and best-effort; it is not a substitute for
  keeping secrets out of logs at the source.
- Sorting is bounded by `--max-records`; for larger historical merges, sort
  externally after ingest.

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
tests/              197 regression tests
fixtures/           documented synthetic inputs
docs/               interoperability contract and acceptance evidence
```

## License

MIT. See [`LICENSE`](LICENSE).
