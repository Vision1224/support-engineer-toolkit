# Synthetic fixtures

These fixtures are synthetic inputs created for assignment OH15. They contain
no production, customer, or personal data.

Safety markers used throughout:

- IP addresses are from the RFC 5737 documentation ranges (`192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24`).
- Hostnames and domains are `example.com` or invented (`api-01`, `web-01`).
- Credentials and tokens are intentionally fake, non-functional strings.
  `AKIAIOSFODNN7EXAMPLE` is the canonical AWS documentation example; the
  GitHub, Slack, JWT, and card values are invented.
- Timestamps are fixed so expected output is reproducible.

Run RFC 3164 fixtures with `--assume-year 2024 --default-tz UTC`, because the
format carries neither a year nor an offset.

## Files

| File | Format | Accepted records | Malformed | Purpose |
| --- | --- | ---: | ---: | --- |
| `syslog_rfc5424.log` | RFC 5424 | 3 | 0 | Structured data, escaped quotes, and nil header fields. |
| `syslog_rfc3164.log` | RFC 3164 | 3 | 0 with `--assume-year` | Tag/PID, IP hostname, and a message with no tag. Without a year, all three produce `missing_year`. |
| `app.jsonl` | JSON Lines | 4 | 0 | ISO `Z`, numeric offset, epoch milliseconds, nested ECS keys, and aliases. |
| `access_combined.log` | Access combined | 3 | 0 | 502, 200, and 301 responses; `-` bytes; quoted user agent. |
| `access_common.log` | Access common | 2 | 0 | 200 and 404 responses; authenticated user. |
| `mixed.log` | Mixed | 9 | 4 | End-to-end auto-detection across all formats plus malformed and secret-bearing lines. |
| `malformed.log` | Mixed | 0 | 7 | One example of each common rejection code. |
| `secrets.log` | Mixed | 2 | 0 | Redaction coverage for every supported placeholder. |
| `interop/*.log` | Mixed | 1 each | 0 | Same logical event in RFC 5424, RFC 3164, and JSON Lines; plus combined/common access logs. |

## `malformed.log` expectations

| Line | Input shape | Diagnostic code |
| ---: | --- | --- |
| 1 | Free text | `unknown_format` |
| 2 | RFC 5424 with PRI 999 | `invalid_priority` |
| 3 | JSON with `"not-a-time"` | `invalid_timestamp` |
| 4 | RFC 5424 with an unclosed structured-data element | `unparseable` |
| 5 | Truncated JSON object | `unparseable_json` |
| 6 | RFC 5424 with a nil timestamp | `missing_timestamp` |
| 7 | Access log with an invalid date | `invalid_timestamp` |

## `mixed.log` expectations

With `--assume-year 2024 --default-tz UTC --sort`:

- 9 accepted records: 2 RFC 5424, 2 RFC 3164, 3 JSON Lines, 1 combined access,
  1 common access.
- 4 malformed lines: `unknown_format`, `invalid_priority`,
  `invalid_timestamp`, `unparseable_json`.
- Every secret probe is absent from the output; see
  `python -m support_engineer_toolkit.logs demo`.

## Interoperability expectations

These three files describe the same event and must produce the same
`LogRecord.identity()` projection:

- `interop/event.rfc5424.log`
- `interop/event.rfc3164.log`
- `interop/event.jsonl.log`

`interop/access.combined.log` and `interop/access.common.log` likewise produce
the same projection for the same HTTP request.

## Reproduction

```bash
python -m support_engineer_toolkit.logs demo
python -m support_engineer_toolkit.logs ingest fixtures/mixed.log \
  --assume-year 2024 --default-tz UTC --sort
python -m support_engineer_toolkit.logs ingest fixtures/malformed.log --strict
python -m support_engineer_toolkit.logs ingest fixtures/secrets.log
```
