# Log interoperability contract

This document defines the behavior that lets one support workflow consume
RFC 5424, RFC 3164, JSON Lines, and access logs without format-specific
branches.

## 1. Canonical schema

Every accepted line becomes one `set.log/v1` object.

| Field | Type | Meaning |
| --- | --- | --- |
| `schema` | string | Always `set.log/v1`. |
| `sequence` | integer | Accepted-record index in output order. |
| `timestamp` | string | Fixed-width UTC RFC 3339: `YYYY-MM-DDTHH:MM:SS.ffffffZ`. |
| `severity` | string | One of `emergency`, `alert`, `critical`, `error`, `warning`, `notice`, `info`, `debug`, `unknown`. |
| `severity_code` | integer or null | Syslog numeric code 0-7, or null for `unknown`. |
| `source_format` | string | `syslog-rfc5424`, `syslog-rfc3164`, `jsonl`, `access-combined`, or `access-common`. |
| `host` | string or null | Emitting host, when the format provides one. |
| `app` | string or null | Application, service, logger, or syslog tag. |
| `pid` | integer or null | Process identifier, when numeric. |
| `message_id` | string or null | Syslog MSGID or JSON event/message identifier. |
| `message` | string | Human-readable message after redaction and truncation. |
| `fields` | object | Format-specific detail that survived normalization. |

`fields` is a read-only mapping on `LogRecord`; serialization copies it.

## 2. Format detection

`--format auto` tests each line in this order:

1. RFC 5424: `<PRI>VERSION ...`, version is a leading integer.
2. RFC 3164: `<PRI>Mon dd HH:MM:SS ...`.
3. JSON Lines: the first non-space character is `{`.
4. Access log: `host ident user [timestamp] "request" status bytes ...`.

RFC 5424 is tested first because it shares the `<PRI>` prefix with RFC 3164.
`--format syslog` restricts detection to the two syslog formats. An explicit
format disables detection; a line that does not match becomes a diagnostic.

## 3. Format mappings

### RFC 5424

| Source | Canonical |
| --- | --- |
| PRI % 8 | `severity` |
| PRI // 8 | `fields.facility` |
| VERSION | `fields.version` (must be 1) |
| TIMESTAMP | `timestamp` (nil is rejected) |
| HOSTNAME | `host` (`-` becomes null) |
| APP-NAME | `app` |
| PROCID | `pid` when numeric, otherwise `fields.procid` |
| MSGID | `message_id` |
| STRUCTURED-DATA | `fields.structured_data` |
| MSG | `message` |

Structured-data escapes `\"`, `\\`, and `\]` are decoded. Multiple SD elements
are supported.

### RFC 3164

| Source | Canonical |
| --- | --- |
| PRI % 8 | `severity` |
| PRI // 8 | `fields.facility` |
| `Mon dd HH:MM:SS` | `timestamp`, using `--assume-year` and `--default-tz` |
| HOSTNAME | `host` |
| `TAG[PID]:` | `app` and `pid` |
| Remainder | `message` |

Month names are mapped explicitly, so the output does not depend on the host
locale. A missing year is `missing_year`, not an inferred value.

### JSON Lines

| Alias paths | Canonical |
| --- | --- |
| `timestamp`, `@timestamp`, `time`, `ts`, `datetime`, `date` | `timestamp` |
| `severity`, `level`, `log.level`, `loglevel`, `levelname`, `level_name`, `severity_text` | `severity` |
| `message`, `msg`, `event.original`, `text` | `message` |
| `host`, `hostname`, `host.name`, `server`, `host_name` | `host` |
| `app`, `application`, `service`, `service.name`, `logger`, `logger_name`, `service_name` | `app` |
| `pid`, `process.pid`, `proc_id`, `process_id` | `pid` |
| `message_id`, `msgid`, `event.id`, `event_id` | `message_id` |
| Every other key | `fields` |

Both nested objects (`{"log": {"level": "warn"}}`) and literal dotted keys
(`{"log.level": "warn"}`) resolve. A literal key wins if both exist. A
non-object top-level JSON value is rejected.

### Access logs

| Source | Canonical |
| --- | --- |
| Remote address | `fields.remote_addr` |
| Ident / remote user | `fields.ident`, `fields.remote_user` |
| `[dd/Mon/yyyy:HH:MM:SS +HHMM]` | `timestamp` |
| Request line | `message`, plus `fields.http_method`, `fields.path`, `fields.protocol` |
| Status | `severity` from status class and `fields.http_status` |
| Bytes | `fields.bytes` when numeric |
| Referer / user agent | `fields.referer`, `fields.user_agent` (combined only) |

Access logs have no emitting host, so `host` is null. The request line is the
message.

## 4. Severity mapping

Syslog severity is `PRI % 8`:

| Code | Name |
| ---: | --- |
| 0 | `emergency` |
| 1 | `alert` |
| 2 | `critical` |
| 3 | `error` |
| 4 | `warning` |
| 5 | `notice` |
| 6 | `info` |
| 7 | `debug` |

Text aliases: `emerg`/`panic` -> `emergency`; `crit`/`fatal`/`severe` ->
`critical`; `err` -> `error`; `warn` -> `warning`; `trace`/`verbose` ->
`debug`. Unrecognized levels become `unknown` without rejecting the record.

HTTP status classes: 1xx `debug`, 2xx `info`, 3xx `notice`, 4xx `warning`,
5xx `error`, anything else `unknown`.

## 5. Timestamp normalization

Accepted inputs:

- ISO 8601 with `Z`, `+HH`, `+HHMM`, or `+HH:MM`.
- A comma decimal separator (`2024-05-01 12:34:56,789`).
- Trailing `UTC` or `GMT`.
- A trailing IANA zone (`2024-05-01T12:34:56 America/New_York`).
- Epoch numbers or 10-19 digit epoch strings. Thresholds: `< 1e11` seconds,
  `< 1e14` milliseconds, `< 1e17` microseconds, otherwise nanoseconds.
- RFC 3164 `Mon dd HH:MM:SS` with `--assume-year`.
- Access-log `dd/Mon/yyyy:HH:MM:SS +HHMM`.

Naive values are attached to `--default-tz`. A wall time that does not exist
because of a DST spring-forward gap is rejected with
`nonexistent_local_time`; no shifted timestamp is invented. A wall time that
occurs twice during a fall-back overlap is rejected with `ambiguous_local_time`
unless `--ambiguous-time earliest` or `--ambiguous-time latest` selects the
first or second occurrence. `--ambiguous-time reject` is the default. An aware
value with an explicit offset or `fold` is already a concrete instant and is
never re-interpreted. Output is always UTC with exactly six fractional digits.

## 6. Malformed-record handling

A rejected line produces one diagnostic and does not affect other lines.
Diagnostics are JSON objects with `schema`, `code`, `detail`, `line`, and
`source`. `detail` is redacted, truncated, and never includes the raw line.

The complete code set is listed in the [README](../README.md#malformed-record-handling).
Exit status is `0` for a completed ingest even when records were rejected,
`2` when `--strict` is set and any record was malformed, and `1` for an
operational or configuration error.

## 7. Redaction

Redaction runs in this order: private keys, provider tokens, JWTs, bearer
tokens, `Authorization`/`Proxy-Authorization` schemes, cookie headers, command
passwords (`mysql`, `sshpass`, `docker`/`podman`/`helm login`), `curl -u`,
generic `--password`, URL userinfo, environment assignments, key/value
secrets, query secrets, email addresses, SSNs, then Luhn-valid card numbers.
Nested mapping keys containing `password`, `passwd`, `pwd`, `secret`, `token`,
`apikey`, `accessKey`, `accountKey`, `private_key`, or `private_key_id` in any
case style are replaced wholesale, except descriptor names ending in `_count`,
`_type`, `_name`, and similar. Unquoted values stop at the next `key=`
assignment, `&`, or `;`, and status words such as `closed`, `expired`, and
`none` stay readable.

Recognised forms:

| Placeholder | Forms |
| --- | --- |
| `[REDACTED:authorization]` | `Authorization: Basic ...`, `Proxy-Authorization: Digest ...`, `Authorization: Token ...`, standalone `Basic ...` values that decode to `user:password` |
| `[REDACTED:bearer_token]` | `Bearer ...` |
| `[REDACTED:command_password]` | `mysql -p...`, `sshpass -p...`, `docker`/`podman`/`helm registry login`, `az login`, `psexec`, `htpasswd -b`, `net use`, `ConvertTo-SecureString ... -AsPlainText`, `openssl -passout/-passin pass:...`, `echo ... \| docker login --password-stdin`, `--password value`, `curl -u user:...`, `curl --user=user:...`, access-log `remote_user` `user:password` |
| `[REDACTED:cookie]` | values in `Cookie:` and `Set-Cookie:` headers; cookie names and attributes such as `Path`, `Domain`, `Expires`, `Max-Age`, `HttpOnly`, `Secure`, and `SameSite` are kept |
| `[REDACTED:query_secret]` | `?token=`, `?password=`, `?pass=`, `?secret=`, `?api_key=`, `?code=`, `?key=`, `?sig=`, `?signature=`, `?session=`, `?sid=`, `?auth=`, bracketed keys such as `?user[password]=`, `X-Amz-*`, `X-Goog-*`, percent-encoded `password%3D...`; `code` values are redacted unless they are short numeric status codes, and `key` only when the value looks secret-like |
| `[REDACTED:stripe_key]` | `sk_live_...`, `sk_test_...` |
| `[REDACTED:openai_key]` | `sk-proj-...`, `sk-...` |
| `[REDACTED:slack_webhook]` | `https://hooks.slack.com/services/...`, `.../workflows/...` |
| `[REDACTED:credentials]` | URL userinfo for any scheme, including an empty user and passwords containing `/` or `@` |
| `[REDACTED:secret]` | `password=`, `pass=`, `token=`, `export DB_PASSWORD=`, `PGPASSWORD=... psql`, `GITHUB_TOKEN=`, `--from-literal=KEY=`, `kind: Secret` data/stringData values, sensitive nested keys, JSON text such as `{"db_password": "..."}`, YAML `secretKey:`, block scalars, and next-line scalar values, Azure `AccountKey=...`, ADO.NET `Password=...` |
| `[REDACTED:aws_secret_access_key]` | a 40-or-more-character AWS secret after the word `secret` with no `=` |
| `[REDACTED:private_key]` | PEM private-key blocks, including truncated headers with no END line and PGP `PRIVATE KEY BLOCK` |

The transformation is idempotent: `redact(redact(x)) == redact(x)`. This is
tested for every rule. Patterns are linear-time; 1 MiB adversarial lines are
covered with a one-second bound. Redaction is pattern based: it recognises the forms
above and can miss other shapes. Homoglyph or fullwidth key names, zero-width
characters inside key names, base64-encoded config text, and key names split
across fields are out of scope. Redaction reduces accidental disclosure but
does not replace source-side hygiene.

## 8. Bounded resources

| Ceiling | Default | Enforcement |
| --- | ---: | --- |
| Line content | 1,048,576 bytes | `readline(limit + 2)`; overlong lines are drained in 64 KiB chunks. |
| Records | 1,000,000 | Stop before parsing the next line; emit `record_limit_reached`. |
| Diagnostics | 1,000 | Retain the first N; count the rest. |
| Message | 65,536 chars | Redact, then truncate with a stable marker. |
| Field value/key | 16,384 chars | Recursive truncation, depth-limited. |
| Fields | 128 | Keep the first N; emit `fields_truncated`. |

The CLI writes records as they are produced. `--sort` buffers at most
`--max-records` records.

## 9. Determinism

- `json.dumps(..., sort_keys=True, ensure_ascii=False, allow_nan=False)`.
- One record per line, UTF-8, `\n` terminator.
- Fixed timestamp precision.
- Stable input sequence; sorting is stable by `(timestamp, sequence)`.
- Non-finite numbers become deterministic strings.
- No locale lookup, wall clock, random value, or filesystem-order dependency.

The `demo` command runs ingest twice and publishes the SHA-256 of both runs.

## 10. Interoperability proof

`LogRecord.identity()` is the projection used by the regression suite:

```text
timestamp, severity, host, app, pid, message
```

`tests/test_interop.py` asserts that the same logical event in RFC 5424,
RFC 3164, and JSON Lines produces identical projections, and that combined and
common access logs do the same. The fixtures are in `fixtures/interop/`.

## 11. Extending

A new parser implements:

```python
class MyParser:
    name = "my-format"
    source_format = "my-format"

    def parse(self, line: str, context: ParseContext) -> LogRecord:
        ...
```

Raise `ParseError(code, detail)` for rejected input. Register the parser in
`support_engineer_toolkit/logs/parsers/__init__.py` and add detection rules
there. The pipeline applies redaction, truncation, sequencing, diagnostics,
and serialization centrally, so a parser must not duplicate those concerns.
