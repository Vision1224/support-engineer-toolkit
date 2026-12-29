# Changelog

## 0.1.0 (not yet released)

First version of `set-logs`.

### Added

- `ingest`: reads RFC 5424 syslog, RFC 3164 syslog, JSON Lines and
  Apache/NGINX access logs into one JSON Lines schema.
- Redaction of credentials, tokens, private keys, email addresses, SSNs and
  payment card numbers. It is pattern based; see "Known gaps" in the README.
- Timezone normalization to UTC, with diagnostics for times that do not exist
  or occur twice.
- Limits on line length, record count, field size and diagnostics.
- `demo`: a self-check over synthetic fixtures.
