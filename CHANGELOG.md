# Changelog

## 0.1.1 - not yet released

### Added

- Package metadata for PyPI (project links, keywords, classifiers). This version has not
  been published there.
- `ingest` reports a `no_records` diagnostic for each input that gave no records, so an
  empty or blank file is named instead of passing in silence. Exit status is
  unchanged.

### Fixed

- `set-logs demo` now works after `pip install .`. Before, it stopped with "fixture not
  found" because the sample file was not part of the installed package.
- A gzip file read through a named pipe was lost: the run reported no records and exited 0.
  Gzip on standard input is now decompressed too.
- A truncated or damaged gzip input fails with exit 1 and names the file, instead of a
  traceback or "cannot write output: None". Records already written stay in the output.
- RFC 5424 syslog lines whose version has a leading zero, such as `001`, are no
  longer read as version 1.
- SendGrid keys, Hugging Face tokens, `net use` passwords and XML
  `key`/`value` secrets are now redacted. With a drive letter, `net use` used to
  hide the share path and leave the password.

### Changed

- The speed tests measure more steadily on busy machines. Their limits and cases are
  unchanged.
- The source distribution no longer carries an incomplete copy of the tests.

## 0.1.0 - 2026-12-28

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
