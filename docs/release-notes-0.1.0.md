# set-logs 0.1.0

`set-logs` turns mixed server logs into one redacted, predictable JSON Lines
stream, so a support engineer can sort, search and share them.

- Reads two syslog formats, JSON Lines and web access logs.
- Removes common secrets, email addresses, US social security numbers and card
  numbers before anything is written. Names, phone numbers and IP addresses
  are kept.
- Gives the same output for the same input.
- Needs Python 3.11 or newer and no other packages, except `tzdata` for named
  timezones on Windows.

Redaction is best effort. Read "Known gaps" in the README and check output
before sharing it.
