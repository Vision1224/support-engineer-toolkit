# set-logs 0.1.0

`set-logs` turns mixed server logs into one redacted, predictable JSON Lines
stream, so a support engineer can sort, search and share them.

- Reads two syslog formats, JSON Lines and web access logs.
- Removes common secrets and personal data before anything is written.
- Gives the same output for the same input.
- Needs Python 3.11 or newer and nothing else at run time.

Redaction is best effort. Read "Known gaps" in the README and check output
before sharing it.
