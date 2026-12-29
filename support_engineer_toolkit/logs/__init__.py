"""Interoperable log ingestion.

Public entry points::

    from support_engineer_toolkit.logs import ingest_paths, LogRecord

Every record is normalized to UTC, redacted, bounded, and serialized with a
stable key order so identical input always produces identical bytes.
"""

from .limits import Limits
from .model import SCHEMA_ID, LogRecord
from .pipeline import (
    IngestOptions,
    IngestResult,
    IngestStats,
    ingest_paths,
    iter_records,
    open_ingest,
    record_json,
    write_jsonl,
)
from .redaction import Redactor

__all__ = [
    "SCHEMA_ID",
    "IngestOptions",
    "IngestResult",
    "IngestStats",
    "Limits",
    "LogRecord",
    "Redactor",
    "ingest_paths",
    "iter_records",
    "open_ingest",
    "record_json",
    "write_jsonl",
]
