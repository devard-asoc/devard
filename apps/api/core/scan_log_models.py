"""Minimal, ordered lifecycle events written by PostgreSQL in the source transaction."""

from django.db import models

from .scan_log_codes_v1 import COVERAGES, STATUSES
from .scan_log_codes_v3 import DIAGNOSTICS


def safe_status(value: object) -> str:
    return value if isinstance(value, str) and value in STATUSES else "unknown"


def safe_coverage(value: object) -> str:
    return value if isinstance(value, str) and value in COVERAGES else ""


def safe_diagnostic(value: object) -> str:
    if isinstance(value, str) and value.startswith("codeql_uncovered:"):
        return "codeql_uncovered"
    return value if isinstance(value, str) and value in DIAGNOSTICS else ""


class ScanLogEvent(models.Model):
    # IDs order observations, including repeated states after retries. A rollback
    # may leave gaps. Resolve access against the original resource, never this ID.
    id = models.BigAutoField(primary_key=True)
    at = models.DateTimeField()
    stream = models.CharField(max_length=16)
    stream_id = models.UUIDField()
    kind = models.CharField(max_length=16)
    subject_id = models.UUIDField()
    initial = models.BooleanField(default=False)
    status = models.CharField(max_length=20)
    coverage = models.CharField(max_length=20, blank=True, default="")
    diagnostic_code = models.CharField(max_length=100, blank=True, default="")
    exit_code = models.IntegerField(null=True)

    class Meta:
        indexes = [models.Index(fields=["stream", "stream_id", "id"], name="scan_log_order")]
