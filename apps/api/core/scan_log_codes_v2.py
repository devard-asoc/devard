"""Frozen diagnostics for the combined scan journal and organization queue."""

from .scan_log_codes_v1 import DIAGNOSTICS as V1_DIAGNOSTICS

DIAGNOSTICS = V1_DIAGNOSTICS | {"owner_access_revoked"}
