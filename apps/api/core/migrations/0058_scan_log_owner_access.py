"""Retain the bounded owner-access diagnostic for new GitLab import events."""

from importlib import import_module

from django.db import migrations

from core.scan_log_codes_v2 import DIAGNOSTICS

v1 = import_module("core.migrations.0055_scan_log")

# Reuse only the recording function from the frozen migration. Keep the original
# triggers, append-only protection and all recorded events intact in both directions.
record, separator, _ = v1.CAPTURE.partition("CREATE FUNCTION core_protect_scan_event")
old_codes = v1.literals(v1.DIAGNOSTICS)
if not separator or record.count(old_codes) != 1:
    raise ValueError("Unexpected 0055 scan journal function")
previous = record.replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1)
updated = previous.replace(old_codes, v1.literals(DIAGNOSTICS))


class Migration(migrations.Migration):
    dependencies = [("core", "0057_merge_scan_journal_and_batches")]
    operations = [migrations.RunSQL(updated, reverse_sql=previous)]
