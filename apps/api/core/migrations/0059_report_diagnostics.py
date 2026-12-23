"""Expand the journal vocabulary without rewriting existing history."""

from importlib import import_module

from django.db import migrations

from core.scan_log_codes_v3 import DIAGNOSTICS

v2 = import_module("core.migrations.0058_scan_log_owner_access")
previous = v2.updated
old_codes = v2.v1.literals(v2.DIAGNOSTICS)
if previous.count(old_codes) != 1:
    raise ValueError("Unexpected 0058 scan journal function")
updated = previous.replace(old_codes, v2.v1.literals(DIAGNOSTICS))


class Migration(migrations.Migration):
    dependencies = [("core", "0058_scan_log_owner_access")]
    operations = [migrations.RunSQL(updated, reverse_sql=previous)]
