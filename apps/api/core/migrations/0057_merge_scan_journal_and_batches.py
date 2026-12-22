"""Join the two published migration histories without renaming either 0055."""

from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [
        ("core", "0055_scan_log"),
        ("core", "0056_organization_static_batches"),
    ]
    operations = []
