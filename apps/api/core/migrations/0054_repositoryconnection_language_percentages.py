from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("core", "0053_project_folders")]

    operations = [
        migrations.AddField(
            model_name="repositoryconnection",
            name="repository_empty",
            field=models.BooleanField(null=True),
        ),
        migrations.AddField(
            model_name="repositoryconnection",
            name="language_percentages",
            field=models.JSONField(blank=True, db_default={}, default=dict),
        ),
        migrations.AddField(
            model_name="sourcesnapshot",
            name="language_percentages",
            field=models.JSONField(blank=True, db_default={}, default=dict),
        ),
    ]
