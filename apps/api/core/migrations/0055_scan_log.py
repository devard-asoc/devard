"""Observe transitions from all writers, including bulk updates and older workers."""

from django.db import migrations, models

from core.scan_log_codes_v1 import COVERAGES, DIAGNOSTICS, STATUSES

SOURCES = {
    "core_scanrun": "run",
    "core_scannerjob": "job",
    "core_jobattempt": "attempt",
    "core_dastrun": "dast",
    "core_sourceimport": "import",
    "core_registryimport": "registry",
    "core_sonarsubmission": "sonar",
    "core_personalcodeqljob": "personal",
}


def literals(codes):
    # Only frozen migration constants, never runtime input.
    return ", ".join("'" + code.replace("'", "''") + "'" for code in sorted(codes))


CAPTURE = f"""
CREATE FUNCTION core_record_scan_event() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    event_kind text := TG_ARGV[0];
    event_stream text := event_kind;
    event_stream_id uuid := NEW.id;
    event_coverage text := '';
    diagnostic text := '';
    result_code integer;
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.status IS NOT DISTINCT FROM NEW.status THEN
        IF event_kind NOT IN ('run', 'job', 'dast') THEN
            RETURN NULL;
        END IF;
        IF OLD.coverage IS NOT DISTINCT FROM NEW.coverage THEN
            RETURN NULL;
        END IF;
    END IF;

    IF event_kind = 'job' THEN
        event_stream := 'run';
        event_stream_id := NEW.run_id;
    ELSIF event_kind = 'attempt' THEN
        event_stream := 'run';
        SELECT run_id INTO STRICT event_stream_id FROM core_scannerjob WHERE id = NEW.job_id;
        result_code := NEW.exit_code;
    END IF;

    -- Read only typed, bounded metadata. Never serialize a whole source row.
    IF event_kind IN ('run', 'job', 'dast') THEN
        event_coverage := NEW.coverage;
    END IF;
    IF event_kind IN ('job', 'attempt', 'dast', 'import', 'registry') THEN
        diagnostic := NEW.diagnostic_code;
    END IF;

    INSERT INTO core_scanlogevent
        (at, stream, stream_id, kind, subject_id, initial, status, coverage, diagnostic_code, exit_code)
    VALUES (
        clock_timestamp(), event_stream, event_stream_id, event_kind, NEW.id, TG_OP = 'INSERT',
        CASE WHEN NEW.status IN ({literals(STATUSES)}) THEN NEW.status ELSE 'unknown' END,
        CASE WHEN event_coverage IN ({literals(COVERAGES)}) THEN event_coverage ELSE '' END,
        CASE WHEN starts_with(diagnostic, 'codeql_uncovered:') THEN 'codeql_uncovered'
             WHEN diagnostic IN ({literals(DIAGNOSTICS)}) THEN diagnostic ELSE '' END,
        result_code
    );
    RETURN NULL;
END
$$;

CREATE FUNCTION core_protect_scan_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'Scan log entries are append-only' USING ERRCODE = '23514';
END
$$;
CREATE TRIGGER protect_scan_event BEFORE UPDATE OR DELETE ON core_scanlogevent
    FOR EACH ROW EXECUTE FUNCTION core_protect_scan_event();
"""


def trigger(table, kind):
    # DAST cancellation writes status='cancelled' and coverage='partial' in one update.
    fields = "status, coverage" if kind in {"run", "job", "dast"} else "status"
    return f"""
        CREATE TRIGGER record_scan_event AFTER INSERT OR UPDATE OF {fields} ON {table}
        FOR EACH ROW EXECUTE FUNCTION core_record_scan_event('{kind}');
    """


class Migration(migrations.Migration):
    dependencies = [("core", "0054_repositoryconnection_language_percentages")]

    operations = [
        migrations.CreateModel(
            name="ScanLogEvent",
            fields=[
                ("id", models.BigAutoField(primary_key=True, serialize=False)),
                ("at", models.DateTimeField()),
                ("stream", models.CharField(max_length=16)),
                ("stream_id", models.UUIDField()),
                ("kind", models.CharField(max_length=16)),
                ("subject_id", models.UUIDField()),
                ("initial", models.BooleanField(default=False)),
                ("status", models.CharField(max_length=20)),
                ("coverage", models.CharField(blank=True, default="", max_length=20)),
                ("diagnostic_code", models.CharField(blank=True, default="", max_length=100)),
                ("exit_code", models.IntegerField(null=True)),
            ],
            options={
                "indexes": [
                    models.Index(fields=["stream", "stream_id", "id"], name="scan_log_order")
                ],
            },
        ),
        migrations.RunSQL(
            sql=[CAPTURE, *(trigger(table, kind) for table, kind in SOURCES.items())],
            reverse_sql=[
                *(f"DROP TRIGGER record_scan_event ON {table};" for table in SOURCES),
                "DROP FUNCTION core_record_scan_event();",
                "DROP TRIGGER protect_scan_event ON core_scanlogevent;",
                "DROP FUNCTION core_protect_scan_event();",
            ],
        ),
    ]
