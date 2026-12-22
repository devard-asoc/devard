"""Run the operator's private CodeQL bundle with pinned toolchains in an isolated container."""

import hashlib
import json
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path

from . import policies
from .languages import TOOLS, include_source, languages_for, uncovered_languages

IMAGE = "python@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df"
BUNDLE_SHA = "6f6d9d761cb558f0506acee422ea8f7e38e83d8c1010ad6e676e3bcd56471cca"
# Both Linux executors have a 4 GiB cgroup. Reserve 1 GiB outside the CLI
# budget for the launcher, extractors and container overhead.
ANALYZE = """
set -eu
cli_ram=3072
mkdir bundle source
tar -xzf bundle.tar.gz -C bundle
tar -xf source.tar -C source
export JAVA_HOME=/tmp/bundle/codeql/java/tools/linux-arm64/jdk-extractor-java
export PATH="$JAVA_HOME/bin:$PATH"
if test -f kotlin.tool; then
    python -I -c 'import zipfile; zipfile.ZipFile("kotlin.tool").extractall("/tmp")'
    chmod +x /tmp/kotlinc/bin/*
fi
export PATH="/tmp/rust-sdk/bin:/tmp/node/bin:/tmp/go/bin:/tmp/dotnet:$PATH"
export CARGO_HOME=/tmp/cargo CARGO_NET_OFFLINE=true
export CODEQL_EXTRACTOR_RUST_OPTION_EXTRACT_DEPENDENCIES_AS_SOURCE=true
export CODEQL_EXTRACTOR_GO_BUILD_TRACING=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0
export CODEQL_EXTRACTOR_GO_OPTION_EXTRACT_TESTS=true CODEQL_EXTRACTOR_GO_OPTION_EXTRACT_VENDOR_DIRS=true
export GOPATH=/tmp/go-workspace
export DOTNET_ROOT=/tmp/dotnet DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 DOTNET_CLI_TELEMETRY_OPTOUT=1
analyze_language() {
    language="$1"
    suite="$language-$CODEQL_SUITE.qls"
    set -- "codeql/$language-queries:codeql-suites/$suite"
    for policy in $DEVARD_POLICIES; do
        case "$policy" in
            "$language="*)
                set -- "$@" "/tmp/devard-policies/$language" "--sarif-run-property=devardPolicySha256=${policy#*=}" ;;
        esac
    done
    bundle/codeql/codeql database analyze /tmp/db "$@" --format=sarif-latest --sarif-category="$language" --output="/tmp/$language.sarif" --threads=2 --ram="$cli_ram"
}
for language do
    case "$language" in
        javascript)
            mkdir -p node/bin
            python -I -c 'import tarfile,shutil; a=tarfile.open("javascript.tool"); shutil.copyfileobj(a.extractfile("node-v22.23.3-linux-arm64/bin/node"),open("node/bin/node","wb"))'
            chmod 755 node/bin/node ;;
        go) tar -xzf go.tool ;;
        rust)
            python -I -c 'import tarfile; tarfile.open("rust.tool").extractall(filter="data")'
            ./rust-1.100.0-aarch64-unknown-linux-gnu/install.sh --prefix=/tmp/rust-sdk --components=rustc,cargo,rust-std-aarch64-unknown-linux-gnu --disable-ldconfig >/tmp/rust-install.log 2>&1 ;;
        csharp) mkdir dotnet; tar -xzf csharp.tool -C dotnet ;;
    esac
    mode=--build-mode=none
    if [ "$language" = go ]; then mode=; fi
    mkdir "/tmp/.devard-database-$language" 2>/dev/null || :
    if python -I build.py --configured "$language"; then
        bundle/codeql/codeql database create /tmp/db --language="$language" --build-mode=manual --command="python -I /tmp/build.py $language" --source-root=/tmp/source --threads=2 --ram="$cli_ram"
    else
        bundle/codeql/codeql database create /tmp/db --language="$language" $mode --source-root=/tmp/source --threads=2 --ram="$cli_ram"
    fi
    mkdir "/tmp/.devard-queries-$language" 2>/dev/null || :
    analyze_language "$language"
    rm -rf /tmp/db
done
mkdir /tmp/.devard-merge 2>/dev/null || :
python -I - "$@" <<'MERGE'
import json, pathlib, sys
runs = []
files = [pathlib.Path("/tmp", lang + ".sarif") for lang in sys.argv[1:]]
if sum(f.stat().st_size for f in files) > 20 * 1024 * 1024:
    raise ValueError("Combined SARIF exceeds limit")
for f in files:
    report = json.loads(f.read_bytes())
    run, = report["runs"]
    runs.append(run)
pathlib.Path("/tmp/result.sarif").write_text(json.dumps({"version":"2.1.0","runs":runs}, separators=(",",":")))
MERGE
"""

BUILD = '''
import json, pathlib, subprocess, sys
root=pathlib.Path('/tmp/source')
commands=json.loads(pathlib.Path('/tmp/build.json').read_text()).get('commands',{})
lang=sys.argv[-1]
kotlin=lang=='java' and any(root.rglob('*.kt'))
if '--configured' in sys.argv:
    sys.exit(0 if lang in commands or kotlin else 1)
if lang in commands:
    command=commands[lang]
    cwd=(root/command['cwd']).resolve()
    if not cwd.is_relative_to(root): raise ValueError('Invalid build cwd')
    subprocess.run(command['argv'],cwd=cwd,check=True)
elif kotlin:
    files=sorted(str(p) for p in root.rglob('*') if p.suffix in ('.kt','.java'))
    subprocess.run(['/tmp/kotlinc/bin/kotlinc',*files,'-d','/tmp/asoc-jvm-classes'],cwd=root,check=True)
    java=[p for p in files if p.endswith('.java')]
    if java:
        subprocess.run(['javac','-proc:none','-cp','/tmp/asoc-jvm-classes:/tmp/kotlinc/lib/kotlin-stdlib.jar','-d','/tmp/asoc-jvm-classes',*java],cwd=root,check=True)
else: raise ValueError('Build command missing')
'''


def stage(snapshot, dest, languages=None, *, full=False):
    from core.archive import safe_path
    from core.storage import MAX_SOURCE, seekable
    if languages is None:
        languages = languages_for(snapshot.manifest)
    allowed = {
        row["path"]: row for row in snapshot.manifest if full or include_source(row["path"], languages)
    }
    if not languages:
        raise ValueError("В снимке нет поддерживаемых CodeQL исходников")
    with seekable(snapshot.object_key, MAX_SOURCE) as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != snapshot.archive_sha256:
            raise ValueError("Контрольная сумма снимка изменилась")
        stream.seek(0)
        with zipfile.ZipFile(stream) as source, tarfile.open(dest, "w") as archive:
            for entry in source.infolist():
                path = safe_path(entry.filename)
                row = allowed.pop(path, None)
                if row is None:
                    continue
                if entry.file_size != row["bytes"]:
                    raise ValueError("Размер исходника изменился")
                info = tarfile.TarInfo(path)
                info.size = entry.file_size
                info.mode = 0o444
                with source.open(entry) as data:
                    archive.addfile(info, data)
    if allowed:
        raise ValueError("Неполный снимок")


def scan_linux(job, bundle, context):
    from core.storage import MAX_REPORT
    with bundle.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != BUNDLE_SHA:
            raise ValueError("Контрольная сумма CodeQL bundle не совпала")
    docker = ["docker", "--context", context]
    with tempfile.TemporaryDirectory(prefix="personal-codeql-") as tmp:
        source = Path(tmp) / "source.tar"
        profile = getattr(job, "profile", {})
        legacy = profile.get("parser_version") == "codeql-sarif-v1"
        suite = "security-and-quality"
        if legacy:
            suite = "code-scanning"
        elif profile.get("id") == "codeql-multilang-security-extended":
            suite = "security-extended"
        languages = ["python"] if legacy else [lang for lang in languages_for(job.snapshot.manifest) if lang != "swift"]
        if not languages:
            return {"version": "2.1.0", "runs": []}
        build = profile.get("build", {})
        from .build_options import validate
        validate({"codeql": build})
        stage(job.snapshot, source, languages, full=bool(build))
        inputs = [(bundle, "bundle.tar.gz"), (source, "source.tar")]
        policy_dir = Path(tmp) / "devard-policies"
        expected = policies.stage(policy_dir, languages, profile)
        inputs.extend(
            (path, path.relative_to(tmp).as_posix())
            for path in sorted(policy_dir.rglob("*"))
            if path.is_file()
        )
        build_file, build_script = Path(tmp) / "build.json", Path(tmp) / "build.py"
        build_file.write_text(json.dumps(build))
        build_script.write_text(BUILD)
        inputs.extend([(build_file, "build.json"), (build_script, "build.py")])
        tool_languages = languages + (["kotlin"] if "java" in languages and any(row["path"].endswith((".kt", ".kts")) for row in job.snapshot.manifest) else [])
        for lang in tool_languages:
            if lang in TOOLS:
                filename, algorithm, digest = TOOLS[lang]
                path = bundle.parent / filename
                with path.open("rb") as stream:
                    if hashlib.file_digest(stream, algorithm).hexdigest() != digest:
                        raise ValueError("Недостоверный архив инструментария " + lang)
                inputs.append((path, lang + ".tool"))
        name = "asoc-personal-codeql-" + job.id.hex
        subprocess.run(
            [
                *docker,
                "create",
                "--pull=never",
                "--name",
                name,
                "--platform",
                "linux/arm64",
                "--network",
                "none",
                "--cpus",
                "2",
                "--memory",
                "4g",
                "--pids-limit",
                "512",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--user",
                "65534:65534",
                "-w",
                "/tmp",
                "-e",
                "HOME=/tmp",
                "-e",
                "CODEQL_SUITE=" + suite,
                "-e",
                policies.environment(expected),
                build.get("image", IMAGE),
                "timeout",
                "600",
                "sh",
                "-c",
                ANALYZE,
                "scan",
                *languages,
            ],
            check=True,
            capture_output=True,
            timeout=30,
        )
        try:
            # All staged inputs are readable by the unprivileged container UID.
            with tempfile.TemporaryFile() as staging:
                with tarfile.open(fileobj=staging, mode="w") as archive:
                    for path, filename in inputs:
                        info = tarfile.TarInfo(filename)
                        info.mode = 0o444
                        info.size = path.stat().st_size
                        with path.open("rb") as data:
                            archive.addfile(info, data)
                staging.seek(0)
                subprocess.run(
                    [*docker, "cp", "-", name + ":/tmp"],
                    stdin=staging,
                    check=True,
                    capture_output=True,
                    timeout=120,
                )
            subprocess.run([*docker, "start", name], check=True, capture_output=True, timeout=30)
            code = subprocess.check_output([*docker, "wait", name], timeout=630).strip()
            if code != b"0":
                raise ValueError("CodeQL завершился с ошибкой")
            result = Path(tmp) / "result.sarif"
            subprocess.run(
                [*docker, "cp", name + ":/tmp/result.sarif", str(result)],
                check=True,
                capture_output=True,
                timeout=30,
            )
            if result.stat().st_size > MAX_REPORT:
                raise ValueError("Отчёт превышает 20 МиБ")
            report = json.loads(result.read_bytes())
            runs = report.get("runs", [])
            if (
                report.get("version") != "2.1.0"
                or len(runs) != len(languages)
                or {r.get("automationDetails", {}).get("id") for r in runs}
                != {lang + "/" for lang in languages}
                or any(
                    r["tool"]["driver"]["name"] != "CodeQL"
                    or r["tool"]["driver"].get("semanticVersion") != "2.27.5"
                    or not isinstance(r.get("results"), list)
                    or not r.get("invocations")
                    or any(i.get("executionSuccessful") is not True for i in r["invocations"])
                    for r in runs
                )
            ):
                raise ValueError("CodeQL вернул неполный SARIF")
            policies.verify(runs, expected)
            uncovered = uncovered_languages(job.snapshot.manifest)
            if uncovered:
                report["properties"] = {"asocUncoveredLanguages": uncovered}
            return report
        finally:
            subprocess.run([*docker, "rm", "-fv", name], capture_output=True, timeout=30)


def scan(job, bundle, context):
    report = scan_linux(job, bundle, context)
    if "swift" in languages_for(job.snapshot.manifest):
        from .swift import scan_swift
        report["runs"].extend(scan_swift(job, bundle.parent)["runs"])
    return report
