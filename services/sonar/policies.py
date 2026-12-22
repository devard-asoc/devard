"""Local JSON reliability checks for the standalone, source-only SonarScanner."""

import json
import os
import re
import stat
from pathlib import Path

from services.sonar.languages import PROFILE, supported

MAX_FILES = 512
MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 8 * 1024 * 1024
MAX_ISSUES = 500
MAX_REPORT_BYTES = 1024 * 1024
RULES = {
    "duplicate-json-key": (
        "Duplicate key in a JSON object",
        "Keep one definition per key. Different parsers can select different values.",
    ),
    "nonfinite-json-number": (
        "Non-finite JSON number",
        "Replace the non-finite value with a valid JSON number or an explicit null.",
    ),
    "unpaired-json-surrogate": (
        "Unpaired Unicode surrogate in a JSON string",
        "Use a valid Unicode character or a complete surrogate pair for portable decoding.",
    ),
}

# Scan tokens only after the standard decoder has validated the whole document.
# It also consumes each complete string so quoted braces and numbers remain data.
TOKEN = re.compile(r'["{}\n]|NaN|-?Infinity')
KEY_END = re.compile(r"\s*:")
UNPAIRED = re.compile(r"[\ud800-\udfff]")


def violations(raw):
    text = raw.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
    decoder = json.JSONDecoder()
    decoder.decode(text)
    objects = []
    position, line = 0, 1
    reported = set()
    while match := TOKEN.search(text, position):
        token = match.group()
        position = match.end()
        if token == "\n":
            line += 1
            reported.clear()
        elif token == "{":
            objects.append(set())
        elif token == "}":
            objects.pop()
        elif token == '"':
            value, position = decoder.raw_decode(text, match.start())
            if UNPAIRED.search(value) and "unpaired-json-surrogate" not in reported:
                reported.add("unpaired-json-surrogate")
                yield "unpaired-json-surrogate", line
            if KEY_END.match(text, position):
                if value in objects[-1] and "duplicate-json-key" not in reported:
                    reported.add("duplicate-json-key")
                    yield "duplicate-json-key", line
                objects[-1].add(value)
        elif "nonfinite-json-number" not in reported:
            reported.add("nonfinite-json-number")
            yield "nonfinite-json-number", line


def json_files(directory):
    # The worker extracts a bounded, link-free ZIP to a new private directory.
    for base, folders, files in os.walk(directory):
        folders.sort()
        for name in sorted(files):
            path = Path(base) / name
            relative = path.relative_to(directory).as_posix()
            if path.suffix.lower() == ".json" and supported(relative):
                yield relative, path


def external_report(directory, job, cli_image):
    """Return the generic issues payload only where no build can alter its inputs."""
    if job.get("profile") != PROFILE or job.get("build") or job["image"] != cli_image:
        return None
    issues = []
    total = 0
    limited = False
    for number, (relative, path) in enumerate(json_files(directory), 1):
        if number > MAX_FILES or len(issues) >= MAX_ISSUES:
            limited = True
            break
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Expected a regular source file")
        if (
            info.st_size > MAX_FILE_BYTES
            or total + info.st_size > MAX_TOTAL_BYTES
            or len(relative.encode()) > 512
        ):
            limited = True
            continue
        total += info.st_size
        try:
            for rule, line in violations(path.read_bytes()):
                if len(issues) >= MAX_ISSUES:
                    limited = True
                    break
                issues.append(
                    {
                        "ruleId": rule,
                        "primaryLocation": {
                            "filePath": relative,
                            "textRange": {"startLine": line},
                            "message": RULES[rule][1],
                        },
                    }
                )
        except (ValueError, RecursionError):
            # Malformed JSON, JSON with comments and unsupported encodings are
            # outside these policies. They still reach the regular analysis.
            limited = True
    if limited:
        print("Devard JSON checks skipped unsupported or over-budget input", flush=True)
    if not issues:
        return None
    rules = [
        {
            "id": rule,
            "engineId": "devard-json",
            "name": name,
            "description": message,
            "cleanCodeAttribute": "LOGICAL",
            "type": "BUG",
            "severity": "MAJOR",
            "impacts": [{"softwareQuality": "RELIABILITY", "severity": "MEDIUM"}],
        }
        for rule, (name, message) in RULES.items()
    ]
    report = json.dumps({"rules": rules, "issues": issues}, ensure_ascii=False).encode()
    if len(report) > MAX_REPORT_BYTES:
        raise ValueError("Oversized JSON policy report")
    return report
