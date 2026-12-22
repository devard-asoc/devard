"""Build the offline NVD enrichment index with python -m integrations.advisories.nvd."""

import argparse
import codecs
import fcntl
import gzip
import hashlib
import json
import os
import re
import sqlite3
import tempfile
import time
import zlib
from contextlib import closing
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from itertools import islice
from pathlib import Path

import requests
from cvss import CVSS3, CVSS4, CVSSError

from .catalog import CVE, directory, open_snapshot

BASE = "https://nvd.nist.gov/feeds/json/cve/2.0/"
CHUNK = 128 * 1024
MAX_RECORD = 16 * 1024**2
MAX_HEADER = 16 * 1024
CWE = re.compile(r"CWE-[1-9][0-9]{0,5}")
ARRAY = re.compile(r'"vulnerabilities"\s*:\s*\[')
SPACE = re.compile(r"[ \t\r\n]*")
# Only a short, plain introductory sentence. Skip markup, links, code, and reproduction details.
UNSAFE = re.compile(
    r"[^\w .,()'’“”\"–—:+-]|\b(?:https?|www|poc|payload|exploit|reproduce|curl|wget)\b"
    r"|proof.of.concept|\b\w+\.[a-z]{2,}\b",
    re.IGNORECASE,
)


def cache_folder():
    if "APPSEC_ADVISORY_CACHE" not in os.environ and Path("/runtime/runtime.json").is_file():
        return Path("/runtime/advisories")
    return directory()


def _description(value):
    if not isinstance(value, str):
        return None
    sentence = re.split(r"(?<=[.!?])\s+", value.strip(), maxsplit=1)[0]
    if not 1 <= len(sentence) <= 600 or UNSAFE.search(sentence):
        return None
    return sentence


@lru_cache(maxsize=8192)
def _vector(value):
    if not isinstance(value, str) or len(value) > 512:
        return None
    try:
        if value.startswith("CVSS:4.0/"):
            CVSS4(value)
        elif value.startswith(("CVSS:3.1/", "CVSS:3.0/")):
            CVSS3(value)
        else:
            return None
    except (CVSSError, ValueError, KeyError, ArithmeticError):
        return None
    return value


def _preferred(metrics):
    for role in ("Primary", "Secondary"):
        for kind in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
            for metric in metrics.get(kind, []):
                if metric.get("type") == role:
                    vector = _vector(metric["cvssData"]["vectorString"])
                    if vector:
                        return vector
    return None


def _modified(value):
    instant = datetime.fromisoformat(value)
    # NVD emits UTC dates without a suffix in the annual JSON files.
    if instant.tzinfo is None:
        instant = instant.replace(tzinfo=UTC)
    return instant.astimezone(UTC).isoformat()


def lookup(ids, folder=None):
    """Read a bounded set of exact IDs. Cache misses never trigger a download."""
    try:
        wanted = {key for key in islice(ids, 128) if isinstance(key, str) and CVE.fullmatch(key)}
        if not wanted:
            return {}
        with closing(open_snapshot(Path(folder) if folder else cache_folder(), "nvd")) as db:
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 65536)
            db.execute("PRAGMA trusted_schema=OFF")
            end = time.monotonic() + 0.25
            db.set_progress_handler(lambda: time.monotonic() > end, 1000)
            query = (
                "SELECT cve, description, cwes, vector, modified FROM cves WHERE cve IN ("
                + ",".join("?" for _ in wanted)
                + ") LIMIT 128"
            )
            result = {}
            for key, text, encoded, vector, modified in db.execute(query, tuple(wanted)):
                cwes = json.loads(encoded)
                if key not in wanted or not isinstance(cwes, list) or len(cwes) > 32:
                    continue
                result[key] = {
                    "description": _description(text),
                    "cwes": [cwe for cwe in cwes if isinstance(cwe, str) and CWE.fullmatch(cwe)],
                    "vector": _vector(vector),
                    "modified": _modified(modified),
                }
            return result
    except (OSError, sqlite3.Error, ValueError, TypeError, OverflowError, RecursionError):
        return {}


def _download(target, limit):
    # Requests uses the operator's HTTPS proxy and trust store. Never forward redirects.
    deadline = time.monotonic() + 300
    with requests.get(
        BASE + target.name,
        headers={"Accept-Encoding": "identity"},
        stream=True,
        allow_redirects=False,
        timeout=(10, 30),
    ) as response:
        if (
            response.status_code != 200
            or response.headers.get("Content-Encoding", "identity") != "identity"
        ):
            raise ValueError("Unexpected feed response")
        with target.open("wb") as output:
            for block in response.iter_content(CHUNK):
                if output.tell() + len(block) > limit or time.monotonic() > deadline:
                    raise ValueError("Transfer limit exceeded")
                output.write(block)


def _metadata(path, year, now):
    with path.open("rb") as stream:
        raw = stream.read(MAX_HEADER + 1)
    if len(raw) > MAX_HEADER:
        raise ValueError("Invalid metadata size")
    fields = {}
    for line in raw.decode("ascii").splitlines():
        key, value = line.split(":", 1)
        if key in fields:
            raise ValueError("Duplicate metadata field")
        fields[key] = value.strip()
    published = datetime.fromisoformat(fields["lastModifiedDate"])
    # Earlier years are regenerated only when their entries change.
    age = timedelta(days=14 if year == now.year else 366)
    if published.tzinfo is None or not now - age <= published <= now + timedelta(hours=1):
        raise ValueError("Unexpected feed date")
    size, compressed = int(fields["size"]), int(fields["gzSize"])
    digest = fields["sha256"].lower()
    if not 0 < size <= 2 * 1024**3 or not 0 < compressed <= 256 * 1024**2:
        raise ValueError("Invalid feed size")
    if not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("Invalid digest")
    return published.astimezone(UTC).isoformat(), size, compressed, digest


def _chunks(path, size, compressed, digest):
    """Verify bytes before decoding. The caller must consume the iterator to EOF."""
    checksum = hashlib.sha256()
    decoder = codecs.getincrementaldecoder("utf-8")()
    with path.open("rb") as raw:
        if os.fstat(raw.fileno()).st_size != compressed:
            raise ValueError("Unexpected compressed size")
        with gzip.GzipFile(fileobj=raw) as stream:
            while block := stream.read(CHUNK):
                size -= len(block)
                if size < 0:
                    raise ValueError("Uncompressed size exceeded")
                checksum.update(block)
                yield decoder.decode(block)
    decoder.decode(b"", final=True)
    if size or checksum.hexdigest() != digest:
        raise ValueError("Invalid feed length or digest")


def _records(chunks):
    """Decode one object at a time from NVD's final vulnerabilities array."""
    header = ""
    for chunk in chunks:
        header += chunk
        match = ARRAY.search(header)
        if match:
            break
        if len(header) >= MAX_HEADER:
            raise ValueError("Missing feed header")
    else:
        raise ValueError("Missing vulnerabilities")
    if match.end() > MAX_HEADER:
        raise ValueError("Oversized feed header")
    meta = json.loads(header[: match.end()] + "]}")
    count = meta["totalResults"]
    if (
        meta["format"] != "NVD_CVE"
        or meta["version"] != "2.0"
        or meta["startIndex"] != 0
        or type(count) is not int
        or count != meta["resultsPerPage"]
        or not 1 <= count <= 500000
    ):
        raise ValueError("Invalid annual feed header")

    decoder = json.JSONDecoder()
    buffer, pos = header, match.end()

    def more():
        nonlocal buffer, pos
        block = next(chunks, None)
        if block is None:
            raise ValueError("Truncated annual feed")
        buffer, pos = buffer[pos:] + block, 0

    def consume(symbol):
        nonlocal pos
        while (pos := SPACE.match(buffer, pos).end()) == len(buffer):
            more()
        if buffer[pos] != symbol:
            raise ValueError("Unexpected feed shape")
        pos += len(symbol)

    for index in range(count):
        if index:
            consume(",")
        consume("{")
        pos -= 1
        while True:
            try:
                item, end = decoder.raw_decode(buffer, pos)
                break
            except json.JSONDecodeError:
                if len(buffer) - pos >= MAX_RECORD:
                    raise ValueError("Oversized annual record") from None
                more()
        if end - pos > MAX_RECORD:
            raise ValueError("Oversized annual record")
        pos = end
        yield item["cve"]
    consume("]")
    consume("}")
    if buffer[pos:].strip() or any(block.strip() for block in chunks):
        raise ValueError("Trailing feed data")


def _rows(records, year):
    for item in records:
        key = item["id"]
        if not CVE.fullmatch(key) or max(2002, int(key[4:8])) != year:
            raise ValueError("Unexpected CVE identifier")
        if item.get("vulnStatus") == "Rejected":
            continue
        _modified(item["published"])
        modified = _modified(item["lastModified"])
        text = next((row["value"] for row in item["descriptions"] if row["lang"] == "en"), None)
        if text and text.lstrip().startswith(("** REJECT **", "** RESERVED **")):
            continue
        cwes = sorted(
            {
                row["value"]
                for weakness in item.get("weaknesses", [])
                for row in weakness["description"]
                if CWE.fullmatch(row["value"])
            }
        )[:32]
        yield (
            key,
            year,
            _description(text),
            json.dumps(cwes),
            _preferred(item.get("metrics", {})),
            modified,
        )


def _install_year(db, year, workspace, source, now):
    prefix = f"nvdcve-2.0-{year}"
    meta = (source or workspace) / (prefix + ".meta")
    archive = (source or workspace) / (prefix + ".json.gz")
    if source is None:
        _download(meta, MAX_HEADER)
    published, size, compressed, digest = _metadata(meta, year, now)
    previous = db.execute("SELECT published, sha256 FROM feeds WHERE year=?", (year,)).fetchone()
    if previous:
        if published < previous[0] or (published == previous[0] and digest != previous[1]):
            raise ValueError("Refusing stale or conflicting NVD revision")
        db.execute("DELETE FROM cves WHERE year=?", (year,))
    if source is None:
        _download(archive, compressed)
    records = _records(_chunks(archive, size, compressed, digest))
    count = db.executemany(
        "INSERT INTO cves VALUES (?, ?, ?, ?, ?, ?)", _rows(records, year)
    ).rowcount
    if count < 1:
        raise ValueError("Empty NVD year")
    db.execute("INSERT OR REPLACE INTO feeds VALUES (?, ?, ?, ?)", (year, published, digest, count))
    if source is None:
        archive.unlink()
    return count


def refresh(folder, start_year, end_year, from_dir=None):
    """Replace the requested years together, preserving all other cached years."""
    now = datetime.now(UTC)
    if not 2002 <= start_year <= end_year <= now.year:
        raise ValueError("Invalid year range")
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = folder / "nvd.sqlite"
    with (folder / "nvd.lock").open("a") as lock, tempfile.TemporaryDirectory(dir=folder) as temp:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        workspace = Path(temp)
        staged = workspace / "nvd.sqlite"
        with closing(sqlite3.connect(staged)) as db:
            if target.exists():
                with closing(open_snapshot(folder, "nvd")) as old:
                    old.backup(db)
            else:
                db.execute(
                    "CREATE TABLE cves (cve TEXT PRIMARY KEY, year INTEGER, description TEXT, "
                    "cwes TEXT, vector TEXT, modified TEXT) WITHOUT ROWID"
                )
                db.execute(
                    "CREATE TABLE feeds (year INTEGER PRIMARY KEY, published TEXT, "
                    "sha256 TEXT, total INTEGER)"
                )
            for year in range(start_year, end_year + 1):
                count = _install_year(db, year, workspace, from_dir, now)
                print(f"NVD {year}: {count} entries", flush=True)
            db.commit()
        staged.chmod(0o600)
        os.replace(staged, target)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=cache_folder())
    parser.add_argument(
        "--from-dir", type=Path, help="Use local annual .meta and .json.gz files only"
    )
    parser.add_argument("--start-year", type=int, default=2002)
    parser.add_argument("--end-year", type=int, default=datetime.now(UTC).year)
    args = parser.parse_args(argv)
    try:
        refresh(args.directory, args.start_year, args.end_year, args.from_dir)
    except (
        OSError,
        EOFError,
        sqlite3.Error,
        requests.RequestException,
        zlib.error,
        ValueError,
        AttributeError,
        TypeError,
        KeyError,
        IndexError,
        RecursionError,
        OverflowError,
    ) as exc:
        # Never include proxy credentials, paths, or untrusted response text in CLI diagnostics.
        parser.exit(1, f"NVD import failed ({type(exc).__name__}). Existing index unchanged.\n")


if __name__ == "__main__":
    main()
