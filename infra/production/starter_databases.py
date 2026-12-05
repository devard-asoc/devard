"""Download public vulnerability snapshots; never execute project code during setup."""

import base64
import hashlib
import json
import re
import shutil
import tarfile
import tempfile
import time
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

import requests

OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/"
TRIVY_REPO = "aquasecurity/trivy-db"
RETRY_STATUSES = {408, 429, 500, 502, 503, 504}


def request_metadata(method, url, **kwargs):
    """Bound transient failures of public database metadata requests."""
    if method not in {"head", "get"}:
        raise ValueError("Database metadata requests must be read-only")
    for attempt in range(3):
        try:
            response = getattr(requests, method)(url, timeout=30, **kwargs)
            response.raise_for_status()
            return response
        except (
            requests.Timeout,
            requests.ConnectionError,
            requests.exceptions.ChunkedEncodingError,
            requests.HTTPError,
        ) as exc:
            if isinstance(exc, requests.HTTPError):
                if exc.response is None or exc.response.status_code not in RETRY_STATUSES:
                    raise
                exc.response.close()
            if attempt == 2:
                raise
            print(f"Database metadata unavailable; retrying ({attempt + 2}/3)", flush=True)
            time.sleep(2**attempt)


def download(url, path, *, headers=None, limit=1024**3, expected_sha256=None, expected_size=None):
    """Retry transport failures; resume only a size- and SHA256-pinned archive."""
    pinned = expected_sha256 is not None or expected_size is not None
    if pinned and (
        not isinstance(expected_sha256, str)
        or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256)
        or not isinstance(expected_size, int)
        or not 0 < expected_size <= limit
    ):
        raise ValueError("Invalid pinned download metadata")
    owned = complete = False
    try:
        for attempt in range(3):
            offset = path.stat().st_size if owned and pinned else 0
            request_headers = {**(headers or {}), "Accept-Encoding": "identity"}
            if offset:
                request_headers["Range"] = f"bytes={offset}-"
            try:
                with requests.get(
                    url, headers=request_headers, stream=True, timeout=(20, 120)
                ) as response:
                    response.raise_for_status()
                    if response.status_code == 206:
                        span = re.fullmatch(
                            r"bytes (\d+)-(\d+)/(\d+)", response.headers.get("Content-Range", "")
                        )
                        if (
                            not offset
                            or not span
                            or tuple(map(int, span.groups()))
                            != (offset, expected_size - 1, expected_size)
                        ):
                            raise ValueError("Invalid download range response")
                        if response.headers.get("Content-Encoding", "identity") != "identity":
                            raise ValueError("Encoded download range response")
                    elif response.status_code == 200:
                        offset = 0  # Server ignored Range: safely restart our own file.
                    else:
                        raise ValueError("Unexpected download response")
                    digest = hashlib.sha256()
                    md5 = hashlib.md5(usedforsecurity=False)
                    size = offset
                    if offset:
                        with path.open("rb") as previous:
                            while block := previous.read(1024 * 1024):
                                digest.update(block)
                                md5.update(block)
                    with path.open("ab" if offset else "wb" if owned else "xb") as out:
                        owned = True
                        for block in response.iter_content(1024 * 1024):
                            size += len(block)
                            if size > (expected_size if pinned else limit):
                                raise ValueError("Vulnerability archive exceeds download limit")
                            out.write(block)
                            digest.update(block)
                            md5.update(block)
                    if pinned and size != expected_size:
                        raise requests.ConnectionError("Incomplete pinned download")
                    if pinned and digest.hexdigest() != expected_sha256:
                        raise ValueError("Pinned download checksum mismatch")
                    result = (
                        digest.hexdigest(),
                        base64.b64encode(md5.digest()).decode(),
                        dict(response.headers),
                    )
                    complete = True
                    return result
            except (
                requests.Timeout,
                requests.ConnectionError,
                requests.exceptions.ChunkedEncodingError,
                requests.HTTPError,
            ) as exc:
                if isinstance(exc, requests.HTTPError) and (
                    exc.response is None
                    or exc.response.status_code not in RETRY_STATUSES
                ):
                    raise
                if attempt == 2:
                    raise
                if owned and not pinned:
                    path.unlink()
                    owned = False
                print(f"Database download interrupted; retrying ({attempt + 2}/3)", flush=True)
                time.sleep(2**attempt)
    finally:
        if owned and not complete:
            path.unlink(missing_ok=True)


def publish(temporary, target):
    # Only public vulnerability data becomes readable inside scanner containers.
    for path in temporary.rglob("*"):
        path.chmod(0o755 if path.is_dir() else 0o444)
    temporary.chmod(0o755)
    if not target.exists():
        temporary.rename(target)


def prepare_osv(profile, directory):
    from scanners.adapters.source_full import LOCKFILES, bundle_digest

    # Reuse a recently verified immutable snapshot without pretending to refresh
    # it. Keep its original verification timestamps for the server freshness gate.
    previous = directory / "profile.json"
    if previous.is_file():
        try:
            cached = json.loads(previous.read_text())["additional_scanners"]["osv"]
            verification = cached["database_verification"]
            root = directory / ("osv-db-" + cached["database_sha256"])
            now = datetime.now(timezone.utc)
            if (
                cached["database_schema"] == "osv-ecosystems-zip-v2"
                and cached["database_source"] == OSV_URL
                and Path(cached["database_path"]).resolve() == root.resolve()
                and set(verification) == set(LOCKFILES)
                and all(
                    0 <= (now - datetime.fromisoformat(row["verified_at"])).total_seconds() < 86400
                    for row in verification.values()
                )
            ):
                observed = {}
                for ecosystem in LOCKFILES:
                    with (root / "osv-scanner" / ecosystem / "all.zip").open("rb") as stream:
                        observed[ecosystem] = hashlib.file_digest(stream, "sha256").hexdigest()
                if (
                    observed == {key: row["sha256"] for key, row in verification.items()}
                    and bundle_digest(observed) == cached["database_sha256"]
                ):
                    profile.update(
                        {
                            key: cached[key]
                            for key in (
                                "database_sha256",
                                "database_path",
                                "database_schema",
                                "database_built_at",
                                "database_source",
                                "database_verification",
                            )
                        }
                    )
                    return
        except (KeyError, ValueError, TypeError, OSError):
            pass
    with tempfile.TemporaryDirectory(dir=directory, prefix="osv-download-") as tmp:
        root = Path(tmp) / "snapshot"
        verification = {}
        for ecosystem in sorted(LOCKFILES):
            dest = root / "osv-scanner" / ecosystem
            dest.mkdir(parents=True)
            response = request_metadata("head", OSV_URL + ecosystem + "/all.zip")
            expected_md5 = next(
                (
                    v.strip()[4:]
                    for v in response.headers.get("x-goog-hash", "").split(",")
                    if v.strip().startswith("md5=")
                ),
                None,
            )
            cached = None
            if expected_md5:
                for candidate in sorted(
                    directory.glob("osv-db-*/osv-scanner/" + ecosystem + "/all.zip")
                ):
                    with candidate.open("rb") as stream:
                        observed = base64.b64encode(
                            hashlib.file_digest(stream, "md5").digest()
                        ).decode()
                    if observed == expected_md5:
                        cached = candidate
                        break
            if cached:
                shutil.copyfile(cached, dest / "all.zip")
                with cached.open("rb") as stream:
                    digest = hashlib.file_digest(stream, "sha256").hexdigest()
                md5, headers = expected_md5, response.headers
            else:
                digest, md5, headers = download(OSV_URL + ecosystem + "/all.zip", dest / "all.zip")
            modified = parsedate_to_datetime(headers["Last-Modified"])
            now = datetime.now(timezone.utc)
            expected = next(
                (
                    v.strip()[4:]
                    for v in headers.get("x-goog-hash", "").split(",")
                    if v.strip().startswith("md5=")
                ),
                None,
            )
            if not expected or md5 != expected or modified > now:
                raise ValueError("OSV upstream timestamp or checksum mismatch")
            verification[ecosystem] = {
                "sha256": digest,
                "last_modified": modified.isoformat(),
                "verified_at": now.isoformat(),
            }
        digest = bundle_digest({k: v["sha256"] for k, v in verification.items()})
        target = directory / ("osv-db-" + digest)
        if target.exists():
            for ecosystem, row in verification.items():
                with (target / "osv-scanner" / ecosystem / "all.zip").open("rb") as source:
                    if hashlib.file_digest(source, "sha256").hexdigest() != row["sha256"]:
                        raise ValueError("Existing OSV snapshot is corrupt")
        publish(root, target)
    profile.update(
        database_sha256=digest,
        database_path=str(target),
        database_schema="osv-ecosystems-zip-v2",
        database_built_at=min(v["last_modified"] for v in verification.values()),
        database_source=OSV_URL,
        database_verification=verification,
    )


def prepare_trivy(profile, directory):
    response = request_metadata(
        "get",
        "https://ghcr.io/token",
        params={"service": "ghcr.io", "scope": "repository:" + TRIVY_REPO + ":pull"},
    )
    headers = {
        "Authorization": "Bearer " + response.json()["token"],
        "Accept": "application/vnd.oci.image.manifest.v1+json",
    }
    response = request_metadata(
        "get", "https://ghcr.io/v2/" + TRIVY_REPO + "/manifests/2", headers=headers
    )
    manifest_hash = hashlib.sha256(response.content).hexdigest()
    layers = response.json()["layers"]
    if (
        len(layers) != 1
        or layers[0]["size"] > 1024**3
        or layers[0]["mediaType"] != "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip"
    ):
        raise ValueError("Unsupported Trivy database OCI layout")
    layer = layers[0]
    for existing in directory.glob("trivy-db-*"):
        marker = existing / "source.json"
        if not marker.exists():
            continue
        cached = json.loads(marker.read_text())
        if cached.get("database_source") != "ghcr.io/" + TRIVY_REPO + "@sha256:" + manifest_hash:
            continue
        built = datetime.fromisoformat(cached["database_built_at"].replace("Z", "+00:00"))
        with (existing / "db/trivy.db").open("rb") as source:
            valid = hashlib.file_digest(source, "sha256").hexdigest() == cached["database_sha256"]
        if valid and timedelta(0) <= datetime.now(timezone.utc) - built < timedelta(days=1):
            profile.update(cached, database_path=str(existing))
            return
    with tempfile.TemporaryDirectory(dir=directory, prefix="trivy-download-") as tmp:
        archive = Path(tmp) / "database.tar.gz"
        digest, _, _ = download(
            "https://ghcr.io/v2/" + TRIVY_REPO + "/blobs/" + layer["digest"],
            archive,
            headers=headers,
            expected_sha256=layer["digest"].removeprefix("sha256:"),
            expected_size=layer["size"],
        )
        if "sha256:" + digest != layer["digest"] or archive.stat().st_size != layer["size"]:
            raise ValueError("Trivy database layer checksum mismatch")
        root = Path(tmp) / "snapshot"
        db = root / "db"
        db.mkdir(parents=True)
        with tarfile.open(archive) as tar:
            members = tar.getmembers()
            if (
                len(members) != 2
                or {m.name for m in members} != {"trivy.db", "metadata.json"}
                or any(not m.isfile() or m.size > 2 * 1024**3 for m in members)
            ):
                raise ValueError("Unsafe Trivy database archive")
            for member in members:
                with tar.extractfile(member) as source, (db / member.name).open("xb") as out:
                    shutil.copyfileobj(source, out)
        metadata = json.loads((db / "metadata.json").read_text())
        built = datetime.fromisoformat(metadata["UpdatedAt"].replace("Z", "+00:00"))
        if metadata["Version"] != 2 or not timedelta(0) <= datetime.now(
            timezone.utc
        ) - built < timedelta(days=1):
            raise ValueError("Trivy database schema or freshness mismatch")
        with (db / "trivy.db").open("rb") as source:
            database_hash = hashlib.file_digest(source, "sha256").hexdigest()
        target = directory / ("trivy-db-" + database_hash)
        if target.exists():
            with (target / "db/trivy.db").open("rb") as source:
                if hashlib.file_digest(source, "sha256").hexdigest() != database_hash:
                    raise ValueError("Existing Trivy snapshot is corrupt")
        cached = {
            "database_sha256": database_hash,
            "database_schema": "2",
            "database_built_at": metadata["UpdatedAt"],
            "database_source": "ghcr.io/" + TRIVY_REPO + "@sha256:" + manifest_hash,
            "database_layer_sha256": digest,
        }
        (root / "source.json").write_text(json.dumps(cached))
        publish(root, target)
        if not (target / "source.json").exists():
            (target / "source.json").write_text(json.dumps(cached))
            (target / "source.json").chmod(0o444)
    profile.update(
        database_sha256=database_hash,
        database_path=str(target),
        database_schema="2",
        database_built_at=metadata["UpdatedAt"],
        database_source="ghcr.io/" + TRIVY_REPO + "@sha256:" + manifest_hash,
        database_layer_sha256=digest,
    )
