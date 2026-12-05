import hashlib
import io
import json
import tarfile

import pytest

from infra.production import starter_databases as db


def test_trivy_rejects_archive_links_before_extraction(tmp_path, monkeypatch):
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz") as tar:
        member = tarfile.TarInfo("trivy.db")
        member.type = tarfile.SYMTYPE
        member.linkname = "/etc/passwd"
        tar.addfile(member)
        member = tarfile.TarInfo("metadata.json")
        tar.addfile(member, io.BytesIO())
    raw = archive.getvalue()
    digest = hashlib.sha256(raw).hexdigest()
    manifest = {
        "layers": [
            {
                "digest": "sha256:" + digest,
                "size": len(raw),
                "mediaType": "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip",
            }
        ]
    }

    class Response:
        content = json.dumps(manifest).encode()

        def raise_for_status(self):
            pass

        def json(self):
            return {"token": "public-pull-token", **manifest}

    monkeypatch.setattr(db.requests, "get", lambda *a, **kw: Response())

    def download(url, path, **kwargs):
        path.write_bytes(raw)
        return digest, "unused", {}

    monkeypatch.setattr(db, "download", download)
    profile = {}
    with pytest.raises(ValueError, match="Unsafe"):
        db.prepare_trivy(profile, tmp_path)
    assert profile == {}
    assert list(tmp_path.iterdir()) == []


def test_osv_checksum_failure_does_not_publish_profile(tmp_path, monkeypatch):
    def download(url, path, **kwargs):
        path.write_bytes(b"corrupt")
        return (
            "a" * 64,
            "bad",
            {"Last-Modified": "Thu, 03 Dec 2026 00:00:00 GMT", "x-goog-hash": "md5=expected"},
        )

    monkeypatch.setattr(db, "download", download)

    class Head:
        headers = {}

        def raise_for_status(self):
            pass

    monkeypatch.setattr(db.requests, "head", lambda *a, **kw: Head())
    profile = {}
    with pytest.raises(ValueError, match="checksum"):
        db.prepare_osv(profile, tmp_path)
    assert not profile
    assert not list(tmp_path.iterdir())


def test_source_staging_remains_readable_with_private_umask(tmp_path):
    import os

    from scanners.adapters.source_runtime import stage_inputs

    source = tmp_path / "input" / "nested"
    source.mkdir(parents=True)
    (source / "Dockerfile").write_text("FROM scratch\n")
    old = os.umask(0o077)
    try:
        assert stage_inputs("checkov", tmp_path, [{"path": "nested/Dockerfile", "bytes": 13}], True)
    finally:
        os.umask(old)
    assert (tmp_path / "selected").stat().st_mode & 0o777 == 0o755
    assert (tmp_path / "selected/nested").stat().st_mode & 0o777 == 0o755


@pytest.mark.parametrize("age_hours", [1, 25])
def test_osv_cache_keeps_verification_time_and_expires(tmp_path, monkeypatch, age_hours):
    from datetime import datetime, timedelta, timezone

    from scanners.adapters.source_full import LOCKFILES, bundle_digest

    stamp = (datetime.now(timezone.utc) - timedelta(hours=age_hours)).isoformat()
    observed = {eco: hashlib.sha256(eco.encode()).hexdigest() for eco in LOCKFILES}
    digest = bundle_digest(observed)
    root = tmp_path / ("osv-db-" + digest)
    for eco in LOCKFILES:
        path = root / "osv-scanner" / eco / "all.zip"
        path.parent.mkdir(parents=True)
        path.write_bytes(eco.encode())
    cached = dict(
        database_sha256=digest,
        database_path=str(root),
        database_schema="osv-ecosystems-zip-v2",
        database_source=db.OSV_URL,
        database_built_at=stamp,
        database_verification={
            eco: {"sha256": value, "verified_at": stamp, "last_modified": stamp}
            for eco, value in observed.items()
        },
    )
    (tmp_path / "profile.json").write_text(json.dumps({"additional_scanners": {"osv": cached}}))

    def refresh(*args, **kwargs):
        raise RuntimeError("refresh_required")

    monkeypatch.setattr(db.requests, "head", refresh)
    profile = {}
    if age_hours < 24:
        db.prepare_osv(profile, tmp_path)
        assert profile == cached
    else:
        with pytest.raises(RuntimeError, match="refresh_required"):
            db.prepare_osv(profile, tmp_path)
        assert not profile


class DownloadResponse:
    headers = {"ETag": '"fixture"'}

    def __init__(self, blocks=(), status=200):
        self.blocks = blocks
        self.status_code = status

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def raise_for_status(self):
        if self.status_code >= 400:
            raise db.requests.HTTPError(response=self)

    def iter_content(self, chunk_size):
        for block in self.blocks:
            if isinstance(block, Exception):
                raise block
            yield block


def test_database_download_restarts_after_truncated_stream(tmp_path, monkeypatch):
    replies = iter(
        [
            DownloadResponse([b"incomplete", db.requests.exceptions.ChunkedEncodingError()]),
            DownloadResponse([b"complete"]),
        ]
    )
    monkeypatch.setattr(db.requests, "get", lambda *a, **kw: next(replies))
    monkeypatch.setattr(db.time, "sleep", lambda _: None)
    target = tmp_path / "archive"
    sha, _, metadata = db.download("https://example.test/archive", target)
    assert target.read_bytes() == b"complete"
    assert sha == hashlib.sha256(b"complete").hexdigest()
    assert metadata == DownloadResponse.headers


@pytest.mark.parametrize("status,attempts", [(503, 3), (429, 3), (403, 1), (404, 1)])
def test_database_download_http_retries_are_bounded(tmp_path, monkeypatch, status, attempts):
    calls = []

    def get(*args, **kwargs):
        calls.append(1)
        return DownloadResponse(status=status)

    monkeypatch.setattr(db.requests, "get", get)
    monkeypatch.setattr(db.time, "sleep", lambda _: None)
    target = tmp_path / "archive"
    with pytest.raises(db.requests.HTTPError):
        db.download("https://example.test/archive", target)
    assert len(calls) == attempts
    assert not target.exists()


def test_database_download_exhaustion_removes_partial_file(tmp_path, monkeypatch):
    calls = []

    def get(*args, **kwargs):
        calls.append(1)
        return DownloadResponse([b"partial", db.requests.ConnectionError()])

    monkeypatch.setattr(db.requests, "get", get)
    monkeypatch.setattr(db.time, "sleep", lambda _: None)
    target = tmp_path / "archive"
    with pytest.raises(db.requests.ConnectionError):
        db.download("https://example.test/archive", target)
    assert len(calls) == 3
    assert not target.exists()


def test_database_download_limit_is_not_retried(tmp_path, monkeypatch):
    calls = []

    def get(*args, **kwargs):
        calls.append(1)
        return DownloadResponse([b"too large"])

    monkeypatch.setattr(db.requests, "get", get)
    target = tmp_path / "archive"
    with pytest.raises(ValueError, match="limit"):
        db.download("https://example.test/archive", target, limit=2)
    assert len(calls) == 1
    assert not target.exists()


def test_database_download_never_removes_existing_file(tmp_path, monkeypatch):
    target = tmp_path / "archive"
    target.write_bytes(b"existing")
    monkeypatch.setattr(db.requests, "get", lambda *a, **kw: DownloadResponse([b"new"]))
    with pytest.raises(FileExistsError):
        db.download("https://example.test/archive", target)
    assert target.read_bytes() == b"existing"


def test_database_download_recovers_from_real_http_disconnect(tmp_path, monkeypatch):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    calls = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append(1)
            payload = b"complete archive"
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload[:3] if len(calls) == 1 else payload)
            self.close_connection = True

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(db.time, "sleep", lambda _: None)
    try:
        target = tmp_path / "archive"
        digest, _, _ = db.download(f"http://127.0.0.1:{server.server_port}/archive", target)
        assert target.read_bytes() == b"complete archive"
        assert digest == hashlib.sha256(b"complete archive").hexdigest()
        assert len(calls) == 2
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.mark.parametrize("mode", ["resume", "restart", "bad_range", "corrupt"])
def test_pinned_download_validates_resumed_content(tmp_path, monkeypatch, mode):
    payload = b"abcdef"
    partial = DownloadResponse([b"abc", db.requests.ConnectionError()])
    follow = DownloadResponse(
        [payload] if mode == "restart" else [b"xxx" if mode == "corrupt" else b"def"],
        status=200 if mode == "restart" else 206,
    )
    follow.headers = {"Content-Range": "bytes 0-5/6" if mode == "bad_range" else "bytes 3-5/6"}
    replies = iter([partial, follow])
    calls = []

    def get(*args, **kwargs):
        calls.append(kwargs["headers"])
        return next(replies)

    monkeypatch.setattr(db.requests, "get", get)
    monkeypatch.setattr(db.time, "sleep", lambda _: None)
    target = tmp_path / "archive"
    options = {
        "expected_sha256": hashlib.sha256(payload).hexdigest(),
        "expected_size": len(payload),
    }
    if mode in {"bad_range", "corrupt"}:
        with pytest.raises(ValueError):
            db.download("https://example.test/archive", target, **options)
        assert not target.exists()
    else:
        db.download("https://example.test/archive", target, **options)
        assert target.read_bytes() == payload
    assert "Range" not in calls[0]
    assert calls[1]["Range"] == "bytes=3-"


def test_pinned_download_resumes_real_http_disconnect(tmp_path, monkeypatch):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    payload = b"x" * (2 * 1024 * 1024)
    ranges = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            offset = 1024 * 1024
            ranges.append(self.headers.get("Range"))
            if len(ranges) == 1:
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload[: offset + 3])
            else:
                self.send_response(206)
                self.send_header("Content-Length", str(len(payload) - offset))
                self.send_header(
                    "Content-Range", f"bytes {offset}-{len(payload) - 1}/{len(payload)}"
                )
                self.end_headers()
                self.wfile.write(payload[offset:])
            self.close_connection = True

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(db.time, "sleep", lambda _: None)
    try:
        target = tmp_path / "archive"
        db.download(
            f"http://127.0.0.1:{server.server_port}/archive",
            target,
            expected_sha256=hashlib.sha256(payload).hexdigest(),
            expected_size=len(payload),
        )
        assert target.read_bytes() == payload
        assert ranges == [None, "bytes=1048576-"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.mark.parametrize("method", ["head", "get"])
def test_metadata_retries_read_timeout_without_losing_request_options(monkeypatch, method):
    calls = []
    response = db.requests.Response()
    response.status_code = 200

    def request(url, **kwargs):
        calls.append((url, kwargs))
        if len(calls) == 1:
            raise db.requests.ReadTimeout("upstream metadata stalled")
        return response

    monkeypatch.setattr(db.requests, method, request)
    monkeypatch.setattr(db.time, "sleep", lambda _: None)
    assert db.request_metadata(method, "https://example.invalid/db", headers={"Accept": "test"}) is response
    assert calls == [("https://example.invalid/db", {"timeout": 30, "headers": {"Accept": "test"}})] * 2


@pytest.mark.parametrize("status,attempts", [(503, 3), (429, 3), (403, 1), (404, 1)])
def test_metadata_retry_is_bounded_and_does_not_retry_permanent_errors(monkeypatch, status, attempts):
    calls = []

    def request(*args, **kwargs):
        calls.append(1)
        response = db.requests.Response()
        response.status_code = status
        response.raw = io.BytesIO()
        return response

    monkeypatch.setattr(db.requests, "head", request)
    monkeypatch.setattr(db.time, "sleep", lambda _: None)
    with pytest.raises(db.requests.HTTPError):
        db.request_metadata("head", "https://example.invalid/db")
    assert len(calls) == attempts
