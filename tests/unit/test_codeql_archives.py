import hashlib
import traceback
from unittest.mock import Mock

import pytest
import requests

from services.codeql import archives, install_toolchains

URL = "https://example.invalid/source"
BODY = b"abcdefgh"
DIGEST = hashlib.sha256(BODY).hexdigest()


def response(status, *chunks, **headers):
    obj = requests.Response()
    obj.status_code = status
    obj.headers.update(headers)
    obj.url = URL + "?signed=secret"
    obj.close = Mock()

    def stream(_):
        for chunk in chunks:
            if isinstance(chunk, Exception):
                raise chunk
            yield chunk

    obj.iter_content = stream
    return obj


@pytest.fixture
def get(monkeypatch):
    getter = Mock()
    monkeypatch.setattr(archives.requests, "get", getter)
    monkeypatch.setattr(archives.time, "sleep", lambda _: None)
    return getter


@pytest.mark.parametrize("resume", [True, False])
def test_retry_download_resumes_or_restarts_and_caches(tmp_path, get, resume):
    path = tmp_path / "bundle"
    get.side_effect = [
        response(
            200, BODY[:3], requests.exceptions.ChunkedEncodingError(), **{"Content-Length": "8"}
        ),
        response(206, BODY[3:], **{"Content-Range": "bytes 3-7/8"})
        if resume
        else response(200, BODY),
    ]
    archives.fetch_archive(URL, path, "sha256", DIGEST)
    archives.fetch_archive(URL, path, "sha256", DIGEST)
    assert get.call_count == 2
    assert get.call_args.kwargs["headers"]["Range"] == "bytes=3-"
    assert path.read_bytes() == BODY
    assert list(tmp_path.iterdir()) == [path]


def test_language_toolchain_retry_preserves_sha512(tmp_path, get, monkeypatch):
    digest = hashlib.sha512(BODY).hexdigest()
    monkeypatch.setattr(
        install_toolchains, "tools_for", lambda _: {"csharp": ("sdk.tar.gz", "sha512", digest)}
    )
    get.side_effect = [response(503), response(200, BODY)]
    install_toolchains.install(tmp_path, "amd64")
    assert (tmp_path / "sdk.tar.gz").read_bytes() == BODY


@pytest.mark.parametrize(
    ("failure", "attempts"),
    [
        (requests.exceptions.ProxyError("http://user:secret@proxy"), 3),
        (requests.exceptions.SSLError("secret"), 1),
        (response(407), 1),
        (response(404), 1),
    ],
)
def test_failure_is_bounded_and_redacted(tmp_path, get, failure, attempts, capsys):
    get.side_effect = [failure] * attempts
    with pytest.raises(RuntimeError, match="Cannot download bundle") as error:
        archives.fetch_archive(URL, tmp_path / "bundle", "sha256", DIGEST)
    assert "secret" not in "".join(traceback.format_exception(error.value))
    assert "secret" not in capsys.readouterr().out
    assert get.call_count == attempts
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "sequence",
    [
        [response(200, b"untrusted")],
        [response(200, b"wrong")],
        [response(200, BODY[:3], **{"Content-Length": "8"}), response(206, BODY[3:])],
        [response(200, BODY, **{"Content-Length": "11"})],
    ],
)
def test_fail_closed_without_overwriting_existing_file(tmp_path, get, sequence):
    path = tmp_path / "bundle"
    path.write_bytes(b"old")
    get.side_effect = sequence
    with pytest.raises(ValueError):
        archives.fetch_archive(URL, path, "sha256", DIGEST, limit=8)
    assert path.read_bytes() == b"old"
    assert list(tmp_path.iterdir()) == [path]
