"""Fetch pinned public CodeQL archives, including multi-gigabyte bundles."""

import hashlib
import tempfile
import time
from pathlib import Path

import requests


def fetch_archive(url, path, algorithm, digest, *, limit=4 * 1024**3):
    """Publish only verified files. Partial downloads belong to this invocation."""
    if path.is_file():
        with path.open("rb") as source:
            if hashlib.file_digest(source, algorithm).hexdigest() == digest:
                return

    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        partial = Path(tmp) / path.name
        total = None
        for attempt in range(3):
            offset = partial.stat().st_size if total and partial.exists() else 0
            headers = {"Accept-Encoding": "identity"}
            if offset:
                headers["Range"] = f"bytes={offset}-"
            try:
                with requests.get(url, headers=headers, stream=True, timeout=(20, 120)) as response:
                    response.raise_for_status()
                    if response.status_code == 200:
                        # A proxy may ignore Range. Restart without appending duplicate bytes.
                        offset = 0
                        length = response.headers.get("Content-Length")
                        if length is not None and (not length.isdecimal() or len(length) > 20):
                            raise ValueError(f"Invalid archive length for {path.name}")
                        total = int(length) if length is not None else None
                    elif (
                        response.status_code != 206
                        or not offset
                        or response.headers.get("Content-Range")
                        != f"bytes {offset}-{total - 1}/{total}"
                    ):
                        raise ValueError(f"Unexpected archive response for {path.name}")
                    if response.headers.get("Content-Encoding", "identity") != "identity":
                        raise ValueError(f"Unexpected archive encoding for {path.name}")
                    if total is not None and total > limit:
                        raise ValueError(f"Download exceeds size limit for {path.name}")
                    with partial.open("ab" if offset else "wb") as output:
                        for chunk in response.iter_content(1024 * 1024):
                            if output.tell() + len(chunk) > (limit if total is None else total):
                                raise ValueError(f"Download exceeds size limit for {path.name}")
                            output.write(chunk)
                        if total is not None and output.tell() < total:
                            raise requests.ConnectionError("Incomplete download")
                break
            except requests.RequestException as exc:
                # Never expose proxy credentials, signed redirects or raw exception chains.
                status = exc.response.status_code if exc.response is not None else None
                reason = f"HTTP {status}" if status else type(exc).__name__
                if isinstance(exc, requests.exceptions.SSLError):
                    reason = "TLS verification failed, check the installation CA"
                    retry = False
                elif status:
                    retry = status in {408, 429, 500, 502, 503, 504}
                else:
                    retry = isinstance(
                        exc,
                        (
                            requests.Timeout,
                            requests.ConnectionError,
                            requests.exceptions.ChunkedEncodingError,
                        ),
                    )
                if not retry or attempt == 2:
                    raise RuntimeError(f"Cannot download {path.name} ({reason})") from None
                print(f"Retrying {path.name} ({attempt + 2}/3, {reason})", flush=True)
                time.sleep(2**attempt)

        with partial.open("rb") as source:
            if hashlib.file_digest(source, algorithm).hexdigest() != digest:
                raise ValueError(f"Checksum mismatch for {path.name}")
        partial.replace(path)
