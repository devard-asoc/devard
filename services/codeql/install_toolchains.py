"""Install the verified Linux/arm64 tool archives next to the CodeQL bundle."""

import argparse
import hashlib
import os
import shutil
import tempfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BASE = {
    "kotlin": "https://github.com/JetBrains/kotlin/releases/download/v2.3.21/",
    "rust": "https://static.rust-lang.org/dist/2026-11-12/",
    "javascript": "https://nodejs.org/dist/v22.23.3/",
    "go": "https://go.dev/dl/",
    "csharp": "https://dotnetcli.blob.core.windows.net/dotnet/Sdk/8.0.428/",
}


def install(directory, architecture="arm64"):
    from services.runner.runtime import retry

    from .distribution import tools_for
    directory.mkdir(parents=True, exist_ok=True)

    def one(item):
        lang, (name, algorithm, digest) = item
        path = directory / name
        if path.exists():
            with path.open("rb") as stream:
                if hashlib.file_digest(stream, algorithm).hexdigest() == digest:
                    return
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as target:
            temporary = Path(target.name)
        try:
            with urllib.request.urlopen(BASE[lang] + name, timeout=120) as response:
                with temporary.open("wb") as output:
                    shutil.copyfileobj(response, output)
            with temporary.open("rb") as stream:
                if hashlib.file_digest(stream, algorithm).hexdigest() != digest:
                    raise ValueError(f"Checksum mismatch for {name}")
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)

    items = tools_for(architecture).items()
    with ThreadPoolExecutor(len(items)) as pool:
        list(pool.map(lambda item: retry(one, item), items))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    install(parser.parse_args().directory)
