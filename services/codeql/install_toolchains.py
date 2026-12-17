"""Install the verified Linux tool archives next to the CodeQL bundle."""

import argparse
from pathlib import Path

from .archives import fetch_archive
from .distribution import tools_for

BASE = {
    "kotlin": "https://github.com/JetBrains/kotlin/releases/download/v2.3.21/",
    "rust": "https://static.rust-lang.org/dist/2026-11-12/",
    "javascript": "https://nodejs.org/dist/v22.23.3/",
    "go": "https://go.dev/dl/",
    "csharp": "https://dotnetcli.blob.core.windows.net/dotnet/Sdk/8.0.428/",
}


def install(directory, architecture="arm64"):
    directory.mkdir(parents=True, exist_ok=True)
    for lang, (name, algorithm, digest) in tools_for(architecture).items():
        fetch_archive(BASE[lang] + name, directory / name, algorithm, digest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    install(parser.parse_args().directory)
