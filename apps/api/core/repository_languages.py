"""Estimate source languages from archive metadata for display in the project portfolio."""

from collections import Counter

# Keep display names independent of the installed scanners and their supported inputs.
_EXTENSIONS = {
    "C": "c h",
    "C++": "cc cpp cxx hpp hxx hh",
    "C#": "cs csx",
    "CSS": "css",
    "Dart": "dart",
    "Dockerfile": "dockerfile",
    "Elixir": "ex exs",
    "Go": "go",
    "Groovy": "groovy gradle",
    "HCL": "hcl tf",
    "HTML": "htm html xhtml",
    "Java": "java",
    "JavaScript": "js jsx mjs cjs es6",
    "Kotlin": "kt kts",
    "Less": "less",
    "Lua": "lua",
    "Objective-C": "m",
    "Objective-C++": "mm",
    "OCaml": "ml mli",
    "PHP": "php phtml",
    "PowerShell": "ps1 psm1",
    "Python": "py pyi pyw",
    "Ruby": "rb erb rake",
    "Rust": "rs",
    "Sass": "sass",
    "Scala": "scala sc",
    "SCSS": "scss",
    "Shell": "sh bash zsh ksh",
    "Solidity": "sol",
    "SQL": "sql",
    "Svelte": "svelte",
    "Swift": "swift",
    "TypeScript": "ts tsx mts cts",
    "Vue": "vue",
}
_BY_SUFFIX = {suffix: lang for lang, suffixes in _EXTENSIONS.items() for suffix in suffixes.split()}
_SKIP_DIRS = frozenset(
    ".git .gradle .next .nuxt .venv .yarn __pycache__ bower_components build coverage dist "
    "doc docs documentation generated generated-sources node_modules obj out pods site-packages "
    "target third-party third_party vendor venv".split()
)
_GENERATED = (
    ".min.js",
    ".min.css",
    ".bundle.js",
    ".generated.ts",
    ".g.dart",
    ".freezed.dart",
    ".g.cs",
    ".designer.cs",
    ".pb.go",
    "_pb2.py",
    "_pb2_grpc.py",
)
_CONTAINER_TAGS = {"dev", "development", "local", "test", "prod", "production", "staging", "ci"}


def _language(path: str) -> str | None:
    if "\\" in path or "\x00" in path or path[1:2] == ":":
        return None
    *dirs, name = path.lower().split("/")
    if any(d in _SKIP_DIRS or d in ("", ".", "..") for d in dirs) or name.endswith(_GENERATED):
        return None
    base, dot, tag = name.partition(".")
    if base in ("dockerfile", "containerfile") and (not dot or tag in _CONTAINER_TAGS):
        return "Dockerfile"
    if name in ("makefile", "gnumakefile"):
        return "Makefile"
    stem, _, suffix = name.rpartition(".")
    return _BY_SUFFIX.get(suffix) if stem else None


def snapshot_percentages(manifest: object) -> dict[str, float]:
    """Use only recognized files' uncompressed bytes, without reading the archived source."""
    if not isinstance(manifest, list):
        return {}
    sizes: Counter[str] = Counter()
    for entry in manifest:
        if not isinstance(entry, dict):
            continue
        path, size = entry.get("path"), entry.get("bytes")
        if isinstance(path, str) and type(size) is int and size > 0 and (lang := _language(path)):
            sizes[lang] += size
    if not sizes:
        return {}

    # Distribute 1,000 tenths of a percent by largest remainder. Keep rare languages at 0%.
    total = sizes.total()
    names = sorted(sizes, key=lambda lang: (-sizes[lang], lang))
    shares = {lang: divmod(1000 * sizes[lang], total) for lang in names}
    remaining = 1000 - sum(whole for whole, _ in shares.values())
    extras = set(sorted(names, key=lambda lang: -shares[lang][1])[:remaining])
    return {lang: (shares[lang][0] + (lang in extras)) / 10 for lang in names}
