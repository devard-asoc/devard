# Contributing to Devard

For a bug report, include the version, user role, reproduction steps, expected behavior,
and sanitized diagnostic codes. Never publish secrets or private source code.

Development setup is described in docs/runbooks/local-development.md (historical Russian notes).
The principal checks are:

    uv sync --locked
    pnpm install --frozen-lockfile
    sh infra/dev/check.sh --offline
    pnpm build
    pnpm test:web

Integration tests require a separate test PostgreSQL database; see
infra/dev/check.sh --postgres. Do not run them against a production database.
Real scanner tests require a prepared integration host.

## Manual security checks for Devard

Run `bash infra/dev/devard_check.sh` in a trusted development checkout. To use
the shorter Git command, configure the alias once in this repository.

    git config --local alias.devard-check '!bash infra/dev/devard_check.sh'
    git devard-check

The command checks a local archive of `HEAD`. Commit changes before checking them.
It uses the existing Python and web dependencies, uv, Node 22 and PostgreSQL
tools (`initdb`, `pg_ctl`). The macOS development copies under `.local/` take
precedence. No GitLab token or running Devard deployment is needed.

The full run checks the Python environment against the lockfile, selected Ruff
security rules, API contracts, permissions, authentication, GitLab credential
handling, runner isolation, upload limits and web API behavior. Use
`git devard-check --tests-only` to skip the Ruff security rules. Both modes use
temporary PostgreSQL on a private Unix socket and synthetic GitLab fixtures.
The command prints the commit and writes a private log under `.local/devard-check/`.
A failed stage returns a nonzero exit code. Passing these checks covers only the
selected controls. Dependency advisories and live services are outside their scope.

### Single-project Git demo on macOS

Run `bash infra/dev/devard_check.sh --demo` to exercise one local Devard run.
The demo uses the development Python environment and temporary PostgreSQL
described above. For a fresh checkout, install the native scanner separately.

    uv venv --python 3.12 .local/devard-demo-semgrep
    uv pip install --python .local/devard-demo-semgrep/bin/python --only-binary :all: \
        semgrep==1.145.0 pydantic==2.12.5 pydantic-settings==2.12.0

The test creates a temporary Git repository and serves the simulated GitLab
protocol on loopback. Devard imports its `main` commit. Native Semgrep OSS runs
on the fixed `demo.py` example with the repository's local rules. The test
submits the actual scanner output to the Devard report parser and checks the
commit recorded on the observations. Multiple rules can match the same line.
The runner identity and container metadata belong to a test fixture. This test
does not verify a deployed runner, a GitLab instance or a release gate.

The command prints progress and saves a log under `.local/devard-check/`.
A successful test also produces a private JSON summary next to the log.
The test database and Git repository are removed on exit.

## Pull requests

In a pull request, explain the problem, resulting behavior, and validation.
Preserve project isolation, DAST approvals, and exact-SHA binding.
Errors or incomplete coverage must never become a PASS. Update contracts when changing APIs.
Do not commit credentials, runtime state, databases, or generated release archives.

Terms for accepting external contributions are not established until a project license is selected.
