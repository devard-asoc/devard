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

## Pull requests

In a pull request, explain the problem, resulting behavior, and validation.
Preserve project isolation, DAST approvals, and exact-SHA binding.
Errors or incomplete coverage must never become a PASS. Update contracts when changing APIs.
Do not commit credentials, runtime state, databases, or generated release archives.

Terms for accepting external contributions are not established until a project license is selected.
