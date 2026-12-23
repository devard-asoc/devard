<p align="center"><img src="apps/web/public/brand/devard-logo.svg" width="120" alt="Devard"></p>
<h1 align="center">Devard</h1>
<p align="center"><strong>Application security in one workspace</strong></p>
<p align="center">Application Security Orchestration & Correlation · Release Candidate</p>
<p align="center"><a href="DEPLOYMENT.txt">Deployment</a> · <a href="infra/production/OPERATOR.md">User guide</a> · <a href="https://github.com/devard-asoc/devard/releases">Download</a></p>

Devard brings source code, dependency, secret, and running application analysis together.
Teams connect projects, run security checks, triage findings, and evaluate a Security Gate
for software delivery.

## Capabilities

| Area | Capabilities |
|---|---|
| Projects and access | [GitLab and custom project folders](infra/production/OPERATOR.md#organize-projects-in-folders), organizations, access groups, project roles, administration and audit |
| SAST | Semgrep, CodeQL, SonarScanner |
| SCA / Secrets / IaC | Syft, Grype, Trivy, OSV-Scanner, Gitleaks, Checkov |
| DAST | OWASP ZAP, Nuclei, Nikto; approved targets, network boundaries, and rate limits |
| Application authentication | Bearer, Cookie, forms, OIDC, and API workflows |
| Findings | Unified inventory, source context, evidence, triage, and history |
| GitLab / CI/CD | Exact-SHA imports, pipeline checks, Security Gate, merge and release integrations |
| Runners | Project runner registration, admission, job queues, and diagnostics |

See [Devard scanner policies](docs/deployment/scanner-policies.md) for rule coverage, review guidance, and offline tests.
Scanner availability depends on the installed runtime, profiles, and supported language/build.
SonarScanner requires SonarQube. GitLab features depend on the server edition and configuration.

## How it works

**Project → source snapshot or approved target → runners → scanners → Findings → Security Gate**

1. An administrator creates the workspace, users, and role assignments.
2. The team connects GitLab and project runners.
3. Developers run static analysis and inspect findings.
4. For DAST, the requester describes the target, authentication, scanners, and API workflow.
5. A Security Approver approves network and API boundaries. A runner checks connectivity.
6. The team runs checks, triages risks, and evaluates the gate.

Connecting GitLab does not automatically block direct merges or releases.
GitLab-side enforcement must be configured and verified separately.

### Static analysis in the workspace

Open **Scanning → Static Analysis** and choose how to start the check.

| Path | What it does |
|---|---|
| Manual | Upload a ZIP archive or choose an allowed GitLab branch, a commit from its history, or a merge request. Review the available project profiles before submitting. |
| GitLab CI | Manage pipeline integration, identity settings, Security Gate and release checks. |

When connecting a repository, load branches from GitLab and select the ones to allow.
Previewing the names does not store the token. Saving an existing connection preserves
its scope unless the operator edits the selection. The manual picker lists only
supported, allowed branches returned by GitLab. If GitLab confirms that the repository
is empty, Devard hides the import form. A configured default branch may not exist yet.
After the first commit, refresh the branch list without reconnecting the repository.
If a selected branch has disappeared, Devard rejects the request before queueing an import.

Choosing a historical commit creates a preliminary check when submitted. Its result
cannot authorize a merge of the current head. Changing branches clears the previous
SHA. Connecting a repository alone does not start a scan, grant access to a runner
or change GitLab CI. Actual coverage depends on the project policy, available
workers, licensed integrations and the files in the selected revision.

## Architecture

[![Devard Docker architecture by OSI layer, with runners, scanner jobs and storage](docs/architecture/devard-system-architecture.svg)](docs/architecture/devard-system-architecture.svg)

[Full-size diagram in English](docs/architecture/devard-system-architecture.svg) · [Russian version](docs/architecture/Devard_OSI_RU.svg)

The control plane manages project permissions, immutable scan context and delivery decisions.
Project-scoped workers execute isolated scanners; GitLab CI and optional SSO are external integrations.
See the [architecture guide](docs/architecture/README.md) or download the
[interactive offline HTML](docs/architecture/Devard_System_Architecture.html) for component details,
scan flows, roles and deployment boundaries.

## Deployment options

All existing methods remain available. Choose from the [deployment guide](docs/deployment/README.md):

| Method | Command | Scope |
|---|---|---|
| [Full Docker, no VM](docs/deployment/containers.md) | `./devard docker up --domain DOMAIN` | Control plane, project workers, scanner containers and Sonar; Linux host requirements apply |
| Native full stack (existing default) | `sudo ./devard up --domain DOMAIN` | Ubuntu 24.04 / Debian 13 + Docker; all starter engines |
| Control-plane-only Compose | `./devard up --control-plane-only --domain DOMAIN` | Control plane; isolated workers configured separately |
| Kubernetes / Helm | See [Helm guide](docs/deployment/kubernetes.md) | Control plane; current single-node constraints apply |
| Optional VM appliance in Docker | `./devard appliance up --domain DOMAIN` | Full starter in an unprivileged guest VM; no host packages |

The appliance is an **additional method**, not a replacement for native/Compose/Helm.
It needs Linux Docker Engine (amd64/arm64), about 20 GB RAM, 120 GB free disk,
Internet access and a real DNS hostname with inbound 80/443. Software emulation is
slower than native execution; KVM is optional. Guest lifecycle was tested, but full
all-scanner acceptance in this packaging is not yet complete.

## Quick start

For the full application and starter scanners **in Docker, without a guest VM**,
install Docker, extract the source/release and enter its directory. For local use:

```sh
./devard docker up
```

**Behind a corporate proxy?** Docker Engine must be able to pull images.
For installation downloads, the launcher reads `HTTP_PROXY`, `HTTPS_PROXY`
and `NO_PROXY` (also lowercase). To supply a single proxy, run
`DEVARD_PROXY=http://proxy.example.com:3128 ./devard docker up`.
Use `./devard docker doctor` with the same environment to diagnose download
failures. See [corporate proxies and TLS inspection](docs/deployment/containers.md#corporate-proxies-and-tls-inspection)
for daemon settings, CA certificates and required destinations.

Open `https://devard.localhost` after bootstrap. Export and trust the local public
CA once in your browser/OS with `./devard docker ca > devard-ca.crt`.
Local mode exposes web ports only on loopback. For a shared server, point your DNS
hostname at it, allow inbound TCP 80/443, then run:

```sh
./devard docker up --domain security.your-company.tld
```

Replace the example hostname with yours. The installer builds containers and downloads
scanner images, rules and databases; internet access is required. Open
`https://security.your-company.tld` after installation and obtain the initial login with:

```sh
./devard docker credentials
```

Password login is the default; SSO is optional and GitLab is not installed.
The starter prepares the first project and its workers. Repository connections,
application build settings and DAST target approvals remain project-specific.

**Host requirements:** a Linux-container Docker daemon with BuildKit, the Buildx plugin, a local Unix socket and cgroup v2;
recommended 8 CPU cores, 20 GiB RAM and 120 GiB free disk. SonarQube needs
`vm.max_map_count >= 524288`; ARM64 also needs amd64 binfmt support for SonarScanner.
The operator needs permission to use Docker. This is not a guarantee of compatibility
with every Linux distribution or host configuration. See the
[full Docker guide](docs/deployment/containers.md) for prerequisites and validation limits.

```sh
./devard docker status
./devard docker logs
./devard docker check
./devard docker stop
```

Run the same `docker up` command to resume. Keep the installation directory in place
and preserve `/var/lib/devard` (portable mode uses Docker volumes); see the guide
for Docker Desktop/WSL2 support, validation limits, paths and upgrades.
Do not start multiple deployment methods on the same ports or state directory.

The existing native command remains `sudo ./devard up --domain DOMAIN`.
The VM appliance is optional and is selected explicitly with `./devard appliance up`.

[Full Docker installation](docs/deployment/containers.md) ·
[Native installation](docs/deployment/single-host.md) ·
[Optional appliance](docs/deployment/portable.md) ·
[Adding nodes](docs/deployment/scaling.md)

## Documentation

- [System architecture — diagram, flows and roles](docs/architecture/README.md)
- [Deployment and upgrades](infra/production/README.md)
- [User and administrator guide, including workflows](infra/production/OPERATOR.md)
- [Runner setup](infra/production/RUNNERS.md)
- [Verification and limitations](infra/production/VERIFICATION.md)
- [Contributing](CONTRIBUTING.md) · [Security reporting](SECURITY.md)

Historical engineering notes and acceptance logs under docs/ retain their original language.
The application UI currently contains Russian labels; translating this documentation does not
change the application language.

## Status

**Release Candidate. Full production readiness has not been established.**

Real static scanners, GitLab CI, Sonar, Devard SSO, DAST, and HTTPS Form/Bearer/Cookie
workflows were exercised on a separate archive installation.
[Verification notes](infra/production/VERIFICATION.md) distinguish tested behavior from limitations.

Remaining checks include target-application DAST OIDC, direct-release enforcement,
failure recovery, and sustained load. Partial Nuclei/Nikto coverage is not treated as a clean result.
Implementation or automated tests do not establish acceptance of every integration or language.

## Licensing

An open-source license for Devard's own code has not yet been selected.
A public repository does not by itself grant a permissive license.
Third-party components retain their own terms: [THIRD_PARTY.md](THIRD_PARTY.md).
