# Devard system architecture

Devard is a project-oriented Application Security Orchestration & Correlation system.
It binds source snapshots or approved application targets to scanner profiles, execution
evidence, findings and delivery decisions. This document describes the implemented
logical design, not a claim that every deployment or integration has passed acceptance.

[![Devard Docker architecture by OSI layer, with runners, scanner jobs and storage](devard-system-architecture.svg)](devard-system-architecture.svg)

- Open the full-size architecture diagram in [English](devard-system-architecture.svg) or [Russian](Devard_OSI_RU.svg).
- [Illustrated architecture maps in Russian · PDF](Devard_Maps_RU.pdf) and [standalone system map · SVG](Devard_Map_RU.svg)
- [Russian architecture handbook · PDF, 27 sections](Devard_Architecture_RU.pdf)
- [Interactive, offline HTML](Devard_System_Architecture.html): component details,
  keyboard navigation, zoom, search, light/dark themes, SVG export and print/PDF.
  Download the HTML and open it locally; GitHub displays HTML source rather than
  executing the document.
- [Infrastructure HTML](Devard_Infrastructure.html): single-host Docker topology,
  four visual views: React frontend internals, Django backend internals,
  Docker services/networks and a responsibility overview. The technical views
  distinguish build-time tools, browser code, persistent services and temporary jobs. Select a block for its responsibilities.
- [Technical Mermaid diagrams](Devard_Technical_Mermaid.md): five source-derived
  diagrams covering containers/protocols, Docker configuration, frontend, backend
  and the local-login sequence.
- [Verification evidence and open gates](../../infra/production/VERIFICATION.md).

## How to read the document

Updated 06 December 2026. Start with the plain-language overview, select nodes in
the logical diagram, then use the Docker host map and container inventory to match
responsibilities to running services. The static and dynamic flows explain the
request-to-result path; the glossary distinguishes run/job/attempt, findings/Gate
and GitLab Runner/Devard Runner. The document works offline without external fonts
or scripts. Search, keyboard selection, zoom, theme switching and print/PDF are
available. The SVG export contains the logical diagram; print the HTML for the
complete explanatory document.

Devard is a modular core with separate executor services, not a set of independently
owned business microservices. Container separation is distinct from a physical
host boundary or an authorization decision.

## Component-to-code map

| Component | Implementation | Responsibility |
|---|---|---|
| Web workspace | [apps/web/src](../../apps/web/src) | Project context, requests, scanning, findings, role-aware controls |
| API | [apps/api/core](../../apps/api/core) | Authentication, permissions, approval revisions, job/result validation and audit |
| Authorization | [authorization.py](../../apps/api/core/authorization.py) | Default-deny, additive project roles, bounded group inheritance, global system administrator |
| OIDC login | [oidc.py](../../apps/api/core/oidc.py) | Server-side authorization-code flow, PKCE and issuer/subject binding |
| Source ingestion | [services/fetcher](../../services/fetcher) | Approved GitLab imports into exact-SHA snapshots |
| Orchestration | [services/orchestrator](../../services/orchestrator) | Temporal workflows advancing durable run state |
| Static workers | [services/runner](../../services/runner) | Authenticated leasing, scanner isolation, bounded evidence collection |
| CodeQL | [services/codeql](../../services/codeql) | Language detection, extraction/build and analysis execution |
| DAST | [services/dast](../../services/dast) | Target boundaries, authentication, workflows, ZAP/Nuclei/Nikto execution |
| Sonar | [services/sonar](../../services/sonar) | Analysis submission, result retrieval and revision binding |
| Docker adapter | [services/containers](../../services/containers) | Sibling containers, deadlines, installation-scoped watchdog |
| Findings and Gate | [execution.py](../../apps/api/core/execution.py), [gates.py](../../apps/api/core/gates.py) | Normalize evidence, retain observations, evaluate coverage and policy |
| GitLab CI client | [appsec_gate.py](../../integrations/gitlab/appsec_gate.py) | Submit exact pipeline context, poll bounded verdict, fail CI on rejection |
| Deployment | [compose.py](../../infra/production/compose.py), [containers.py](../../infra/production/containers.py) | Ingress, storage, TLS, control plane and optional full Docker workers |
| Recovery | [backup.py](../../infra/ops/backup.py) | Consistent database/object backup, isolated restore and Gate replay |

## Static analysis and CI flow

```mermaid
sequenceDiagram
    participant User as Developer / GitLab CI
    participant API as Devard API
    participant Fetch as Source fetcher
    participant Store as PostgreSQL + S3
    participant T as Temporal / orchestrator
    participant W as Project worker
    participant S as Scanner container
    User->>API: Source request / exact pipeline context
    API->>Fetch: Approved source import
    Fetch->>Store: Exact-SHA snapshot + hash
    API->>T: Persist and advance scan run
    W->>API: Authenticate, heartbeat and lease job
    API-->>W: Immutable input + pinned profile
    W->>S: Execute with limits and deadline
    S-->>W: Native report and diagnostics
    W->>API: Submit bounded report; finalize attempt
    API->>Store: Findings, artifacts, coverage and history
    User->>API: Evaluate / poll Security Gate
    API-->>User: PASS / FAIL / ERROR with bound context
```

The eight-engine static worker runs Semgrep, Gitleaks, Syft, Grype, Trivy, OSV,
Checkov and CodeQL where applicable. SonarScanner is a separate execution path backed
by SonarQube. A scan can finish successfully while Gate fails because real findings
violate policy. An unsupported input or partial scan must not masquerade as complete
zero-finding coverage. GitLab Runner executes CI jobs; Devard workers execute security
jobs. They are different programs with different credentials and responsibilities.

## DAST target lifecycle

1. The initiator proposes the application URL, ownership justification, scanners,
   intensity, authentication and optional API workflow.
2. The Security Approver defines the network/API boundaries and allows or rejects
   the requested scope with an auditable reason. Infrastructure must be compatible.
3. Only after scope approval does the assigned worker test connectivity, TLS and
   authentication. Successful verification makes the unchanged target reusable.
4. Scanners run inside the approved scope. API workflows can extract response values,
   validate assertions and execute explicit cleanup steps; actual substituted values
   remain subject to request boundaries.
5. Changes affecting scope or credentials require renewed approval. Evidence retains
   execution status, coverage and the relevant configuration revision.

Baseline, approved workflow execution and Active testing are different permissions.
A method/path allowlist cannot prove that an operation is safe in business terms.
Use an application test identity or tenant to enforce data-level isolation.

## Access model

ASOC Administrator has global project permissions. Organization and Group Owners
administer namespaces; that ownership alone does not expose every project's source.
Direct and inherited project roles combine additively:

| Project role | Principal capabilities |
|---|---|
| Viewer | Read project, findings, runs, reports and Gate |
| Developer | Viewer + source/log/artifact access, static scans, comments, assignment, waiver requests, runner registration |
| Security Analyst | Developer + triage, DAST, target/profile editing, application authentication-profile use |
| Maintainer | Developer + integrations, credentials, settings, ordinary membership, runner admission, DAST, merge/release actions |
| Owner | Maintainer + privileged project membership and archive permission |
| Security Approver | Viewer + target approval, waiver decisions and delivery Hold |

Maintainer/Owner do not automatically acquire Analyst triage or `authprofile:use`.
Registration does not imply runner admission. Target approval does not imply runner
administration. Business separation rules remain in addition to permissions.

## Data and trust boundaries

- PostgreSQL stores project identities, approval revisions, jobs, findings, policy
  decisions and audit. Temporal uses persistent workflow storage.
- S3-compatible storage holds source archives and raw reports. Source context is
  read from the captured snapshot, not the current moving branch.
- SonarQube has its own database; its analysis is not just an executable in the
  eight-engine worker.
- Integration credentials, signing keys and runner identities are protected runtime
  configuration, not release source or database-backup plaintext payloads.
- Scanner containers are temporary, bounded and separate from the API. Static engines
  have no network. Existing application targets are accessed through a controlled
  gateway; local targets use isolated Docker networking.
- Docker socket access gives worker management host-administrator authority. Container
  non-root users do not remove that authority. Use dedicated executor hosts for a
  stronger trust boundary; sharing a daemon is not hard multi-tenant isolation.

## Deployment variants

| Variant | Runtime | Scope / limitation |
|---|---|---|
| Full Docker | `./devard docker up` (local) or `--domain DOMAIN` (server) | Sibling services, starter workers and SonarQube; no nested VM |
| Native full stack | `sudo ./devard up --domain DOMAIN` | Host preparation and existing isolated runtime path |
| Control-plane Compose | `./devard up --control-plane-only --domain DOMAIN` | Executors configured separately |
| Optional appliance | `./devard appliance up --domain DOMAIN` | QEMU guest inside Docker; separate acceptance status |
| Kubernetes / Helm | Helm chart and operator configuration | Does not automatically establish multi-node execution or HA |

See the [deployment matrix](../deployment/README.md) for prerequisites. Local mode uses loopback HTTPS and a generated CA; shared-server mode uses a real
domain. TLS, resource sizing, supported CPU/kernel configuration and independent
recovery planning remain required. The current single-host acceptance is not a universal Linux
compatibility guarantee.

## Design references

The supplied SQB PULSE HTML informed the left-to-right zones and explicit boundaries.
The [SAST/DAST pipeline reference](https://github.com/noahwilliamshaffer/DAST-SAST-Security-Testing-Pipeline)
informed the presentation of input, engines, aggregation and results. The diagrams
and implementation mapping here describe Devard; tools and deployment claims from
those examples are not imported as Devard capabilities.
