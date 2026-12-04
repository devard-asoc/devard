# ADR 0024: Approved offline Trivy SBOM profile

Status: accepted for the explicitly enrolled local acceptance project.

## Decision

Trivy is a fifth **required** engine only for project IDs explicitly approved by
`APPSEC_TRIVY_PROJECT_IDS`. Other projects retain the four-engine baseline.
An enrolled project with a missing, invalid or stale profile fails admission;
it cannot silently fall back to four engines. Activation records an audit event
and advances the project security revision, invalidating earlier gate evidence.

Trivy consumes the exact accepted Syft CycloneDX artifact. It receives no source
execution permission and runs without a network, with a read-only database and
container filesystem. Its image digest, ARM64 platform, scanner version, reviewed
license, parser version, rules hash, database SHA-256, schema, source OCI digest
and build timestamp are captured in the run profile. Both runner and admission
check the database identity and a maximum age of 72 hours.

The reviewed engine is Trivy 0.76.2, image
`docker.io/aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb`.
Apache 2.0 licensing was checked against the matching source revision
`3f6334d223b52188324af3b9923b4249cd206652`; its license text is stored beside
the adapter. Database downloads happen in administrative provisioning, outside
scanner containers, against the official pinned GHCR OCI artifact. Updates,
telemetry, remote VEX and arbitrary ignore files are disabled during scanning.

## Provenance and normalization

The trusted runner wraps raw Trivy JSON with the scanner version, input SBOM
hash and database identity because the raw format does not provide enough
immutable provenance. Admission compares that envelope to the captured profile
and accepted artifact. Every component, including findings, must map by exact
BOMRef, PURL, name and version to the accepted Syft component. Unknown components
are rejected; omitted components produce partial coverage. No source line is
invented for dependency vulnerabilities. Canonical CVEs and exact component
identity deduplicate shared Grype/Trivy findings while retaining both observations.
A malformed, foreign or stale report cannot yield successful clean coverage.

## Approved scanner options

Rules and dependency severity coverage are controlled by reviewed, hash-pinned
server profiles. Browser inputs do not supply shell arguments, arbitrary rules
URLs, image names, database paths or ignore files. Full GitLab gate runs use all
required engines in the approved project profile. Manual ZIP scanner subsets and
validated relative Semgrep exclusions are preliminary scope, described in ADR
0027; they do not establish a full CI Security Gate PASS. Exclusions are not
silently applied to Gitleaks, Syft, Grype or Trivy, whose coverage remains distinct.

SonarScanner and CodeQL are not advertised as running engines: their server,
licensing and trusted execution prerequisites have not been provisioned. Adding
a checkbox without an admitted, tested engine would misrepresent coverage.

## Actual verification

The native offline engine scanned a real accepted Syft CycloneDX artifact with
two components. A required five-job platform run completed all engines with
complete coverage; vulnerable lodash 4.17.20 produced real Trivy observations,
shared exact component/CVE identities with Grype and correctly failed the gate.
Safe machine-readable evidence is stored locally in `.local/evidence/trivy.json`.
Focused tests cover envelope provenance, foreign SBOM rejection, stale database
and missing enrolled profile denial. Separate real GitLab MR/tag acceptance is
recorded in `.local/evidence/gitlab-trivy.json` when completed; these evidence
files are generated locally and are not published credentials or fixtures.
