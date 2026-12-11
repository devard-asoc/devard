# Image generation prompts

Generated using the built-in image_gen tool. Reference: user-supplied Devard infographic. These raster illustrations summarize the architecture; exact wiring and configuration are documented in ../Devard_Technical_Mermaid.md.

## Platform

Use case: infographic-diagram. Create a high-resolution landscape 16:9 infographic, ideally 3840x2160, about Devard. The attached image is a STYLE reference only. Match its polished white background, lower-left flowing blue wave, oversized navy and bright blue gradient headline, elegant rounded service cards with simple technology icons and soft dimensional shadows, fine dotted orthogonal arrows, colored numbered badges. English only, accurate short readable labels, no invented infrastructure, no decorative illegible microtext. Top right small white technology logo strip: React, TypeScript, Django, Docker, PostgreSQL, Temporal. Layout left 25% for title and numbered legend, middle 55% for technical diagram, right 20% for callouts. Keep generous whitespace and perfectly readable type. Image 1 of a coordinated pair. Exact headline "DEVARD ARCHITECTURE"; subtitle "From React frontend to Docker scanners". Left column exactly five layers, colored icons and numbered 1–5:
1 FRONTEND — React · TypeScript · TanStack Query · SSE
2 API & AUTH — Caddy · Django/DRF · Session · OIDC
3 ORCHESTRATION — Temporal · Exact-SHA fetcher
4 SCAN RUNNERS — Static · DAST · Sonar · Docker socket
5 STORAGE — PostgreSQL · SeaweedFS · Sonar DB.
Central diagram explicit cards and precise labeled arrows, top to bottom:
Browser / React → Caddy web / HTTPS 443 → Django API / HTTP 8000.
API → PostgreSQL / SQL-TLS 5432.
API → objects / Caddy TLS 8333 → SeaweedFS / S3 8333.
External GitLab → fetcher / exact-SHA → PostgreSQL and SeaweedFS.
orchestrator ↔ Temporal / gRPC 7233 → PostgreSQL.
Three runner cards static-runner, dast-runner, sonar-runner connect bidirectionally to Caddy with shared "API leases / results" line.
Runner trio → Docker Engine / Unix socket → one compact card "Temporary scanner containers", with subtitle "Static · DAST · SonarScanner — see panel 2".
Use dotted Docker-host boundary excluding browser and GitLab; local files no need displayed.
Right callout 1 "Scan Run Flow": Import exact-SHA → Start Temporal workflow → Run scanner containers → Upload results → Show findings.
Right callout 2 "Login Flow": GET session → POST login + CSRF → Rate limit check → Session cookie → Load projects.
Small footer "01 / Platform architecture". All layer numbers correspond to colored number badges on central components. Do not add Redis, Kafka, Celery, Kubernetes, or unrelated components. Do not merge Temporal service with orchestrator process.

### Correction pass

Edit the attached Devard infographic, preserve all typography, 16:9 composition, colors, icons, cards, callouts and all text. Correct only diagram wiring and Docker-host boundary for technical accuracy. 1 Move top of dotted Docker-host boundary upward so Caddy web is INSIDE it; Browser and External GitLab remain outside. 2 The horizontal dotted 'API leases / results' bus from three runners must connect upwards to Django API, NOT PostgreSQL. Route through free space right of Django API, join its right edge before database arrow; never touch PostgreSQL or its SQL arrow. 3 Remove fetcher-to-orchestrator vertical arrow. Remove fetcher-to-Django API arrow. Instead route fetcher to PostgreSQL as a separate clear dotted line with label 'metadata', and retain fetcher to objects for source storage. 4 Orchestrator ↔ Temporal gRPC 7233 must remain bidirectional; Temporal → PostgreSQL remains. 5 Runner trio → Docker Engine is directional downward to Engine; Docker Engine → Temporary scanner containers remains. Everything else identical, no new components.

## Docker and scanners

Use case: infographic-diagram. Create panel TWO of the Devard architecture infographic in the exact visual style of the attached panel: white background, blue and purple wave lower left, large navy DEVARD and blue gradient ARCHITECTURE heading, white rounded panels with dimensional colored service cards, simple technology icons, dotted orthogonal connectors. High resolution landscape 16:9, ideally 3840x2160. All text English, crisp typography, no typos. Match the attached image's visual language but use the following new content, do not replicate its layout content. Title "DEVARD ARCHITECTURE". Subtitle "Docker containers and scanner execution". Top-right logo strip React, TypeScript, Django, Docker, PostgreSQL, Temporal.
Left 23%: five numbered short blocks:
1 PROJECT RUNNERS — Static · DAST · Sonar
2 DOCKER ENGINE — Unix socket · Sibling containers
3 STATIC SCANNERS — Pinned tools · Network none
4 APPLICATION TESTS — Approved DAST · Sonar analysis
5 EVIDENCE — Reports · Findings · Persistent data
Center 57% explicit hierarchy:
Top small "Caddy API / HTTPS 443" card connects with bidirectional dotted 'lease / results' bus to a row of exactly three cards "static-runner", "dast-runner", "sonar-runner".
All three runners point DOWN through 'Unix socket' to one large Docker Engine card.
Separate small "executor-watchdog" card with dotted arrow to Docker Engine labeled "Expired job cleanup" (it cleans jobs, not business workflow).
Docker Engine fans out downward into three boxed lanes:
STATIC lane green: "Temporary static containers"; inside two neat columns of scanner names, exactly "Semgrep", "Gitleaks", "Syft", "Grype", "Trivy", "OSV", "Checkov", "CodeQL". Bottom tiny label "network: none".
DAST lane orange: "Temporary DAST containers"; exactly "ZAP", "Nuclei", "Nikto". Down arrow labeled "Controlled gateway" to "Approved application" card outside a dotted host boundary.
SONAR lane purple: "SonarScanner" arrow down labeled "HTTP 9000" to separate permanent "SonarQube" card, arrow down labeled "SQL 5432" to "sonar-db" database cylinder.
At right of SONAR lane but within center diagram, compact distinct chain "Django API" → "sonar-gateway / HTTPS 19090" → SonarQube, latter arrow label "Read via Docker exec". Keep this readable; route it as a horizontal bottom strip if needed. Do not confuse SonarScanner submission with gateway result reads.
Right 20% stack two callouts:
"Security" green callout, exact bullets:
"Static: network none"
"DAST: approved targets only"
"Sonar: read via gateway"
"API and scan jobs: no Docker socket"
"Docker socket: trusted management"
"Container lifecycle" blue callout:
"Lease job → Start container → Collect reports → Submit results → Remove job container"
Footer "02 / Docker execution". Color number badges match left layers. No invented components, no Kubernetes, no Kafka, no Redis. Keep all cards and text uncropped. Separate temporary scanner jobs from persistent SonarQube and database with a visible pale band labeled "Persistent Sonar services".

