# Devard: source-derived technical architecture

Scope: full-Docker deployment defined by `infra/production/compose.py`,
`containers.py`, `configure.py`, `starter_sonar.py`; frontend `apps/web/src`;
backend `apps/api/config`, `apps/api/core`, `services`. This is the configured
design, not a live container inventory or a production-readiness assertion.
External addresses, deployed release IDs and per-job profiles are installation inputs.

## 1. System containers and protocols

```mermaid
flowchart TB
  user["User / browser<br/>React + TypeScript"]
  git["Existing GitLab + GitLab Runner"]
  oidc["Optional OIDC provider"]
  target["Approved application / API<br/>URL and port from approved target"]
  subgraph host["Devard Docker host — full deployment"]
    web["web · Caddy<br/>React static assets + reverse proxy"]
    api["api · Uvicorn / Django / DRF<br/>Modular application"]
    fetch["fetcher · Python<br/>Exact-SHA repository import"]
    orch["orchestrator · Python<br/>Temporal worker"]
    temporal["temporal · Workflow service"]
    metrics["metrics · Python exporter<br/>Periodic file output"]
    pg[("postgres · PostgreSQL<br/>Application + Temporal databases")]
    obj["objects · Caddy<br/>TLS S3 gateway"]
    s3[("seaweed · SeaweedFS<br/>Sources and reports")]
    sr["static-runner · Python"]
    dr["dast-runner · Python"]
    rr["sonar-runner · Python"]
    wd["executor-watchdog · Python"]
    engine["Docker Engine<br/>Host Unix socket"]
    jobs["Temporary static engine containers<br/>Semgrep / Gitleaks / Syft / Grype<br/>Trivy / OSV / Checkov / CodeQL"]
    dj["Temporary DAST containers<br/>ZAP / Nuclei / Nikto + controlled gateway"]
    sj["Temporary SonarScanner container"]
    sg["sonar-gateway · Python HTTPS<br/>Allowlisted result-read endpoints"]
    sonar["devard-sonar · SonarQube"]
    spg[("devard-sonar-db · PostgreSQL")]
    boot["One-shot containers<br/>volume-init / temporal-schema<br/>migrate / initialize"]
  end
  user -->|"HTTPS 443 · HTML/JS/JSON/SSE"| web
  git -->|"HTTPS 443 · CI requests"| web
  web -->|"HTTP 8000 · API + SSE"| api
  api -->|"HTTPS · configured issuer port"| oidc
  user -->|"OIDC browser redirect · issuer URL"| oidc
  fetch -->|"HTTP(S) · configured GitLab port"| git
  api -->|"SQL/TLS 5432"| pg
  fetch -->|"SQL/TLS 5432"| pg
  orch -->|"SQL/TLS 5432"| pg
  metrics -->|"SQL/TLS 5432"| pg
  orch -->|"gRPC 7233 · workflow tasks"| temporal
  temporal -->|"SQL/TLS 5432"| pg
  api -->|"S3 HTTPS 8333"| obj
  fetch -->|"S3 HTTPS 8333"| obj
  obj -->|"S3 HTTP 8333"| s3
  sr -->|"HTTPS 443 · lease / results"| web
  dr -->|"HTTPS 443 · lease / results"| web
  rr -->|"HTTPS 443 · worker API"| web
  sr & dr & rr & wd -->|"Docker API · Unix socket"| engine
  engine -->|"create / inspect / stop"| jobs & dj & sj
  dj -->|"HTTP(S) · approved URL / port"| target
  sj -->|"HTTP 9000 · internal Sonar network"| sonar
  api -->|"HTTPS 19090 · read analysis evidence"| sg
  sg -->|"Docker exec → local HTTP 9000"| sonar
  sonar -->|"JDBC PostgreSQL 5432"| spg
  boot -.->|"Initialize volumes / schemas / application"| pg & temporal & obj
  classDef client fill:#edf1f6,stroke:#64748b,color:#172536
  classDef service fill:#e8f1ff,stroke:#2464aa,color:#153557
  classDef worker fill:#e7f6ed,stroke:#278257,color:#154b35
  classDef store fill:#fff1db,stroke:#bd811b,color:#684400
  classDef infra fill:#f0e9fb,stroke:#8250ae,color:#482660
  class user,git,oidc,target client
  class web,api,fetch,sg,sonar service
  class orch,sr,dr,rr,wd,jobs,dj,sj,metrics worker
  class pg,obj,s3,spg store
  class engine,temporal,boot infra
```

Arrows show principal data flows, not every internal socket. Startup dependencies
are detailed below. Static engines have no network; their inputs and reports are
exchanged through mounted job files. GitLab Runner and Devard runners are distinct.

## 2. Docker infrastructure

Image aliases below are exact source references, not floating image selection:
`CTRL=devard-control:<release>`, `WEB=devard-web:<release>`,
`EXEC=devard-executor:local`. `PY`, `PG`, `CADDY`, `S3`, `TEMP`, `TOOLS` resolve to
pinned digests in `infra/production/images.lock.json` (Python 3.12, PostgreSQL 16,
Caddy 2, SeaweedFS 4.55, Temporal server/admin-tools 1.32.2).
`SONAR` and `SONAR_CLI` are pinned constants in `starter_sonar.py`.

Mount abbreviations: `APP=/runtime:ro + /integrations:rw`;
`EXEC_MOUNTS=repository:ro + executor home:rw + Docker socket`.
`state/*` are protected installation configuration paths. `V` means volume/mount,
`P` means port, `HC` means an explicitly configured healthcheck; `HC —` means no
explicit healthcheck in these generators. Internal ports are not host publications.
Containers attached to multiple networks are shown once in an intersection group.

```mermaid
flowchart TB
  subgraph none["network_mode: none"]
    vi["volume-init · PY<br/>P —; HC —; one-shot<br/>V postgres, seaweed, metrics"]
  end
  subgraph backend["backend · internal"]
    pg["postgres · PG<br/>P internal 5432; V postgres data + state/postgres config/init.sql<br/>HC pg_isready: 5s / 3s / 30 retries"]
    ts["temporal-schema · TOOLS<br/>P —; HC —; one-shot<br/>V state/temporal → /etc/temporal/config"]
    tm["temporal · TEMP<br/>P internal 7233; V state/temporal config<br/>HC TCP 7233: 10s / 5s / 30 retries"]
  end
  subgraph shared["backend + outbound"]
    mi["migrate · CTRL<br/>P —; HC —; V APP; one-shot"]
    ini["initialize · CTRL<br/>P —; HC —; V APP; one-shot"]
    api["api · CTRL<br/>P internal 8000; V APP<br/>HC GET /health/ready: 15s / 10s / 10 retries; start 30s"]
    web["web · WEB / Caddy<br/>P host 80→80, 443→443 TCP; server also 443 UDP<br/>V Caddyfile, caddy-data, caddy-config; local web-tls<br/>HC —"]
    orch["orchestrator · CTRL<br/>P —; HC —; V APP"]
    fetch["fetcher · CTRL<br/>P —; HC —; V APP"]
    met["metrics · CTRL<br/>P —; HC —; V APP + metrics:/metrics"]
  end
  subgraph bridge["backend + storage"]
    ob["objects · CADDY<br/>P internal TLS 8333; alias objects.internal<br/>V state/objects:/config; HC —"]
  end
  subgraph storage["storage · internal"]
    sw["seaweed · S3<br/>P internal S3 8333; no host publication<br/>V seaweed:/data + s3.json + filer.toml; HC —"]
  end
  subgraph outbound["outbound"]
    wd["executor-watchdog · EXEC<br/>P —; V source:ro, watchdog state, Docker socket<br/>HC watchdog_ready: 5s / 3s / 3 retries"]
    sr["static-runner · EXEC<br/>P —; HC —; V EXEC_MOUNTS"]
    dr["dast-runner · EXEC<br/>P —; HC —; V EXEC_MOUNTS"]
    rr["sonar-runner · EXEC<br/>P —; HC —; V EXEC_MOUNTS"]
    sg["sonar-gateway · EXEC<br/>P host bridge-IP:19090→19090 TLS<br/>HC —; V EXEC_MOUNTS"]
  end
  subgraph sn["devard-sonar-internal · internal; created programmatically"]
    spg["devard-sonar-db · PG<br/>P internal 5432; V devard-sonar-db data<br/>HC —; installer waits with pg_isready"]
    sq["devard-sonar · SONAR<br/>P internal 9000; V data / extensions / logs<br/>HC —; installer polls /api/system/status"]
    sc["Temporary SonarScanner · SONAR_CLI<br/>Job workspace mounts; no host port<br/>No fixed Compose depends_on / HC"]
  end
  subgraph transient["Dynamically created job networks"]
    st["Static jobs · pinned per-engine images<br/>network none; job source/output mounts<br/>No host ports / Compose depends_on / HC"]
    dt["DAST jobs + gateway / optional local target<br/>Image, mounts and networks from approved configuration<br/>Target and mode determine ports; no universal fixed mapping"]
  end
  vi -->|"completed"| pg & sw
  pg -->|"healthy"| ts & mi
  ts -->|"completed"| tm
  mi -->|"completed"| ini
  tm -->|"healthy"| ini
  sw -->|"started"| ob
  ob -->|"started"| ini
  ini -->|"completed"| api
  api -->|"healthy"| web & orch & fetch & met
  wd -->|"healthy"| sr & dr & rr
  spg -.->|"installer readiness; not Compose depends_on"| sq
  sr -.->|"Docker API creates"| st
  dr -.->|"Docker API creates"| dt
  rr -.->|"Docker API creates"| sc
  classDef app fill:#e8f1ff,stroke:#2464aa,color:#153557
  classDef worker fill:#e7f6ed,stroke:#278257,color:#154b35
  classDef db fill:#fff1db,stroke:#bd811b,color:#684400
  classDef setup fill:#f0e9fb,stroke:#8250ae,color:#482660
  class api,web,orch,fetch,met,sg,sq app
  class wd,sr,dr,rr,sc,st,dt worker
  class pg,sw,ob,spg db
  class vi,ts,mi,ini,tm setup
```

Solid edges are `depends_on`: prerequisite → dependent. Dashed edges denote
installer sequencing or runtime creation. Local web ports bind to `127.0.0.1`;
server ports bind publicly. Sonar gateway binds to the configured bridge address.
Temporal and SeaweedFS have additional intra-service listeners; only the client
entry ports are shown. Portable installs can also anchor external state/source
volumes through the watchdog. Actual job images/mounts cannot be enumerated without
the selected profiles and run configuration.

## 3. Frontend structure

```mermaid
flowchart TB
  build["Build: Node + pnpm → TypeScript check + Vite<br/>apps/web/dist"]
  caddy["Production web: Caddy<br/>Static assets, no Node application server"]
  main["main.tsx<br/>React StrictMode + createRoot"]
  providers["QueryClientProvider + BrowserRouter"]
  session["App: session query / expiration handling"]
  login["Login.tsx<br/>Local credentials / optional SSO"]
  shell["Shell<br/>Header, project context, navigation"]
  routes["React Router routes"]
  global["/ → Projects<br/>/admin → SystemAdmin<br/>/profile → ProfilePage<br/>/groups → GroupsPage"]
  project["/projects/:id/:tab → Workspace<br/>home: Overview / MergeControl / members<br/>scanning: Scanning<br/>findings: Findings<br/>environments: Environments<br/>runners: Runners<br/>infrastructure: EnvironmentInfrastructure"]
  detail["/scan-runs/:id → RunPage<br/>/findings/:id → FindingContent"]
  state["React hooks: local state<br/>TanStack Query: server cache / invalidation"]
  client["api.ts + packages/contracts/client<br/>fetch, JSON/FormData, ApiError<br/>Session cookie + X-CSRFToken"]
  events["useRunEvents.ts<br/>EventSource, reconnect, Last-Event-ID<br/>REST polling fallback"]
  api["Django API /api/v1<br/>via same-origin Caddy proxy"]
  build --> caddy -->|"HTTPS 443 assets"| main
  main --> providers --> session
  session -->|"anonymous"| login
  session -->|"authenticated"| shell --> routes
  routes --> global & project & detail
  global & project & detail --> state --> client
  login --> client
  project --> events
  events -->|"invalidate queries"| state
  client -->|"HTTPS 443 → HTTP 8000"| api
  events -->|"SSE /scan-runs/:id/events"| api
  classDef ui fill:#e8f1ff,stroke:#2464aa,color:#153557
  classDef state fill:#f0e9fb,stroke:#8250ae,color:#482660
  classDef transport fill:#e7f6ed,stroke:#278257,color:#154b35
  classDef infra fill:#fff1db,stroke:#bd811b,color:#684400
  class main,providers,session,login,shell,routes,global,project,detail ui
  class state state
  class client,events transport
  class build,caddy,api infra
```

## 4. Backend structure

```mermaid
flowchart TB
  ingress["Caddy → HTTP :8000"]
  uv["Uvicorn<br/>config.asgi:application<br/>DEVARD_API_WORKERS, default 2"]
  limit["ASGI BodyLimit"]
  mw["Django middleware, in configured order<br/>Security → Session → Common → CSRF<br/>Authentication → XFrameOptions in production"]
  urls["config/urls.py<br/>Django routes → DRF APIView handlers"]
  auth["PlatformSessionAuthentication<br/>IsAuthenticated default<br/>authorization.py: project effective permissions"]
  views["Controllers / handlers<br/>views.py, project_views.py, runner_views.py<br/>environments, findings, CI / integration endpoints"]
  modules["Application/domain modules in core/<br/>execution / gates / triage / correlations<br/>environment_requests / runner_enrollment<br/>gitlab / release_publisher / sonar_execution"]
  orm["Django models + QuerySets + transactions<br/>models.py and domain model modules<br/>No separate universal repository layer"]
  pg[("PostgreSQL<br/>SQL/TLS :5432")]
  blobs["S3 object access<br/>HTTPS :8333 → Caddy → SeaweedFS"]
  integrations["Integration adapters<br/>GitLab / OIDC / Sonar / issue trackers<br/>Configured HTTP(S) endpoints"]
  fetch["Background: services/fetcher<br/>Separate process, shared application models"]
  orch["Background: services/orchestrator<br/>Temporal workflows + activities"]
  temp["Temporal service<br/>gRPC :7233 + persistent workflow DB"]
  workers["Static / DAST / Sonar workers<br/>Own credentials, API leases and reports<br/>Temporary engine processes/containers"]
  ingress --> uv --> limit --> mw --> urls --> auth --> views
  views --> modules
  views --> orm
  modules --> orm --> pg
  modules --> blobs & integrations
  fetch --> orm & blobs & integrations
  orch --> orm
  orch <-->|"gRPC :7233"| temp
  temp --> pg
  workers <-->|"HTTPS via ingress: lease / result"| views
  classDef entry fill:#e8f1ff,stroke:#2464aa,color:#153557
  classDef domain fill:#f0e9fb,stroke:#8250ae,color:#482660
  classDef worker fill:#e7f6ed,stroke:#278257,color:#154b35
  classDef storage fill:#fff1db,stroke:#bd811b,color:#684400
  class ingress,uv,limit,mw,urls,auth,views entry
  class modules,integrations domain
  class fetch,orch,temp,workers worker
  class orm,pg,blobs storage
```

This is a responsibility map, not a guarantee of strict layered dependencies.
Some API handlers access the ORM directly. Login has `AllowAny` and explicit CSRF
protection; other endpoints can define their own authentication/permission policy.

## 5. Sequence: local login and loading accessible projects

```mermaid
sequenceDiagram
  actor U as User
  participant UI as React / TanStack Query
  participant W as Caddy
  participant A as Django / DRF
  participant L as password_login.py
  participant DB as PostgreSQL
  U->>UI: Open Devard
  UI->>W: GET /api/v1/session (HTTPS 443)
  W->>A: HTTP 8000
  A-->>UI: authenticated=false, csrf_token, auth_mode
  U->>UI: Enter credentials and click Sign in
  UI->>W: POST /api/v1/session/login + CSRF
  W->>A: HTTP 8000, JSON credentials
  A->>A: CSRF, local mode and input validation
  A->>L: check_credentials(request, username, password)
  L->>DB: Read user, check/update login attempt window
  DB-->>L: User / throttle state
  L-->>A: User or rejection / retry_after
  alt Invalid credentials or throttled
    A-->>UI: 403 or 429 + Retry-After
    UI-->>U: Login error, protected workspace stays closed
  else Login accepted
    A->>A: Django login, auth_source=local
    A->>DB: Persist session, update login state
    A-->>UI: Set-Cookie + authenticated=true + new CSRF token
    UI->>W: Refetch session, GET /api/v1/projects
    W->>A: HTTP 8000, session cookie
    A->>DB: Session/user + authorized projects and role data
    DB-->>A: Accessible project data
    A-->>UI: JSON results
    UI->>UI: Cache response and render Projects
    UI-->>U: Accessible projects displayed
  end
```

Mermaid sequence diagrams use participant types rather than flowchart `classDef`.
The four structural diagrams use consistent component-type colors.

## Data path and potential bottlenecks

- React sends same-origin requests to Caddy. Django validates sessions, CSRF and
  project permissions, then accesses ORM data and evidence storage. Long scans run
  in separate workers; the UI observes progress through SSE and polling.
- PostgreSQL hosts both application and Temporal databases: shared CPU, memory,
  disk and connections are potential contention points. The separate Sonar DB
  still shares the same physical host in this deployment.
- A single Docker host is one failure domain. Scanner CPU/RAM/disk demand can
  compete with API, databases and SonarQube; Docker isolation is not host HA.
- The API defaults to two Uvicorn workers. Large reports, concurrent requests,
  SSE connections and frequent polling need load tests before selecting capacity.
- SonarQube and the read gateway add separate dependencies. The gateway uses
  container exec for selected reads; concurrency/latency should be measured.
- Several services have startup ordering but no explicit healthcheck. A started
  container is not proof of application readiness. External GitLab and target
  availability also affect completion times.
- S3 and database disk growth, retention and backup/restore throughput require
  operational planning. These are inferred risks, not measured production failures.

Exact live versions, external ports, active scanner job mounts and resource use
require the generated installation manifest and selected job profiles. No secret
runtime files were copied into this document.
