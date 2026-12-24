import {labelTable, msg, severityLabel} from './i18n';
import { policyKind, PolicyNotice, SastRatings } from "./ScannerPolicies";
import React, { useState } from "react";
import { SourceCode } from "./SourceCode";
import { FindingComments } from "./FindingComments";
import { FindingSummary } from "./FindingSummary";
import { FindingRules } from "./FindingRules";
import { FindingKnowledgeShortcut } from "./FindingKnowledge";
import type { FindingEnrichment as Enrichment } from "../../../packages/contracts/client";
import { useQuery } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { api, type Detail } from "./api";
import { TriagePanel } from "./TriagePanel";
import { FindingLifecyclePanel } from "./FindingLifecyclePanel";
import { CorrelationPanel } from "./CorrelationPanel";
import { FindingJiraPanel } from "./FindingJiraPanel";
import { FindingIssuePanel } from "./IssueTrackerPanel";
import { WaiverPanel } from "./WaiverPanel";
import { AdvisoryPanel } from "./AdvisoryPanel";
import { DependencyEvidence } from "./DependencyEvidence";

const EnrichmentDetails = React.lazy(() =>
  import("./FindingEnrichment").then((module) => ({
    default: module.FindingEnrichment,
  })),
);

const enrichmentTabs = labelTable(() => ([
  ["overview", msg("Описание и исправление")],
  ["risk", msg("Приоритет и SLA")],
  ["coverage", msg("Покрытие")],
] as const));
const tabs = labelTable(() => ([
  ["evidence", msg("Код и доказательства")],
  ...enrichmentTabs,
  ["triage", msg("Триаж")],
  ["history", msg("История и связи")],
]));

export function FindingContent({ id }: { id: string }) {
  const finding = useQuery({
    queryKey: ["finding", id],
    queryFn: () => api<Detail>("/findings/" + id),
  });
  const f = finding.data;
  return (
    <>
      {finding.error && (
        <p role="alert" className="error">
          {finding.error.message}
        </p>
      )}
      {finding.isPending ? (
        <p>{msg("Загрузка…")}</p>
      ) : (
        f && <FindingBody key={f.id} f={f} />
      )}
    </>
  );
}

function FindingBody({ f }: { f: Detail }) {
  const kind = policyKind(f);
  const [params] = useSearchParams();
  const run = params.get("run_id");
  // Ask for the selected scan before the server truncates the history.
  // Dynamic and personal checks have separate run identifiers.
  const preferredRun = f.occurrences.length ? run : null;
  const [tab, setTab] = useState("evidence");
  const overviewTab = React.useRef<HTMLButtonElement>(null);
  const { data, error } = useQuery({
    queryKey: ["finding-enrichment", f.id, ...(preferredRun ? [preferredRun] : [])],
    queryFn: () =>
      api<Enrichment>(
        "/findings/" + f.id + "/enrichment" +
          (preferredRun ? "?evidence_run_id=" + encodeURIComponent(preferredRun) : ""),
      ),
  });
  return (
    <>
      <div className="eyebrow">{msg("FINDING ·")} {f.id.slice(0, 8)}</div>
      <h1 id="finding-title">{f.title}</h1>
      <p>
        <span className={"badge " + f.severity}>
          {severityLabel(f.severity)}
        </span>
      </p>
      <FindingRules finding={f} data={data} runId={run} />
      {data && <SastRatings
        evidence={run ? data.evidence.filter(item => item.run_id === run) : data.evidence}
        cardSeverity={f.severity}
      />}
      <PolicyNotice kind={kind} />
      {data && <FindingSummary data={data} />}
      <div className="finding-tabs" role="tablist" aria-label={msg("Разделы находки")}>
        {tabs.map(([value, label]) => (
          <button
            key={value}
            ref={value === "overview" ? overviewTab : undefined}
            role="tab"
            aria-selected={tab === value}
            onClick={() => setTab(value)}
          >
            {label}
          </button>
        ))}
      </div>
      <div
        role="tabpanel"
        aria-label={msg("Код и доказательства")}
        hidden={tab !== "evidence"}
      >
        {data?.knowledge && !error && (
          <FindingKnowledgeShortcut
            knowledge={data.knowledge}
            onOpen={() => {
              setTab("overview");
              overviewTab.current?.focus();
            }}
          />
        )}
        {f.occurrences.some((o) =>
          ["grype", "trivy", "osv"].includes(o.provenance.scanner),
        ) && <AdvisoryPanel id={f.id} />}
        {f.codeql?.map((o, i) => (
          <section className="card" key={i}>
            <h2>
              CodeQL · {f.path || f.rule_id}
              {o.start_line ? ":" + o.start_line : ""}
            </h2>
            <p>
              {msg("Снимок")} <code>{o.snapshot_id}</code> · {o.cwes.join(" · ")}
            </p>
            {o.source_context ? (
              <SourceCode
                flagged={!!kind}
                findingId={f.id}
                path={f.path}
                occurrence={{
                  id: o.snapshot_id,
                  snapshot_id: o.snapshot_id,
                  provenance: { scanner: "CodeQL" },
                  location: {
                    start_line: o.start_line,
                    end_line: o.start_line,
                  },
                  source_context: o.source_context,
                }}
              />
            ) : (
              <p className="muted">
                {msg("Контекст кода недоступен для этой находки.")}
              </p>
            )}
          </section>
        ))}
        {f.dynamic?.map((o) => (
          <section className="card" key={o.id}>
            <h2>
              {o.scanner} · {o.method} {o.endpoint}
            </h2>
            <p>
              {o.cwe} · {o.description}
            </p>
            {o.remediation && (
              <p>
                <strong>{msg("Рекомендация сканера")}</strong> · {o.remediation}
              </p>
            )}
            <p className="muted">
              {msg("Цель")} {o.target_id} {msg("· revision")} {o.target_revision} {msg("· привязка образа ·")} {o.deployment_provenance}
            </p>
            {typeof o.evidence.http_request === "string" &&
            typeof o.evidence.http_response === "string" ? (
              <>
                <h3>{msg("HTTP-запрос")}</h3>
                <pre>{o.evidence.http_request}</pre>
                <h3>{msg("HTTP-ответ")}</h3>
                <pre>{o.evidence.http_response}</pre>
                <p className="muted">
                  {msg("Фактически наблюдавшийся обмен: статус и заголовки безопасности. Credentials, query-параметры и тела исключены из сохранённого доказательства.")}
                </p>
              </>
            ) : (
              <p className="muted">
                {msg("Этот запуск не сохранил HTTP-обмен. Выполните новую проверку для получения доказательств.")}
              </p>
            )}
            <details>
              <summary>{msg("Метаданные доказательства")}</summary>
              <pre>
                <code>{JSON.stringify(o.evidence, null, 2)}</code>
              </pre>
            </details>
          </section>
        ))}
        {f.ambiguous && (
          <p className="notice">
            {msg("Контекст неоднозначен: автоматическое объединение отключено.")}
          </p>
        )}
        {f.occurrences.map((o) => (
          <section
            className="card finding-evidence"
            key={o.id}
            data-testid={"occurrence-" + o.provenance.run_id}
          >
            {["grype", "trivy"].includes(o.provenance.scanner) ? (
              <DependencyEvidence occurrence={o} />
            ) : (
              <h2>
                {f.path}:{o.location.start_line}
              </h2>
            )}
            {o.location.severity_source && (
              <p className="muted">
                {msg("Источник критичности:")} {o.location.severity_source}
                {o.location.severity_original &&
                  (" " + msg("· оценка сканера:") + " ") + o.location.severity_original}
              </p>
            )}
            {o.provenance.scanner === "osv" && (
              <p>
                {msg("Пакет")} {o.location.ecosystem ?? "OSV"}{" "}
                <code>
                  {o.location.package_name} {o.location.package_version}
                </code>
              </p>
            )}
            {o.provenance.scanner === "checkov" && (
              <p>
                {msg("Ресурс")}{" "}
                <code>
                  {o.location.resource ??
                    (f.rule_id === "CKV_DOCKER_7"
                      ? "Dockerfile.FROM"
                      : "Dockerfile")}
                </code>{" "}
                {msg("· строки")} {o.location.start_line}–{o.location.end_line}
              </p>
            )}
            {o.provenance.scanner === "gitleaks" && (
              <p className="notice">
                {msg("Значение секрета скрыто. Срабатывание требует проверки и не подтверждает действительность ключа.")}
              </p>
            )}
            {!["grype", "trivy"].includes(o.provenance.scanner) &&
              (o.snippet !== undefined ? (
                <SourceCode
                  flagged={!!kind}
                  findingId={f.id}
                  path={o.location.path ?? f.path}
                  occurrence={o}
                />
              ) : (
                <p className="notice">
                  {msg("Для просмотра кода требуется право source:read.")}
                </p>
              ))}
            {o.provenance.source_kind === "gitlab" &&
              o.snippet !== undefined &&
              o.location.start_line != null &&
              !["grype", "trivy"].includes(o.provenance.scanner) && (
                <p>
                  <a
                    href={
                      o.provenance.gitlab_web_url +
                      "/-/blob/" +
                      o.provenance.commit_sha +
                      "/" +
                      f.path.split("/").map(encodeURIComponent).join("/") +
                      (o.location.start_line
                        ? "#L" + o.location.start_line
                        : "")
                    }
                    target="_blank"
                    rel="noreferrer"
                  >
                    {msg("Исходник на проверенном commit →")}
                  </a>
                </p>
              )}
            <details>
              <summary>{msg("Происхождение результата")}</summary>
              <dl>
                {Object.entries(o.provenance).map(([key, value]) => (
                  <React.Fragment key={key}>
                    <dt>{key}</dt>
                    <dd>
                      <code>{value}</code>
                    </dd>
                  </React.Fragment>
                ))}
              </dl>
            </details>
            {o.report_id && (
              <a
                className="download"
                href={"/api/v1/artifacts/" + o.report_id + "/download"}
              >
                {msg("Скачать отчёт")}{" "}
                {o.provenance.scanner === "gitleaks"
                  ? "Gitleaks"
                  : o.provenance.scanner === "trivy"
                    ? "Trivy"
                    : o.provenance.scanner === "grype"
                      ? "Grype"
                      : o.provenance.scanner === "osv"
                        ? "OSV-Scanner"
                        : o.provenance.scanner === "checkov"
                          ? "Checkov"
                          : o.provenance.scanner === "codeql"
                            ? "CodeQL"
                            : "Semgrep"}
              </a>
            )}
          </section>
        ))}
      </div>

      {enrichmentTabs.map(([view, label]) => (
        <div
          key={view}
          role="tabpanel"
          aria-label={label}
          hidden={tab !== view}
        >
          {error ? (
            <p role="alert" className="error">
              {error.message}
            </p>
          ) : !data ? (
            <p>{msg("Загрузка сведений о находке…")}</p>
          ) : (
            <React.Suspense fallback={<p>{msg("Загрузка сведений о находке…")}</p>}>
              <EnrichmentDetails id={f.id} view={view} data={data} />
            </React.Suspense>
          )}
        </div>
      ))}
      <div role="tabpanel" aria-label={msg("Триаж")} hidden={tab !== "triage"}>
        <TriagePanel key={f.id + ":" + f.triage_revision} finding={f} />
        <WaiverPanel findingId={f.id} />
      </div>
      <div
        role="tabpanel"
        aria-label={msg("История и связи")}
        hidden={tab !== "history"}
      >
        <FindingComments key={f.id} findingId={f.id} />
        <FindingLifecyclePanel findingId={f.id} />
        <CorrelationPanel findingId={f.id} />
        <FindingIssuePanel findingId={f.id} />
        <FindingJiraPanel key={f.id} findingId={f.id} />
      </div>
    </>
  );
}
