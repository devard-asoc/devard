import {labelTable, localeTag, msg, severityLabel} from './i18n';
import type {
  FindingEnrichment as Enrichment,
  FindingAssessment as Assessment,
  FindingRiskFields as RiskFields,
  FindingFlow as Flow,
} from "../../../packages/contracts/client";
import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, coverageLabels, statuses } from "./api";
import { SourceCode } from "./SourceCode";
import { FindingKnowledge } from "./FindingKnowledge";
import { FindingPolicyEditor } from "./FindingPolicyEditor";
import type { Occurrence } from "../../../packages/contracts/client";

const fields: Record<string, string> = labelTable(() => ({
  assignee_id: msg("Исполнитель"),
  team: msg("Команда"),
  due_at: msg("Срок устранения"),
  fix_merge_request: msg("MR с исправлением"),
  environment: msg("Окружение"),
  exposure: msg("Доступность"),
  business_impact: msg("Важность сервиса"),
  reachability: msg("Достижимость"),
  confidence: msg("Уверенность"),
}));
const options: Record<string, Record<string, string>> = labelTable(() => ({
  environment: {
    unknown: msg("Не установлено"),
    development: msg("Разработка"),
    staging: "Staging",
    production: "Production",
  },
  exposure: {
    unknown: msg("Не установлено"),
    internal: msg("Внутренняя"),
    external: msg("Внешняя"),
  },
  business_impact: {
    unknown: msg("Не установлено"),
    standard: msg("Обычная"),
    critical: msg("Критичная"),
  },
  reachability: {
    unknown: msg("Не проверена"),
    reachable: msg("Подтверждена"),
    unreachable: msg("Недостижимость подтверждена"),
  },
  confidence: {
    unknown: msg("Не оценена"),
    low: msg("Низкая"),
    medium: msg("Средняя"),
    high: msg("Высокая"),
  },
}));
const originLabels: Record<string, string> = labelTable(() => ({
  first: msg("Первое наблюдение"),
  first_and_latest: msg("Первое и последнее наблюдение"),
  latest: msg("Последнее наблюдение"),
  evidence: msg("Снимок из доказательств"),
}));
const timestamp = (value: string | null) =>
  value ? new Date(value).toLocaleString(localeTag) : msg("Не указан");

function Assignment({
  id,
  data,
  suggested,
}: {
  id: string;
  data: Assessment;
  suggested: string | null;
}) {
  const cache = useQueryClient();
  const [form, setForm] = useState<RiskFields>({
    assignee_id: data.assignee_id,
    team: data.team,
    due_at: data.due_at,
    fix_merge_request: data.fix_merge_request,
    environment: data.environment,
    exposure: data.exposure,
    business_impact: data.business_impact,
    reachability: data.reachability,
    confidence: data.confidence,
  });
  const [reason, setReason] = useState("");
  const save = useMutation({
    mutationFn: () =>
      api("/findings/" + id + "/assessment", {
        ...form,
        expected_revision: data.revision,
        reason,
      }),
    onSuccess: async () => {
      await cache.invalidateQueries({ queryKey: ["finding-enrichment", id] });
    },
  });
  const localDate = (value: string | null) => {
    if (!value) return "";
    const d = new Date(value);
    return new Date(d.getTime() - d.getTimezoneOffset() * 60000)
      .toISOString()
      .slice(0, 16);
  };
  return (
    <section className="card enrichment-card">
      <h2>{msg("Ответственность, срок и оценка риска")}</h2>
      <p className="muted">
        {msg("Оценка хранится с автором и причиной. Версия")} {data.revision}.
      </p>
      {data.assignee && !data.assignee_has_access && (
        <p className="notice">
          {msg("Исполнитель больше не имеет доступа к проекту. Назначьте доступного участника.")}
        </p>
      )}
      {data.fix_merge_request && (
        <p>
          <a href={data.fix_merge_request} target="_blank" rel="noreferrer">
            {msg("Открыть MR с предлагаемым исправлением ↗")}
          </a>
          <br />
          <small>
            {msg("Ссылка указана участником проекта. Результат проверки исправления доступен в истории.")}
          </small>
        </p>
      )}
      {(data.can_assign || data.can_assess) && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate();
          }}
        >
          <div className="admin-grid">
            <label>
              {msg("Исполнитель")}
              <select
                disabled={!data.can_assign}
                value={form.assignee_id ?? ""}
                onChange={(e) =>
                  setForm({
                    ...form,
                    assignee_id: e.target.value ? Number(e.target.value) : null,
                  })
                }
              >
                <option value="">{msg("Не назначен")}</option>
                {data.assignee_id &&
                  !data.candidates.some((u) => u.id === data.assignee_id) && (
                    <option value={data.assignee_id}>
                      {data.assignee} {msg("· доступ отозван")}
                    </option>
                  )}
                {data.candidates.map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.username}
                  </option>
                ))}
              </select>
            </label>
            <label>
              {msg("Команда")}
              <input
                disabled={!data.can_assign}
                maxLength={200}
                value={form.team}
                placeholder={data.effective_team}
                onChange={(e) => setForm({ ...form, team: e.target.value })}
              />
            </label>
            <label>
              {msg("Срок устранения")}
              <input
                type="datetime-local"
                disabled={!data.can_assign}
                value={localDate(form.due_at)}
                onChange={(e) =>
                  setForm({
                    ...form,
                    due_at: e.target.value
                      ? new Date(e.target.value).toISOString()
                      : null,
                  })
                }
              />
            </label>
            {Object.entries(options).map(([field, values]) => (
              <label key={field}>
                {fields[field]}
                <select
                  disabled={!data.can_assess}
                  value={form[field as keyof RiskFields] ?? "unknown"}
                  onChange={(e) =>
                    setForm({ ...form, [field]: e.target.value })
                  }
                >
                  {Object.entries(values).map(([value, label]) => (
                    <option key={value} value={value}>
                      {label}
                    </option>
                  ))}
                </select>
              </label>
            ))}
          </div>
          <label>
            {msg("MR с исправлением")}
            <input
              type="url"
              maxLength={1000}
              placeholder="https://gitlab.example/team/project/-/merge_requests/42"
              disabled={!data.can_assign}
              value={form.fix_merge_request}
              onChange={(e) =>
                setForm({ ...form, fix_merge_request: e.target.value })
              }
            />
          </label>
          {suggested && data.can_assign && (
            <p>
              <button
                className="ghost"
                type="button"
                onClick={() => setForm({ ...form, due_at: suggested })}
              >
                {msg("Применить предложенный срок ·")} {timestamp(suggested)}
              </button>
            </p>
          )}
          <label>
            {msg("Обоснование оценки и изменений")}
            <textarea
              required
              minLength={3}
              maxLength={2000}
              rows={3}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </label>
          <p className="muted">
            {msg("Укажите основания и ссылки на проверку. Секреты храните в менеджере секретов проекта.")}
          </p>
          {save.error && (
            <p className="error" role="alert">
              {save.error.message}
              <button
                type="button"
                className="ghost"
                onClick={() =>
                  void cache.invalidateQueries({
                    queryKey: ["finding-enrichment", id],
                  })
                }
              >
                {msg("Обновить оценку")}
              </button>
            </p>
          )}
          <button disabled={save.isPending || reason.trim().length < 3}>
            {msg("Сохранить ответственность и оценку")}
          </button>
        </form>
      )}
      <details>
        <summary>{msg("История ответственности и оценки")}</summary>
        {!data.history.length ? (
          <p>{msg("Изменений пока нет.")}</p>
        ) : (
          data.history.map((change) => (
            <article className="assessment-change" key={change.revision}>
              <strong>
                {change.actor} · {timestamp(change.created_at)} {msg("· версия")}{" "}
                {change.revision}
              </strong>
              <p>{change.reason}</p>
              <ul>
                {Object.keys(fields)
                  .filter(
                    (field) =>
                      change.previous[field as keyof RiskFields] !==
                      change.current[field as keyof RiskFields],
                  )
                  .map((field) => (
                    <li key={field}>
                      {fields[field]} —{" "}
                      {String(
                        change.previous[field as keyof RiskFields] ?? "—",
                      )}{" "}
                      →{" "}
                      {String(change.current[field as keyof RiskFields] ?? "—")}
                    </li>
                  ))}
              </ul>
            </article>
          ))
        )}
      </details>
    </section>
  );
}

function Dataflows({
  id,
  flows,
  sourceAccess,
}: {
  id: string;
  flows: Flow[];
  sourceAccess: boolean;
}) {
  const [selected, setSelected] = useState<{
    snapshot: string;
    path: string;
    line: number;
    scanner: string;
  } | null>(null);
  const source = useQuery({
    queryKey: ["finding-flow-source", id, selected],
    enabled: !!selected,
    queryFn: () =>
      api<{ source_context: NonNullable<Occurrence["source_context"]> }>(
        "/findings/" +
          id +
          "/source?" +
          new URLSearchParams({
            snapshot_id: selected!.snapshot,
            path: selected!.path,
            line: String(selected!.line),
          }),
      ),
  });
  return (
    <section className="card enrichment-card">
      <h2>{msg("Поток данных")}</h2>
      {!sourceAccess ? (
        <p>{msg("Для просмотра трассы требуется право source:read.")}</p>
      ) : !flows.length ? (
        <p className="muted">
          {msg("Сканер не предоставил трассу от источника данных до опасной операции. Локация срабатывания доступна во вкладке кода.")}
        </p>
      ) : (
        flows.map((flow, i) => (
          <div key={i}>
            <p>{flow.scanner} {msg("· трасса из отчёта сканера")}</p>
            <ol className="flow-steps">
              {flow.steps.map((step, index) => (
                <li key={index}>
                  <span>
                    {step.role === "source"
                      ? msg("Источник")
                      : step.role === "sink"
                        ? msg("Опасная операция")
                        : msg("Передача данных")}
                  </span>
                  <button
                    className="ghost"
                    onClick={() =>
                      setSelected({
                        snapshot: flow.snapshot_id,
                        path: step.path,
                        line: step.line,
                        scanner: flow.scanner,
                      })
                    }
                  >
                    {step.path}:{step.line}
                  </button>
                </li>
              ))}
            </ol>
          </div>
        ))
      )}
      {source.isFetching && <p>{msg("Загрузка контекста шага…")}</p>}
      {source.error && (
        <p className="error" role="alert">
          {source.error.message}
        </p>
      )}
      {selected && source.data && (
        <SourceCode
          findingId={id}
          path={selected.path}
          occurrence={{
            id: "flow",
            snapshot_id: selected.snapshot,
            location: { start_line: selected.line, end_line: selected.line },
            provenance: { scanner: selected.scanner },
            source_context: source.data.source_context,
          }}
        />
      )}
    </section>
  );
}

export function FindingEnrichment({
  id,
  view,
  data,
}: {
  id: string;
  view: "overview" | "risk" | "coverage";
  data: Enrichment;
}) {
  if (view === "risk")
    return (
      <>
        <section className="card enrichment-card">
          <h2>{msg("Основания приоритета ·")} {data.priority.score}/100</h2>
          <p className="muted">
            {msg("Приоритет вычислен по действующей политике")}{" "}
            {data.triage_policy.scope}{msg(", версия")} {data.triage_policy.revision}{msg(". Баллы факторов приведены ниже. Максимум 100.")}
          </p>
          {data.priority.severity_unknown && (
            <p className="notice">
              {msg("Критичность неизвестна. Нужна оценка аналитика.")}
            </p>
          )}
          <ul>
            {data.priority.factors.map((f) => (
              <li key={f.name}>
                {f.name} · +{f.points} ·{" "}
                {f.source === "scanner" ? msg("оценка сканера") : msg("оценка аналитика")}
              </li>
            ))}
          </ul>
          {!!data.priority.unknown.length && (
            <p>
              {msg("Требует проверки —")}{" "}
              {data.priority.unknown.map((field) => fields[field]).join(", ")}.
            </p>
          )}
          {!data.priority.active && (
            <p className="notice">
              {msg("Находка устранена или отмечена как False Positive. Текущий приоритет равен нулю.")}
            </p>
          )}
          <p>
            {msg("Первое наблюдение ·")} {timestamp(data.first_seen)}
            <br />
            {msg("Последнее наблюдение ·")} {timestamp(data.last_seen)}
          </p>
          {data.suggested_sla_days && (
            <p className="muted">
              {msg("Предложение для срока —")} {data.suggested_sla_days} {msg("дн. от первого обнаружения. Срок вступает в действие после сохранения ответственным участником.")}
            </p>
          )}
        </section>
        <FindingPolicyEditor projectId={data.project_id} />
        <Assignment
          key={data.assessment.revision}
          id={id}
          data={data.assessment}
          suggested={data.suggested_due_at}
        />
      </>
    );
  if (view === "coverage")
    return (
      <>
        <section className="card enrichment-card">
          <h2>{msg("Покрытие и пропуски")}</h2>
          {!data.coverage.length && (
            <p>
              {msg("Для этой находки отсутствует запись общего статического запуска. Источник результата указан в доказательствах.")}
            </p>
          )}
          {data.coverage.map((run) => (
            <div key={run.run_id}>
              <h3>
                <Link to={run.run_url}>
                  {run.kind === "manual"
                    ? msg("Личный CodeQL")
                    : run.kind === "dynamic"
                      ? "DAST"
                      : msg("Запуск")}{" "}
                  {run.run_id.slice(0, 8)}
                </Link>{" "}
                · {coverageLabels[run.coverage] ?? run.coverage}
              </h3>
              <div className="table">
                <table>
                  <thead>
                    <tr>
                      <th>{msg("Сканер")}</th>
                      <th>{msg("Состояние")}</th>
                      <th>{msg("Покрытие")}</th>
                      <th>{msg("Языки и ограничения")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {run.jobs.map((job) => (
                      <tr key={job.scanner}>
                        <td>
                          {job.scanner}
                          {job.rule_count != null && (
                            <small>{job.rule_count} {msg("правил")}</small>
                          )}
                        </td>
                        <td>{statuses[job.status] ?? job.status}</td>
                        <td>{coverageLabels[job.coverage] ?? job.coverage}</td>
                        <td>
                          {job.languages.join(", ") || msg("В профиле не указаны")}
                          {job.uncovered_languages.length > 0 && (
                            <p>
                              {msg("Пропущены ·")} {job.uncovered_languages.join(", ")}
                            </p>
                          )}
                          {job.diagnostic && <p>{job.diagnostic}</p>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {run.excluded_paths.length > 0 && (
                <p>
                  {msg("Исключения ·")} <code>{run.excluded_paths.join(", ")}</code>
                </p>
              )}
              {run.not_applicable.length > 0 && (
                <p>{msg("Неприменимы к снимку ·")} {run.not_applicable.join(", ")}</p>
              )}
              {run.not_configured.length > 0 && (
                <p>
                  {msg("Не настроены для запуска ·")} {run.not_configured.join(", ")}
                </p>
              )}
            </div>
          ))}
        </section>
        <section className="card enrichment-card">
          <h2>{msg("Репозиторий и коммит")}</h2>
          {!data.origins.length && <p>{msg("Привязка к репозиторию отсутствует.")}</p>}
          {data.origins.map((origin) => (
            <p key={origin.snapshot_id}>
              <strong>
                {originLabels[origin.observed_as] ?? msg("Снимок из доказательств")}
              </strong>
              <br />
              {origin.kind === "gitlab" ? (
                <>
                  {origin.repository} · {origin.ref}
                  <br />
                  <code>{origin.commit_sha}</code>
                </>
              ) : (
                <>
                  {msg("ZIP-снимок")} <code>{origin.snapshot_id}</code>
                </>
              )}
            </p>
          ))}
          <p className="muted">
            {msg("Показаны коммиты, на которых наблюдалась находка. Момент внесения дефекта требует отдельной проверки истории.")}
          </p>
        </section>
      </>
    );
  return (
    <>
      <FindingKnowledge knowledge={data.knowledge ?? { entries: [], references: [] }} />
      <Dataflows
        id={id}
        flows={data.dataflows}
        sourceAccess={data.source_access}
      />
      {data.dependencies.map((dep, i) => (
        <section key={i} className="card enrichment-card">
          <h2>
            {dep.package_name} · {dep.package_version}
          </h2>
          <p className="muted">
            {msg("Из отчёта")} {dep.scanner} · {dep.ecosystem} · {dep.vulnerability_id}
          </p>
          {dep.summary && <p>{dep.summary}</p>}
          <dl>
            <dt>{msg("Тип зависимости")}</dt>
            <dd>
              {dep.kind === "direct"
                ? msg("Прямая")
                : dep.kind === "transitive"
                  ? msg("Транзитивная")
                  : msg("Не установлен")}
            </dd>
            <dt>{msg("Группа зависимости")}</dt>
            <dd>
              {dep.dev_dependency == null
                ? msg("Не установлена")
                : dep.dev_dependency
                  ? "Development"
                  : "Runtime"}
            </dd>
            <dt>{msg("Манифест")}</dt>
            <dd>
              <code>{dep.manifest ?? msg("Не установлен из доказательств")}</code>
            </dd>
            <dt>{msg("Цепочка подключения")}</dt>
            <dd>
              {dep.chain.length
                ? dep.chain.join(" → ")
                : msg("Отсутствует в отчёте и доступных lock-файлах")}
            </dd>
            <dt>{msg("Исправленные версии")}</dt>
            <dd>
              {dep.fixed_versions.join(", ") ||
                msg("Не указаны в сохранённом отчёте")}
            </dd>
            <dt>{msg("Объём обновления")}</dt>
            <dd>
              {dep.upgrade_scope === "same_major_available"
                ? msg("Есть исправленная версия в той же основной ветке")
                : dep.upgrade_scope === "major_change"
                  ? msg("Указанные версии меняют основную ветку")
                  : msg("Требует проверки версий и совместимости")}
            </dd>
            <dt>{msg("Связанные идентификаторы")}</dt>
            <dd>{dep.aliases?.join(", ") || msg("Не указаны")}</dd>
          </dl>
          {dep.cvss?.map((score, j) => (
            <p key={j}>
              CVSS {score.version} · {score.base_score ?? msg("балл не указан")} ·{" "}
              <code>{score.vector}</code>
            </p>
          ))}
          {dep.description && (
            <details>
              <summary>{msg("Описание из отчёта сканера")}</summary>
              <p className="advisory-description">{dep.description}</p>
            </details>
          )}
        </section>
      ))}
      <section className="card enrichment-card">
        <h2>{msg("Доказательства сканеров")}</h2>
        <p className="muted">
          {msg("Последние доступные доказательства по каждому сканеру. История наблюдений сохранена во вкладке кода.")}
        </p>
        <div className="table">
          <table>
            <thead>
              <tr>
                <th>{msg("Источник")}</th>
                <th>{msg("Правило")}</th>
                <th>{msg("Критичность")}</th>
                <th>{msg("Наблюдение")}</th>
              </tr>
            </thead>
            <tbody>
              {data.evidence.map((item) => (
                <tr key={item.observation_id}>
                  <td>
                    {item.scanner} {item.version}
                    <small>
                      {item.confidence && item.confidence !== "unknown"
                        ? (msg("Уверенность сканера ·") + " ") + item.confidence
                        : msg("Уверенность сканера не указана")}
                    </small>
                  </td>
                  <td>
                    <code>{item.rule}</code>
                  </td>
                  <td>
                    <span className={"badge " + item.severity}>
                      {severityLabel(item.severity)}
                    </span>
                  </td>
                  <td>
                    {timestamp(item.observed_at)}
                    {item.run_url && (
                      <p>
                        <Link to={item.run_url}>{msg("Запуск")}</Link>
                      </p>
                    )}
                    {item.database_built_at && (
                      <small>{msg("База ·")} {timestamp(item.database_built_at)}</small>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {data.related_evidence.map((item) => (
          <article className="related-evidence" key={item.finding_id}>
            <Link to={"/findings/" + item.finding_id}>{item.title}</Link>
            <p>
              {item.kind === "confirmed"
                ? msg("Связь подтверждена аналитиком")
                : msg("Гипотеза связи")}{" "}
              · {item.scanners.join(" · ")}
            </p>
            <p>{item.reason}</p>
          </article>
        ))}
        <p className="muted">
          {msg("Связи между результатами и их история доступны во вкладке «История и связи».")}
        </p>
      </section>
    </>
  );
}
