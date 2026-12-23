import {labelTable, localeTag, msg} from './i18n';
import {useEffect, useState} from 'react';
import type {Attempt, JobProgress, ProgressLanguage} from '../../../packages/contracts/client';
import {statuses} from './api';

const languages: Record<ProgressLanguage, string> = {
  actions: 'GitHub Actions', cpp: 'C/C++', csharp: 'C#', go: 'Go', java: 'Java/Kotlin',
  javascript: 'JavaScript/TypeScript', python: 'Python', ruby: 'Ruby', rust: 'Rust',
};

const analysis: Record<string, string> = labelTable(() => ({
  semgrep: msg("Проверка исходного кода по правилам Semgrep"),
  gitleaks: msg("Поиск секретов в исходном коде"),
  syft: msg("Составление перечня компонентов (SBOM)"),
  grype: msg("Сопоставление компонентов SBOM с базой Grype"),
  trivy: msg("Проверка компонентов SBOM по базе Trivy"),
  osv: msg("Проверка версий зависимостей по базе OSV"),
  checkov: msg("Проверка конфигураций инфраструктуры"),
  codeql: msg("Анализ кода в CodeQL"),
}));

export function progressLabel(event: JobProgress, scanner: string) {
  const stages: Record<JobProgress['stage'], string> = {
    inputs_ready: msg("Входные данные и правила проверены"),
    database_ready: msg("База уязвимостей проверена"),
    analyzing: analysis[scanner] ?? msg("Анализ"),
    codeql_setup: msg("Подготовка среды CodeQL"),
    codeql_database: msg("Создание базы CodeQL"),
    codeql_queries: msg("Выполнение запросов CodeQL"),
    codeql_merge: msg("Объединение отчётов SARIF"),
    report_received: msg("Devard получил отчёт"),
  };
  const language = event.language && languages[event.language];
  return (stages[event.stage] ?? msg("Этап выполнения")) + (language ? ' · ' + language : '');
}

function time(value: string) {
  const date = new Date(value);
  return <time dateTime={value} title={date.toLocaleString(localeTag)}>{date.toLocaleTimeString(localeTag)}</time>;
}

function elapsed(start: string, end: number) {
  const seconds = Math.max(0, Math.floor((end - Date.parse(start)) / 1000));
  return Math.floor(seconds / 60) + (" " + msg("мин") + " ") + (seconds % 60) + (" " + msg("с"));
}

export function ScannerActivity({attempt, scanner}: {attempt: Attempt; scanner: string}) {
  const active = ['leased', 'running', 'collecting'].includes(attempt.status) && !attempt.finished_at;
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [active]);

  const events = attempt.progress ?? [];
  const latest = events.at(-1);
  if (!active && !attempt.started_at && !latest) return null;
  const expired = active && attempt.lease_expires_at && now >= Date.parse(attempt.lease_expires_at);
  const finish = attempt.finished_at ? Date.parse(attempt.finished_at) : null;
  const current = latest ? progressLabel(latest, scanner)
    : attempt.status === 'leased' ? msg("Исполнитель получил задание")
    : attempt.status === 'collecting' ? msg("Сбор отчёта") : msg("Исполнитель выполняет задание");
  const outcome = attempt.status === 'succeeded' ? msg("Выполнение завершено") : statuses[attempt.status] ?? msg("Завершено");
  const context = <span className="sr-only">{scanner}{msg(", попытка")} {attempt.attempt_number}. </span>;
  const duration = attempt.started_at && (finish !== null || active)
    ? elapsed(attempt.started_at, finish ?? now) : null;
  return <div className={'scanner-activity' + (expired ? ' stale' : active ? ' live' : '')}>
    {active && <div className="scanner-current">
      <strong role="status">{context}{expired ? msg("Нет свежего подтверждения от исполнителя") : current}</strong>
      {duration && <span>{duration}</span>}
    </div>}
    {expired && latest && <small>{msg("Последний известный этап —")} {current}</small>}
    {active && attempt.last_heartbeat_at && <small>{msg("Последний сигнал исполнителя в")} {time(attempt.last_heartbeat_at)}</small>}
    {!active && latest && attempt.status !== 'succeeded' &&
      <p className="scanner-last">{msg("Последний записанный этап —")} {current}</p>}
    <details>
      <summary>{msg("История выполнения")}{!active && duration && ' · ' + duration}{context}</summary>
      <ol>
        {attempt.started_at && <li>{time(attempt.started_at)}<span>{msg("Исполнитель получил задание")}</span></li>}
        {events.map(event => <li key={event.stage + (event.language ?? '')}>
          {time(event.timestamp)}<span>{progressLabel(event, scanner)}</span>
        </li>)}
        {attempt.finished_at && <li>{time(attempt.finished_at)}<span>{outcome}</span></li>}
      </ol>
    </details>
  </div>;
}
