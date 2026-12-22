import {useEffect, useState} from 'react';
import type {Attempt, JobProgress, ProgressLanguage} from '../../../packages/contracts/client';
import {statuses} from './api';

const languages: Record<ProgressLanguage, string> = {
  actions: 'GitHub Actions', cpp: 'C/C++', csharp: 'C#', go: 'Go', java: 'Java/Kotlin',
  javascript: 'JavaScript/TypeScript', python: 'Python', ruby: 'Ruby', rust: 'Rust',
};

const analysis: Record<string, string> = {
  semgrep: 'Проверка исходного кода по правилам Semgrep',
  gitleaks: 'Поиск секретов в исходном коде',
  syft: 'Составление перечня компонентов (SBOM)',
  grype: 'Сопоставление компонентов SBOM с базой Grype',
  trivy: 'Проверка компонентов SBOM по базе Trivy',
  osv: 'Проверка версий зависимостей по базе OSV',
  checkov: 'Проверка конфигураций инфраструктуры',
  codeql: 'Анализ кода в CodeQL',
};

export function progressLabel(event: JobProgress, scanner: string) {
  const stages: Record<JobProgress['stage'], string> = {
    inputs_ready: 'Входные данные и правила проверены',
    database_ready: 'База уязвимостей проверена',
    analyzing: analysis[scanner] ?? 'Анализ',
    codeql_setup: 'Подготовка среды CodeQL',
    codeql_database: 'Создание базы CodeQL',
    codeql_queries: 'Выполнение запросов CodeQL',
    codeql_merge: 'Объединение отчётов SARIF',
    report_received: 'Devard получил отчёт',
  };
  const language = event.language && languages[event.language];
  return (stages[event.stage] ?? 'Этап выполнения') + (language ? ' · ' + language : '');
}

function time(value: string) {
  const date = new Date(value);
  return <time dateTime={value} title={date.toLocaleString('ru-RU')}>{date.toLocaleTimeString('ru-RU')}</time>;
}

function elapsed(start: string, end: number) {
  const seconds = Math.max(0, Math.floor((end - Date.parse(start)) / 1000));
  return Math.floor(seconds / 60) + ' мин ' + (seconds % 60) + ' с';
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
    : attempt.status === 'leased' ? 'Исполнитель получил задание'
    : attempt.status === 'collecting' ? 'Сбор отчёта' : 'Исполнитель выполняет задание';
  const outcome = attempt.status === 'succeeded' ? 'Выполнение завершено' : statuses[attempt.status] ?? 'Завершено';
  const context = <span className="sr-only">{scanner}, попытка {attempt.attempt_number}. </span>;
  const duration = attempt.started_at && (finish !== null || active)
    ? elapsed(attempt.started_at, finish ?? now) : null;
  return <div className={'scanner-activity' + (expired ? ' stale' : active ? ' live' : '')}>
    {active && <div className="scanner-current">
      <strong role="status">{context}{expired ? 'Нет свежего подтверждения от исполнителя' : current}</strong>
      {duration && <span>{duration}</span>}
    </div>}
    {expired && latest && <small>Последний известный этап — {current}</small>}
    {active && attempt.last_heartbeat_at && <small>Последний сигнал исполнителя в {time(attempt.last_heartbeat_at)}</small>}
    {!active && latest && attempt.status !== 'succeeded' &&
      <p className="scanner-last">Последний записанный этап — {current}</p>}
    <details>
      <summary>История выполнения{!active && duration && ' · ' + duration}{context}</summary>
      <ol>
        {attempt.started_at && <li>{time(attempt.started_at)}<span>Исполнитель получил задание</span></li>}
        {events.map(event => <li key={event.stage + (event.language ?? '')}>
          {time(event.timestamp)}<span>{progressLabel(event, scanner)}</span>
        </li>)}
        {attempt.finished_at && <li>{time(attempt.finished_at)}<span>{outcome}</span></li>}
      </ol>
    </details>
  </div>;
}
