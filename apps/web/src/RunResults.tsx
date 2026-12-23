import {labelTable, msg, severityLabel} from './i18n';
import {useState} from 'react';
import {useQuery, type UseQueryResult} from '@tanstack/react-query';
import {Link} from 'react-router-dom';
import type {Job, OverviewRun, SeverityCounts} from '../../../packages/contracts/client';
import {api, terminal, type Finding, type JobList, type Run} from './api';
import {isInventory, jobCovered} from './RunCoverage';

function resultNote(run: Run, jobsComplete: boolean) {
  switch (run.status) {
    case 'failed': return msg("Запуск завершился с ошибкой. Полного результата нет.");
    case 'timed_out': return msg("Истекло время проверки. Полного результата нет.");
    case 'cancelled': return msg("Проверка отменена. Полного результата нет.");
    case 'partial': return run.coverage === 'unsupported'
      ? msg("Нет подходящих данных для проверки.")
      : msg("Проверка выполнена частично.");
    case 'completed':
      return run.coverage === 'complete' && jobsComplete ? null : msg("Полнота проверки не подтверждена.");
    case 'pending':
    case 'preparing':
    case 'queued': return msg("Проверка ещё не началась.");
    case 'cancelling': return msg("Идёт отмена проверки.");
    case 'running':
    case 'processing': return msg("Проверка продолжается. Результаты обновляются.");
    default: return msg("Состояние проверки не подтверждено.");
  }
}

const severities = labelTable(() => ([
  ['critical', msg("Crit")], ['high', msg("High")], ['medium', msg("Med")], ['low', msg("Low")],
  ['info', msg("Info")],
] as const));

function severityBadges(counts: SeverityCounts) {
  const badges = severities.filter(([key]) => counts[key] > 0).map(([key, label]) =>
    <span key={key} className={'badge ' + key}>{counts[key]} {label}</span>
  );
  const other = Object.entries(counts)
    .filter(([key]) => !severities.some(([severity]) => key === severity))
    .reduce((sum, [, count]) => sum + count, 0);
  if (other > 0) badges.push(<small key="unknown">{other} {msg("без распознанного уровня")}</small>);
  return badges;
}

export function RunSeveritySummary({run, severity_counts, jobs_total, jobs_finished}: OverviewRun) {
  const badges = severityBadges(severity_counts);
  // The overview counts all terminal jobs as finished, including failures.
  const note = resultNote(run, jobs_total > 0 && jobs_finished === jobs_total)
    ?? (!badges.length ? msg("В сводке нет сохранённых находок.") : null);
  return <div className="severity-summary">
    {badges}
    {note && <small>{note}</small>}
  </div>;
}

export function JobSeveritySummary({job, run}: {job: Job; run: Run}) {
  if (job.status !== 'succeeded' || isInventory(job) || job.coverage === 'unsupported') return null;
  if (!job.severity_counts) return <p className="muted">{msg("Число находок задания недоступно.")}</p>;
  const badges = severityBadges(job.severity_counts);
  if (!badges.length) {
    return <p className="muted">{msg("Сохранённых находок — 0.")}{!jobCovered(job) && (" " + msg("Полнота проверки не подтверждена."))}</p>;
  }
  const params = new URLSearchParams({run_id: run.id, scanner: job.scanner});
  return <div className="severity-summary">
    <Link to={'/projects/' + run.project_id + '/findings?' + params}
      aria-label={(msg("Находки") + " ") + job.scanner + (" " + msg("в этом запуске"))}>{msg("Находки задания")}</Link>
    {badges}
  </div>;
}

type FindingPage = {results: Finding[]; next_cursor: string | null};

export function runFindingsKey(run: Run, cursor: string, jobs?: Job[]) {
  // A job can commit results while the run stays "running". React to those commits
  // via the existing jobs refresh, without a separate polling loop for findings.
  const version = terminal(run.status) ? null : jobs?.filter(job => job.status === 'succeeded').length ?? 0;
  return ['run-findings', run.id, run.status, cursor, version] as const;
}

export function RunFindings({run, jobs}: {run: Run; jobs: UseQueryResult<JobList>}) {
  const [cursor, setCursor] = useState('');
  const params = new URLSearchParams({run_id: run.id});
  if (cursor) params.set('cursor', cursor);
  const rows = jobs.data?.results;
  const findings = useQuery({
    queryKey: runFindingsKey(run, cursor, rows),
    queryFn: () => api<FindingPage>(`/projects/${run.project_id}/findings?${params}`),
  });
  const page = findings.data;
  // Preserve the last good page on a refresh error, but never certify stale results.
  const covered = jobs.isSuccess && !!rows?.length && rows.every(jobCovered);
  const note = resultNote(run, covered);
  const waiting = jobs.isPending && run.status === 'completed';
  const empty = findings.isSuccess && page?.results.length === 0;
  return <section aria-labelledby="run-findings-title">
    <h2 id="run-findings-title">{msg("Находки этого запуска")}</h2>
    <div role="status">
      {findings.isPending && <p>{msg("Загрузка…")}</p>}
      {waiting ? <p className="muted">{msg("Загрузка сведений о покрытии…")}</p>
        : note && <p className={terminal(run.status) ? 'notice' : 'muted'}>{note}</p>}
      {empty && cursor && <p>{msg("На этой странице нет записей.")}</p>}
      {empty && !cursor && !note && <p className="muted">{msg("Находок в рамках профиля нет.")}</p>}
      {page && page.results.length > 0 && <span className="sr-only">{msg("Записей на странице —")} {page.results.length}</span>}
    </div>
    {findings.isError && <p role="alert" className="error">
      {findings.error.message}{page && (" " + msg("Показаны данные предыдущей загрузки."))}
    </p>}
    {page && page.results.length > 0 && <ul className="finding-links">
      {page.results.map(f => <li key={f.id}>
        <Link to={'/findings/' + f.id + '?run_id=' + run.id}>{f.title}</Link> · {severityLabel(f.severity, false)} · <code>{f.path}</code>
      </li>)}
    </ul>}
    {page?.next_cursor && <button onClick={() => setCursor(page.next_cursor!)}>{msg("Далее")}</button>}
    {cursor && <button className="ghost" onClick={() => setCursor('')}>{msg("К началу")}</button>}
  </section>;
}
