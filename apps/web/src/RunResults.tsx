import {useState} from 'react';
import {useQuery, type UseQueryResult} from '@tanstack/react-query';
import {Link} from 'react-router-dom';
import type {Job, OverviewRun, SeverityCounts} from '../../../packages/contracts/client';
import {api, terminal, type Finding, type JobList, type Run} from './api';
import {isInventory, jobCovered} from './RunCoverage';

function resultNote(run: Run, jobsComplete: boolean) {
  switch (run.status) {
    case 'failed': return 'Запуск завершился с ошибкой. Полного результата нет.';
    case 'timed_out': return 'Истекло время проверки. Полного результата нет.';
    case 'cancelled': return 'Проверка отменена. Полного результата нет.';
    case 'partial': return run.coverage === 'unsupported'
      ? 'Нет подходящих данных для проверки.'
      : 'Проверка выполнена частично.';
    case 'completed':
      return run.coverage === 'complete' && jobsComplete ? null : 'Полнота проверки не подтверждена.';
    case 'pending':
    case 'preparing':
    case 'queued': return 'Проверка ещё не началась.';
    case 'cancelling': return 'Идёт отмена проверки.';
    case 'running':
    case 'processing': return 'Проверка продолжается. Результаты обновляются.';
    default: return 'Состояние проверки не подтверждено.';
  }
}

const severities = [
  ['critical', 'Crit'], ['high', 'High'], ['medium', 'Med'], ['low', 'Low'],
  ['info', 'Info'],
] as const;

function severityBadges(counts: SeverityCounts) {
  const badges = severities.filter(([key]) => counts[key] > 0).map(([key, label]) =>
    <span key={key} className={'badge ' + key}>{counts[key]} {label}</span>
  );
  const other = Object.entries(counts)
    .filter(([key]) => !severities.some(([severity]) => key === severity))
    .reduce((sum, [, count]) => sum + count, 0);
  if (other > 0) badges.push(<small key="unknown">{other} без распознанного уровня</small>);
  return badges;
}

export function RunSeveritySummary({run, severity_counts, jobs_total, jobs_finished}: OverviewRun) {
  const badges = severityBadges(severity_counts);
  // The overview counts all terminal jobs as finished, including failures.
  const note = resultNote(run, jobs_total > 0 && jobs_finished === jobs_total)
    ?? (!badges.length ? 'В сводке нет сохранённых находок.' : null);
  return <div className="severity-summary">
    {badges}
    {note && <small>{note}</small>}
  </div>;
}

export function JobSeveritySummary({job, run}: {job: Job; run: Run}) {
  if (job.status !== 'succeeded' || isInventory(job) || job.coverage === 'unsupported') return null;
  if (!job.severity_counts) return <p className="muted">Число находок задания недоступно.</p>;
  const badges = severityBadges(job.severity_counts);
  if (!badges.length) {
    return <p className="muted">Сохранённых находок — 0.{!jobCovered(job) && ' Полнота проверки не подтверждена.'}</p>;
  }
  const params = new URLSearchParams({run_id: run.id, scanner: job.scanner});
  return <div className="severity-summary">
    <Link to={'/projects/' + run.project_id + '/findings?' + params}
      aria-label={'Находки ' + job.scanner + ' в этом запуске'}>Находки задания</Link>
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
    <h2 id="run-findings-title">Находки этого запуска</h2>
    <div role="status">
      {findings.isPending && <p>Загрузка…</p>}
      {waiting ? <p className="muted">Загрузка сведений о покрытии…</p>
        : note && <p className={terminal(run.status) ? 'notice' : 'muted'}>{note}</p>}
      {empty && cursor && <p>На этой странице нет записей.</p>}
      {empty && !cursor && !note && <p className="muted">Находок в рамках профиля нет.</p>}
      {page && page.results.length > 0 && <span className="sr-only">Записей на странице — {page.results.length}</span>}
    </div>
    {findings.isError && <p role="alert" className="error">
      {findings.error.message}{page && ' Показаны данные предыдущей загрузки.'}
    </p>}
    {page && page.results.length > 0 && <ul className="finding-links">
      {page.results.map(f => <li key={f.id}>
        <Link to={'/findings/' + f.id + '?run_id=' + run.id}>{f.title}</Link> · {f.severity} · <code>{f.path}</code>
      </li>)}
    </ul>}
    {page?.next_cursor && <button onClick={() => setCursor(page.next_cursor!)}>Далее</button>}
    {cursor && <button className="ghost" onClick={() => setCursor('')}>К началу</button>}
  </section>;
}
