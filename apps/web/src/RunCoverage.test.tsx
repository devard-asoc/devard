import {QueryClient, QueryClientProvider} from '@tanstack/react-query';
import {renderToStaticMarkup} from 'react-dom/server';
import {MemoryRouter, Route, Routes} from 'react-router-dom';
import {expect, it} from 'vitest';
import type {JobList, Run} from './api';
import {RunCoverage} from './RunCoverage';
import {RunPage} from './RunPage';

type Job = JobList['results'][number];
const profile: Run['scanner_profile'] = {
  id: 'profile', languages: [], rule_count: null, scanner_version: null, rules_sha256: null,
  database_sha256: null, database_built_at: null, database_schema: null,
};

function job(id: string, scanner: string, status: string, coverage: string): Job {
  return {
    id, scanner, status, coverage, scanner_profile: profile, required: true, max_attempts: 1,
    attempt: null, attempts: [], diagnostic_code: '', depends_on: null, input_artifact_sha256: null,
  };
}

const syft = job('j2', 'syft', 'succeeded', 'unsupported');
const skipped = {depends_on: syft.id, diagnostic_code: 'dependency_empty'};
const savedJobs = [
  job('j1', 'semgrep', 'succeeded', 'unsupported'),
  syft,
  {...job('j3', 'grype', 'skipped', 'unsupported'), ...skipped},
  {...job('j4', 'trivy', 'skipped', 'unsupported'), ...skipped},
  job('j5', 'gitleaks', 'succeeded', 'complete'),
];

function renderRun(status: string, fileCount?: number, jobs = savedJobs, metadata: Partial<Run> = {}) {
  const run: Run = {
    id: 'run', project_id: 'project', snapshot_id: 'snapshot', source: {kind: 'zip'},
    status, coverage: 'partial', blocked_reason: null, scanner_profile: profile,
    created_at: '2026-01-01T12:00:00Z', started_at: null, finished_at: null,
    ...(fileCount === undefined ? {} : {snapshot_file_count: fileCount}),
    ...metadata,
  };
  const client = new QueryClient({defaultOptions: {queries: {staleTime: Infinity}}});
  client.setQueryData(['run', run.id], run);
  client.setQueryData(['jobs', run.id, status], {results: jobs});
  const html = renderToStaticMarkup(
    <MemoryRouter initialEntries={['/scan-runs/' + run.id]}>
      <QueryClientProvider client={client}>
        <Routes><Route path="/scan-runs/:id" element={<RunPage/>}/></Routes>
      </QueryClientProvider>
    </MemoryRouter>
  );
  client.clear();
  return html;
}

it('keeps inapplicable scanners out of the job denominator even in manual runs', () => {
  const page = renderRun('partial', 7, savedJobs, {not_applicable_scanners: ['codeql', 'osv', 'checkov']});
  expect(page).toContain('CodeQL, OSV-Scanner, Checkov');
  expect(page).toContain('В снимке нет подходящих файлов');
  expect(page).toContain('1 из 5');
  expect(page).not.toContain('не входил в этот запуск');
  expect(page).not.toContain('href="#scanner-job-codeql"');
});

it('does not confuse a missing personal panel with a skipped or unsuccessful CodeQL job', () => {
  const old = renderRun('partial');
  expect(old).toContain('не входил в этот запуск');
  expect(old).not.toContain('В снимке нет подходящих файлов');
  expect(renderRun('running')).not.toContain('не входил в этот запуск');
  const active = renderRun('partial', 7, [...savedJobs, job('extra', 'codeql', 'failed', 'error')]);
  expect(active).toContain('1 из 6');
  expect(active).not.toContain('не входил в этот запуск');
});

it('preserves a recorded CI stage without duplicating the inapplicable message', () => {
  const page = renderRun('partial', 7, savedJobs, {
    not_applicable_scanners: ['codeql'],
    ci: {pipeline_id: 123, status: 'error', stages: [{scanner: 'codeql', status: 'not_applicable', reason: 'Recorded reason'}]},
  });
  expect(page).toContain('Recorded reason');
  expect(page).not.toContain('run-applicability');
});

it('explains the saved outcomes and groups both jobs skipped for the empty inventory', () => {
  const page = renderRun('partial', 7);
  expect(page).toContain('Почему покрытие неполное');
  expect(page).toContain('1 из 5');
  const rows = page.match(/<li>.*?<\/li>/gs) ?? [];
  const rowFor = (name: string) => rows.find(row => row.includes('>' + name + '</a>'));
  expect(rowFor('Semgrep')).toContain('Для профиля Semgrep подходит 0 файлов из 7');
  expect(rowFor('Syft')).toContain('В перечне программных компонентов (SBOM) — 0 записей');
  expect(rowFor('Grype')).toContain('Пропущено. В перечне компонентов Syft нет записей для проверки');
  expect(rowFor('Trivy')).toBe(rowFor('Grype'));
  expect(rowFor('Gitleaks')).toContain('Полное покрытие в рамках профиля');
});

it('distinguishes an omitted file count from a saved zero', () => {
  const page = renderRun('partial');
  expect(page).toContain('В снимке нет файлов, подходящих для профиля Semgrep');
  expect(page).not.toContain('0 файлов из');
  expect(page).not.toContain('undefined');
  expect(renderRun('partial', 0)).toContain('В снимке нет файлов.');
});

it('links each scanner to its own job card and describes skipped jobs as final', () => {
  const page = renderRun('partial');
  const cards = page.match(/<article\b.*?<\/article>/gs) ?? [];
  for (const {id, scanner, status} of savedJobs) {
    const anchor = 'scanner-job-' + id;
    const label = scanner[0].toUpperCase() + scanner.slice(1);
    expect(page).toContain(`href="#${anchor}">${label}</a>`);
    const targets = cards.filter(card => card.includes(`id="${anchor}"`));
    expect(targets).toHaveLength(1);
    expect(targets[0]).toContain(`<h3>${scanner}</h3>`);
    if (status === 'skipped') {
      expect(targets[0]).toContain('Покрытие: Нет подходящих данных');
      expect(targets[0]).toContain('Задание пропущено без запуска сканера');
      expect(targets[0]).toContain('Проверка уязвимостей не выполнялась');
      expect(targets[0]).not.toContain('Попыток выполнения нет');
    }
  }
  expect(page).toContain('Не передан из-за пустого перечня компонентов');
  expect(page).not.toContain('SBOM ещё не получен');
});

it('keeps a job waiting on its dependency distinct from a skipped job', () => {
  const page = renderRun('running', undefined, [job('j3', 'grype', 'blocked', 'unknown')]);
  expect(page).toContain('Ожидает зависимости');
  expect(page).toContain('Попыток выполнения нет');
  expect(page).not.toContain('Задание пропущено');
  expect(page).not.toContain('пустого перечня компонентов');
});

it.each(['pending', 'running', 'completed', 'failed', 'cancelled', 'timed_out'])(
  'omits the explanation when run status is %s even with incomplete jobs', status => {
    const page = renderRun(status);
    expect(page).toContain('id="scanner-job-j1"');
    expect(page).not.toContain('run-coverage-title');
    expect(page).not.toContain('href="#scanner-job-');
  },
);

it.each([
  ['semgrep', 'succeeded', 'partial', 'покрытие подтверждено лишь частично'],
  ['syft', 'succeeded', 'error', 'Полнота проверки не подтверждена'],
  ['semgrep', 'succeeded', 'unknown', 'Полнота проверки не подтверждена'],
  ['syft', 'failed', 'error', 'Задание завершилось с ошибкой'],
  ['semgrep', 'failed', 'unsupported', 'Задание завершилось с ошибкой'],
  ['syft', 'timed_out', 'unsupported', 'Истекло время выполнения задания'],
  ['semgrep', 'failed', 'complete', 'Задание завершилось с ошибкой'],
  ['syft', 'cancelled', 'complete', 'Задание отменено'],
  ['grype', 'skipped', 'unsupported', 'Задание пропущено'],
  ['trivy', 'blocked', 'unknown', 'Результат задания не подтверждён'],
])('does not infer full coverage or empty input for %s %s/%s', (scanner, status, coverage, reason) => {
  const html = renderToStaticMarkup(<RunCoverage jobs={[job('j', scanner, status, coverage)]} fileCount={7}/>);
  expect(html).toContain(reason);
  expect(html).toContain('0 из 1');
  expect(html).not.toContain('Полное покрытие в рамках профиля');
  expect(html).not.toMatch(/0 файлов из 7|0 записей|нет записей для проверки/);
});

it('omits the summary when there are no jobs or nothing to explain', () => {
  expect(renderToStaticMarkup(<RunCoverage jobs={[]}/>)).toBe('');
  expect(renderToStaticMarkup(<RunCoverage jobs={[job('j', 'gitleaks', 'succeeded', 'complete')]}/>)).toBe('');
});

function failedJob(scanner: string, code: string, exitCode: number | null): Job {
  const attempt = {
    id: 'a-' + scanner, attempt_number: 1, status: 'failed', diagnostic_code: code,
    exit_code: exitCode, lease_expires_at: null, hard_deadline: null, finished_at: null,
  };
  return {...job(scanner, scanner, 'failed', 'error'), attempt, attempts: [attempt]};
}

it('separates rejected reports from runner errors even when the process exit code is zero', () => {
  const page = renderRun('failed', undefined, [
    failedJob('trivy', 'report_validation_failed', 0),
    failedJob('codeql', 'runner_error', 99),
    failedJob('checkov', 'runner_error', null),
    syft,
  ]);
  const summary = page.split('id="run-failures-title"')[1].split('</section>')[0];
  expect(summary).toContain('Devard не принял отчёт на этапе проверки. Код завершения процесса — 0.');
  expect(summary).toContain('Исполнитель сообщил об ошибке выполнения. Код завершения процесса — 99.');
  expect(summary).toContain('href="#scanner-job-checkov"');
  expect(summary).not.toMatch(/null|undefined|Syft|полным покрытием/);
});

it('never assigns an earlier failed attempt to a subsequent successful job', () => {
  const retried = {...failedJob('trivy', 'report_validation_failed', 0), status: 'succeeded', coverage: 'complete'};
  const page = renderRun('failed', undefined, [retried, failedJob('codeql', 'runner_error', 99)]);
  const summary = page.split('id="run-failures-title"')[1].split('</section>')[0];
  expect(summary).not.toContain('Trivy');
  expect(summary).not.toContain('не принял отчёт');
  expect(summary).toContain('CodeQL');
});

it('uses a recorded dependency failure even without an attempt and shows timeouts separately', () => {
  const dependency = {...job('g', 'grype', 'failed', 'error'), diagnostic_code: 'dependency_failed'};
  expect(renderRun('failed', undefined, [dependency])).toContain('Предыдущее задание завершилось без результата');
  const timedOut = job('s', 'syft', 'timed_out', 'error');
  expect(renderRun('timed_out', undefined, [timedOut])).toContain('Истекло время выполнения задания');
  const expired = failedJob('syft', 'lease_expired', null);
  expired.status = 'timed_out';
  expired.attempt!.status = 'timed_out';
  expect(renderRun('timed_out', undefined, [expired])).toContain('Истёк срок закрепления задания');
});
