import {SemgrepPolicySummary} from './SemgrepPolicySummary';
import {QueryClient, QueryClientProvider} from '@tanstack/react-query';
import {renderToStaticMarkup} from 'react-dom/server';
import {MemoryRouter, Route, Routes} from 'react-router-dom';
import {expect, it} from 'vitest';
import type {SBOMSummary} from '../../../packages/contracts/client';
import type {JobList, Run} from './api';
import {RunCoverage} from './RunCoverage';
import {duration, RunPage} from './RunPage';
import {runFindingsKey, RunSeveritySummary} from './RunResults';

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

function savedRun(status: string, metadata: Partial<Run> = {}): Run {
  return {
    id: 'run', project_id: 'project', snapshot_id: 'snapshot', source: {kind: 'zip'},
    status, coverage: 'partial', blocked_reason: null, scanner_profile: profile,
    created_at: '2026-01-01T12:00:00Z', started_at: null, finished_at: null,
    ...metadata,
  };
}

function renderRun(status: string, fileCount?: number, jobs = savedJobs, metadata: Partial<Run> = {}, withFinding = false, sbom?: SBOMSummary) {
  const run = savedRun(status, {snapshot_file_count: fileCount, ...metadata});
  const client = new QueryClient({defaultOptions: {queries: {staleTime: Infinity}}});
  client.setQueryData(['run', run.id], run);
  client.setQueryData(['jobs', run.id, status], {results: jobs});
  if (sbom) client.setQueryData(['sbom', run.id], sbom);
  client.setQueryData(runFindingsKey(run, '', jobs), {
    results: withFinding ? [{id: 'demo', title: 'Сохранённая запись', severity: 'low', path: 'example'}] : [],
    next_cursor: null,
  });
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

it('groups the static plan by scheduling decision without implying success or repeating absent jobs', () => {
  const page = renderRun('partial', 7, savedJobs, {
    not_applicable_scanners: ['osv'],
    static_plan: [
      {scanner: 'semgrep', status: 'scheduled'}, {scanner: 'gitleaks', status: 'scheduled'},
      {scanner: 'osv', status: 'not_applicable'}, {scanner: 'codeql', status: 'private_only'},
      {scanner: 'sonar', status: 'gitlab_required'}, {scanner: 'checkov', status: 'not_configured'},
    ],
  });
  expect(page).toContain('План статического анализа · 2 из 6');
  expect(page).toContain('Semgrep, Gitleaks</strong> · Запланировано');
  expect(page).toContain('OSV-Scanner</strong> · Нет подходящих файлов');
  expect(page).toContain('CodeQL</strong> · Только для приватных репозиториев');
  expect(page).toContain('SonarQube</strong> · Требуется импорт из GitLab');
  expect(page).toContain('Checkov</strong> · Нет настройки');
  expect(page).not.toContain('не входил в этот запуск');
  expect(page).not.toContain('В снимке нет подходящих файлов');
  expect(renderRun('completed')).not.toContain('План статического анализа');
});

it.each([['busy', 'Уже идёт другая проверка'], ['ref_mismatch', 'Ветка не соответствует привязке']] as const)(
  'shows why the SonarQube stage was skipped (%s)', (status, reason) => {
    const page = renderRun('running', 7, savedJobs, {static_plan: [{scanner: 'sonar', status}]});
    expect(page).toContain('SonarQube</strong> · ' + reason);
  }
);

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

it('separates completed SAST from dependency coverage without blaming unrelated jobs', () => {
  const parent = {...syft, coverage: 'partial'};
  const jobs = [
    parent,
    ...['grype', 'trivy'].map(id => ({...job(id, id, 'succeeded', 'partial'), depends_on: parent.id})),
    job('osv', 'osv', 'succeeded', 'partial'),
    job('other', 'checkov', 'succeeded', 'complete'),
    job('semgrep', 'semgrep', 'succeeded', 'complete'),
    job('codeql', 'codeql', 'succeeded', 'complete'),
  ];
  const sbom: SBOMSummary = {
    id: 'inventory', run_id: 'run', artifact_id: 'artifact', spec_version: '1.6',
    component_count: 7, coverage: 'partial', warnings: ['unresolved_components'], provenance: {},
    unresolved_version_count: 4, missing_purl_count: 2,
  };
  const page = renderRun('partial', 18, jobs, {}, false, sbom);
  const rows = page.match(/<li>.*?<\/li>/gs) ?? [];
  const rowFor = (name: string) => rows.find(row => row.includes('>' + name + '</a>'));
  expect(rowFor('Syft')).toContain('Без точной версии — 4 из 7');
  expect(rowFor('Syft')).toContain('Без идентификатора пакета (PURL) — 2 из 7');
  expect(rowFor('Syft')).toContain('href="#run-sbom"');
  expect(rowFor('Grype')).toEqual(rowFor('Trivy'));
  expect(rowFor('Trivy')).toContain('опирается на неполный SBOM');
  expect(rowFor('OSV-Scanner')).not.toContain('SBOM');
  expect(rowFor('CodeQL')).toEqual(rowFor('Semgrep'));
  expect(rowFor('Semgrep')).toContain('Анализ исходного кода (SAST)');
  expect(rowFor('Checkov')).not.toContain('SAST');
  expect(page).toContain('3 из 7');
  const stale = renderRun('partial', 18, jobs, {}, false, {...sbom, run_id: 'previous'});
  expect(stale).not.toContain('Без точной версии');
});

it('does not infer missing versions or a dependency relationship from partial coverage alone', () => {
  const page = renderRun('partial', 3, [
    {...syft, coverage: 'partial'}, job('grype', 'grype', 'succeeded', 'partial'),
  ]);
  expect(page).toContain('Перечень компонентов (SBOM) неполный');
  expect(page).not.toMatch(/Без точной версии|опирается на неполный SBOM/);
});

it('shows imported inventories and links to their details only after successful import', () => {
  const item = job('inventory', 'sbom-import', 'succeeded', 'partial');
  const page = renderRun('partial', 1, [item]);
  expect(page).toContain('Импорт SBOM');
  expect(page).toContain('href="#run-sbom"');
  expect(page).toContain('id="run-sbom"');
  expect(page).not.toContain('Версия Semgrep');
  expect(renderRun('failed', 1, [{...item, status: 'failed'}])).not.toContain('run-sbom');
});

it('links saved job counts by run and scanner, including Info and unrecognized levels', () => {
  const codeql = {...job('code', 'codeql', 'succeeded', 'complete'), severity_counts: {info: 5}};
  const checkov = {...job('checks', 'checkov', 'succeeded', 'partial'), severity_counts: {unknown: 1}};
  const page = renderRun('partial', 18, [codeql, checkov]);
  const cards = page.match(/<article\b.*?<\/article>/gs) ?? [];
  expect(cards[0]).toContain('5 Info');
  expect(cards[0]).toContain('/projects/project/findings?run_id=run&amp;scanner=codeql');
  expect(cards[1]).toContain('1 без распознанного уровня');
  expect(cards[1]).toContain('/projects/project/findings?run_id=run&amp;scanner=checkov');
  expect(page).not.toContain('Сохранённых находок — 0');
});

it('shows recorded zero counts only for applicable, completed scanner jobs', () => {
  const ok = {...job('check', 'semgrep', 'succeeded', 'complete'), severity_counts: {}};
  const page = renderRun('partial', 8, [ok, {...ok, id: 'partial', coverage: 'partial'}]);
  expect(page).toContain('Сохранённых находок — 0.');
  expect(page).toContain('Сохранённых находок — 0. Полнота проверки не подтверждена.');
  const legacy = renderRun('completed', 8, [job('old', 'semgrep', 'succeeded', 'complete')]);
  expect(legacy).toContain('Число находок задания недоступно');
  expect(legacy).not.toContain('Сохранённых находок — 0');
  const unsupported = {...ok, coverage: 'unsupported'};
  const other = renderRun('partial', 1, [unsupported, {...syft, severity_counts: {}},
    {...ok, id: 'skip', status: 'skipped'}, {...ok, id: 'running', status: 'running'}]);
  expect(other).not.toMatch(/Число находок задания недоступно|Сохранённых находок — 0|Находки задания/);
});

it('distinguishes an omitted file count from a saved zero', () => {
  const page = renderRun('partial');
  expect(page).toContain('В снимке нет файлов, подходящих для профиля Semgrep');
  expect(page).not.toContain('0 файлов из');
  expect(page).not.toContain('undefined');
  expect(renderRun('partial', 0)).toContain('В снимке нет файлов.');
});

const documentation = {
  file_count: 1, documentation_only: true, readme_only: true, javascript_files: 0, markup_files: 0,
};

it('explains a README-only snapshot before coverage details without claiming there are no findings', () => {
  const page = renderRun('partial', 1, savedJobs, {input_summary: documentation}, true);
  const intro = page.split('id="run-coverage-title"')[0];
  expect(intro).toContain('В снимке только README.');
  expect(intro).toContain('В проверку не попали файлы с исходным кодом');
  expect(intro).toContain('Ноль находок не подтверждает безопасность приложения');
  expect(intro).toContain('Загрузите архив с исходным кодом');
  expect(page).toContain('Сохранённая запись');
  expect(page).toContain('Для профиля Semgrep подходит 0 файлов из 1');
});

it('distinguishes documentation from a README and never infers either from a file count', () => {
  const page = renderRun('partial', 2, savedJobs, {
    input_summary: {...documentation, readme_only: false, file_count: 2},
    source: {kind: 'gitlab', instance_url: '', remote_project_id: 1, repository_path: 'sample',
      ref: 'main', commit_sha: 'abc', tree_sha: 'def', web_url: ''},
  });
  expect(page).toContain('В снимке только документация.');
  expect(page).toContain('Выберите ветку или коммит с исходным кодом');
  expect(page).not.toContain('только README');
  expect(renderRun('partial', 1)).not.toContain('В проверку не попали файлы с исходным кодом');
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

function javascriptFailure(code = 'codeql_no_extracted_code', exit = 32) {
  const item = failedJob('codeql', code, exit);
  item.attempt!.progress = [{stage: 'codeql_database', language: 'javascript', timestamp: '2026-01-01T12:02:00Z'}];
  return item;
}

it('explains a JavaScript extraction failure at the top and preserves successful results', () => {
  const page = renderRun('failed', 10, [
    javascriptFailure(), job('ok', 'semgrep', 'succeeded', 'complete'), syft,
  ], {
    input_summary: {file_count: 10, documentation_only: false, readme_only: false, javascript_files: 2, markup_files: 7},
  }, true);
  const intro = page.split('id="run-failures-title"')[0];
  expect(intro).toContain('CodeQL не извлёк код JavaScript/TypeScript');
  expect(intro).toContain('Код завершения — 32. При нехватке памяти CodeQL возвращает 99.');
  expect(intro).toContain('Всего файлов в снимке — 10, из них JavaScript/TypeScript — 2, HTML/Vue — 7.');
  expect(intro).toContain('Результаты других проверок сохранены (Semgrep)');
  expect(intro).not.toContain('Syft');
  expect(page).toContain('Код завершения процесса — 32.');
  expect(page).toContain('Сохранённая запись');
});

it('uses stage evidence without disclosing withheld input counts or inventing successful jobs', () => {
  const intro = renderRun('failed', 10, [javascriptFailure('runner_error')]).split('id="run-failures-title"')[0];
  expect(intro).toContain('CodeQL не извлёк код JavaScript/TypeScript');
  expect(intro).not.toMatch(/Всего файлов|HTML\/Vue|Результаты других проверок|undefined/);
});

it('only attributes extraction to the last failed CodeQL database stage', () => {
  const multilingual = javascriptFailure();
  multilingual.attempt!.progress!.push({stage: 'codeql_database', language: 'python', timestamp: '2026-01-01T12:03:00Z'});
  for (const item of [multilingual, failedJob('codeql', 'runner_error', 32), javascriptFailure('report_validation_failed'),
    javascriptFailure('codeql_out_of_memory', 99), {...javascriptFailure(), status: 'succeeded'}]) {
    expect(renderRun('failed', undefined, [item])).not.toContain('не извлёк код JavaScript/TypeScript');
  }
});

it('separates rejected reports from runner errors even when the process exit code is zero', () => {
  const page = renderRun('failed', undefined, [
    failedJob('trivy', 'report_validation_failed', 0),
    failedJob('codeql', 'runner_error', 99),
    failedJob('checkov', 'runner_error', null),
    syft,
  ]);
  const summary = page.split('id="run-failures-title"')[1].split('</section>')[0];
  expect(summary).toContain('Devard не принял отчёт на этапе проверки. Точная причина не записана. Код завершения процесса — 0.');
  expect(summary).toContain('CodeQL не хватило памяти.');
  expect(summary).toContain('Код завершения процесса — 99.');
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

it('separates the last reported stage from the unknown cause of a runner failure', () => {
  const failed = failedJob('codeql', 'runner_error', 2);
  failed.attempt!.progress = [
    {stage: 'codeql_setup', timestamp: '2026-01-01T12:01:00Z'},
    {stage: 'codeql_database', language: 'java', timestamp: '2026-01-01T12:02:00Z'},
  ];
  const summary = renderRun('failed', undefined, [failed]).split('id="run-failures-title"')[1].split('</section>')[0];
  expect(summary).toContain('Точная причина не записана');
  expect(summary).toContain('Последний записанный этап — Создание базы CodeQL · Java/Kotlin');
  expect(summary).not.toContain('Подготовка среды CodeQL');
  const legacy = renderRun('failed', undefined, [failedJob('codeql', 'runner_error', 99)]);
  expect(legacy).not.toContain('Последний записанный этап');
});

it.each([
  [99, 'CodeQL не хватило памяти'],
  [32, 'CodeQL не извлёк код для анализа'],
  [33, 'CodeQL не успел выполнить запросы'],
])('explains CodeQL exit %i from legacy history only for CodeQL', (exit, explanation) => {
  const html = renderRun('failed', undefined, [failedJob('codeql', 'runner_error', exit)]);
  expect(html).toContain(explanation);
  expect(html).not.toContain('Точная причина не записана');
  expect(renderRun('failed', undefined, [failedJob('semgrep', 'runner_error', exit)]))
    .not.toContain(explanation);
  expect(renderRun('failed', undefined, [failedJob('codeql', 'report_validation_failed', exit)]))
    .not.toContain(explanation);
});

it.each([
  ['report_rejected', 'Devard отклонил отчёт при загрузке'],
  ['report_rejected_400', 'HTTP 400'],
  ['report_rejected_413', 'HTTP 413'],
  ['report_rejected_422', 'HTTP 422'],
  ['dependency_artifact_missing', 'Не получен отчёт предыдущего задания'],
  ['report_upload_failed', 'не получил подтверждение загрузки отчёта'],
  ['report_preparation_failed', 'не смог подготовить отчёт'],
  ['report_invalid_json', 'не удалось прочитать JSON'],
  ['report_collection_failed', 'не смог собрать отчёт'],
  ['report_format_invalid', 'Формат отчёта не соответствует ожидаемому'],
  ['report_redaction_failed', 'не смог скрыть конфиденциальные данные'],
  ['report_packaging_failed', 'не смог упаковать отчёт'],
  ['report_missing', 'не получил отчёт для проверки'],
  ['report_exit_unexpected', 'неожиданного кода завершения процесса'],
  ['report_hash_mismatch', 'Контрольная сумма отчёта не совпадает'],
  ['report_read_failed', 'не смог прочитать полученный отчёт'],
  ['report_exit_mismatch', 'Содержимое отчёта не соответствует коду завершения процесса'],
  ['report_incomplete', 'Инструмент не подтвердил полноту отчёта'],
  ['report_too_large', 'Превышен предел размера отчёта'],
  ['report_unknown_file', 'Отчёт ссылается на файл за пределами проверенного набора'],
])('explains %s without treating process exit 0 as a successful job', (diagnostic, message) => {
  const html = renderRun('failed', undefined, [failedJob('checkov', diagnostic, 0)]);
  const [summary, card] = html.split('id="scanner-job-checkov"');
  expect(summary).toContain(message);
  expect(summary).toContain('Код завершения процесса — 0.');
  expect(card).toContain(message);
  expect(card).toContain('<code>' + diagnostic + '</code>');
  expect(html).not.toMatch(/Точная причина не записана|Сохранённых находок — 0/);
});

it('explains report failures recorded on jobs without an attempt or dependency', () => {
  const item = {...job('j', 'checkov', 'failed', 'error'), diagnostic_code: 'report_missing'};
  const [summary, card] = renderRun('failed', 4, [item]).split('id="scanner-job-j"');
  for (const part of [summary, card]) {
    expect(part).toContain('Devard не получил отчёт для проверки.');
    expect(part).not.toMatch(/Зависимость задания недоступна|Код завершения процесса/);
  }
});

it('distinguishes a rejected report from successful partial coverage in a mixed run', () => {
  const item = failedJob('checkov', 'report_incomplete', 0);
  const html = renderRun('partial', 4, [
    item, job('other', 'osv', 'succeeded', 'partial'), job('ok', 'semgrep', 'succeeded', 'complete'),
  ], {}, true);
  const summary = html.split('id="run-coverage-title"')[1].split('</section>')[0];
  expect(summary).toContain('1 из 3');
  expect(summary).toContain('Инструмент не подтвердил полноту отчёта. Код завершения процесса — 0.');
  expect(summary).toContain('Проверка зависимостей по файлам проекта выполнена частично.');
  expect(html).toContain('Сохранённая запись');
  expect(html).not.toMatch(/run-failures-title|Находок в рамках профиля нет/);
});

it('shows a stale queue diagnosis with and without an old Grype attempt', () => {
  const item = failedJob('grype', 'runner_error', 1);
  item.scanner_profile = {...profile, database_built_at: '2026-01-01T01:00:00Z'};
  item.attempt!.started_at = '2026-01-04T01:00:05Z';
  expect(renderRun('failed', undefined, [item])).toContain('база была старше 72 часов');
  item.attempt!.started_at = '2026-01-04T01:00:00Z';
  expect(renderRun('failed', undefined, [item])).not.toContain('база была старше 72 часов');
  const blocked = {...item, attempt: null, attempts: [], diagnostic_code: 'database_expired'};
  expect(renderRun('failed', undefined, [blocked])).toContain('Задание не выдано исполнителю');
});

it('shows Semgrep parser errors even if all supported files were listed', () => {
  const item = failedJob('semgrep', '', 0);
  item.status = item.attempt!.status = 'succeeded';
  item.coverage = 'partial';
  item.attempt!.semgrep_coverage = {expected_files: 4, scanned_files: 4, error_count: 2, parse_error_count: 1};
  const html = renderRun('partial', 9, [item]);
  expect(html).toContain('Файлов в отчёте Semgrep — 4 из 4 подходящих');
  expect(html).toContain('Ошибок — 2, из них при разборе файлов — 1');
});

it('does not present an empty Semgrep input as an analysis with no findings', () => {
  const item = failedJob('semgrep', '', 0);
  item.status = item.attempt!.status = 'succeeded';
  item.coverage = 'unsupported';
  item.attempt!.semgrep_coverage = {expected_files: 0, scanned_files: 0, error_count: 0, parse_error_count: 0};
  const page = renderRun('partial', 1, [item]);
  expect(page).toContain('Для профиля Semgrep подходит 0 файлов из 1');
  expect(page).toContain('Анализ кода не выполнялся');
  expect(page).not.toMatch(/0 из 0 подходящих|Сохранённых находок — 0/);
});

it.each([
  ['failed', 'error', 'Запуск завершился с ошибкой'],
  ['timed_out', 'error', 'Истекло время проверки'],
  ['cancelled', 'partial', 'Проверка отменена'],
  ['partial', 'unsupported', 'Нет подходящих данных'],
  ['partial', 'partial', 'Проверка выполнена частично'],
  ['completed', 'unknown', 'Полнота проверки не подтверждена'],
])('qualifies empty results for %s with coverage %s', (status, coverage, message) => {
  const body = renderRun(status, undefined, [], {coverage}).split('Находки этого запуска')[1];
  expect(body).toContain(message);
  expect(body).not.toMatch(/Находок пока нет|Находок в рамках профиля нет/);
});

it('requires consistent run and job evidence for an empty completed result', () => {
  const ok = job('ok', 'semgrep', 'succeeded', 'complete');
  const clean = 'Находок в рамках профиля нет';
  expect(renderRun('completed', undefined, [ok], {coverage: 'complete'})).toContain(clean);
  expect(renderRun('completed', undefined, [], {coverage: 'complete'})).not.toContain(clean);
  expect(renderRun('completed', undefined, [syft], {coverage: 'complete'})).not.toContain(clean);
});

it('retains results saved before another scanner failed and marks them incomplete', () => {
  const page = renderRun('failed', undefined, [
    job('ok', 'semgrep', 'succeeded', 'complete'), failedJob('codeql', 'runner_error', 99),
  ], {coverage: 'error'}, true);
  const section = page.split('Находки этого запуска')[1];
  expect(section).toContain('Запуск завершился с ошибкой');
  expect(section).toContain('Сохранённая запись');
  expect(section).not.toContain('Находок в рамках профиля нет');
});

it.each(['running', 'cancelling'])('retains saved records while a run is %s', status => {
  const section = renderRun(status, undefined, savedJobs, {}, true).split('Находки этого запуска')[1];
  expect(section).toContain('Сохранённая запись');
  expect(section).not.toContain('Загрузка…');
});

it('does not synthesize zero severity counts for a failed or unverified run', () => {
  const failed = renderToStaticMarkup(<RunSeveritySummary run={savedRun('failed')} severity_counts={{}}
    jobs_total={3} jobs_finished={3}/>);
  expect(failed).toContain('Запуск завершился с ошибкой');
  expect(failed).not.toMatch(/badge|Находок в рамках профиля нет/);
  const incomplete = renderToStaticMarkup(<RunSeveritySummary run={savedRun('completed', {coverage: 'complete'})}
    severity_counts={{}} jobs_total={3} jobs_finished={2}/>);
  expect(incomplete).toContain('Полнота проверки не подтверждена');
});

it('shows all saved severities even if another job timed out', () => {
  const summary = renderToStaticMarkup(<RunSeveritySummary run={savedRun('timed_out')}
    severity_counts={{critical: 0, high: 1, low: 2, info: 3, unknown: 4}} jobs_total={2} jobs_finished={2}/>);
  expect(summary).toContain('Истекло время проверки');
  for (const label of ['1 High', '2 Low', '3 Info', '4 без распознанного уровня']) expect(summary).toContain(label);
  expect(summary).not.toContain('0 Crit');
});

it('never treats an unrecognized severity as a confirmed empty run', () => {
  const run = savedRun('completed', {coverage: 'complete'});
  const summary = (counts: Record<string, number>) => renderToStaticMarkup(
    <RunSeveritySummary run={run} severity_counts={counts} jobs_total={1} jobs_finished={1}/>
  );
  expect(summary({})).toContain('В сводке нет сохранённых находок');
  expect(summary({legacy: 5})).toContain('5 без распознанного уровня');
  expect(summary({legacy: 5})).not.toContain('В сводке нет сохранённых находок');
});

it('does not describe a terminal run with missing timestamps as active', () => {
  expect(duration(savedRun('cancelled'))).not.toContain('Ещё не началось');
  expect(duration(savedRun('failed', {started_at: '2026-01-01T12:00:00Z'}))).not.toContain('выполняется');
});

it('shows counts for the pinned Semgrep profile only when the API can verify them', () => {
  expect(renderToStaticMarkup(<SemgrepPolicySummary profile={profile}/>)).toBe('');
  const current = {...profile, semgrep_language_counts: {javascript: 13, typescript: 10, python: 70}};
  const html = renderToStaticMarkup(<SemgrepPolicySummary profile={current}/>);
  expect(html).toContain('в этом запуске');
  expect(html).toMatch(/Python.*70.*JavaScript.*13.*TypeScript.*10/);
  expect(renderToStaticMarkup(<SemgrepPolicySummary profile={current} approved/>)).toContain('утверждённого профиля');
});
