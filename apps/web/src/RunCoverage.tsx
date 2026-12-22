import {terminal, type JobList, type Run} from './api';
import type {Attempt, SBOMSummary, SemgrepCoverage} from '../../../packages/contracts/client';
import {progressLabel} from './ScannerActivity';

type CoverageJob = Pick<JobList['results'][number], 'id' | 'scanner' | 'status' | 'coverage' | 'diagnostic_code' | 'attempt'>
  & Partial<Pick<JobList['results'][number], 'scanner_profile' | 'depends_on'>>;

const names: Record<string, string> = {
  semgrep: 'Semgrep', syft: 'Syft', grype: 'Grype', trivy: 'Trivy',
  gitleaks: 'Gitleaks', checkov: 'Checkov', osv: 'OSV-Scanner', codeql: 'CodeQL',
  'sbom-import': 'Импорт SBOM', sonar: 'SonarQube',
};

type PlanStatus = NonNullable<Run['static_plan']>[number]['status'];
const planLabels: Record<PlanStatus, string> = {
  scheduled: 'Запланировано',
  not_configured: 'Нет настройки',
  not_applicable: 'Нет подходящих файлов',
  gitlab_required: 'Требуется импорт из GitLab',
  ref_mismatch: 'Ветка не соответствует привязке',
  busy: 'Уже идёт другая проверка',
  private_only: 'Только для приватных репозиториев',
};

export function StaticPlan({plan}: {plan: Run['static_plan']}) {
  if (!plan?.length) return null;
  const groups = new Map<PlanStatus, string[]>();
  for (const {scanner, status} of plan) {
    const group = groups.get(status) ?? [];
    group.push(names[scanner] ?? scanner);
    groups.set(status, group);
  }
  return <div className="run-applicability">
    <h3>План статического анализа · {groups.get('scheduled')?.length ?? 0} из {plan.length}</h3>
    {Array.from(groups, ([status, scanners]) =>
      <p key={status}><strong>{scanners.join(', ')}</strong> · {planLabels[status] ?? status}</p>)}
  </div>;
}

export function isInventory(job: Pick<CoverageJob, 'scanner'>) {
  return job.scanner === 'syft' || job.scanner === 'sbom-import';
}

export function semgrepSummary(data: SemgrepCoverage) {
  if (!data.expected_files && !data.scanned_files && !data.error_count) {
    return 'Для профиля Semgrep нет подходящих файлов. Анализ кода не выполнялся.';
  }
  return `Файлов в отчёте Semgrep — ${data.scanned_files} из ${data.expected_files} подходящих. ` +
    `Ошибок — ${data.error_count}, из них при разборе файлов — ${data.parse_error_count}.`;
}

export function databaseMessage(code: string) {
  if (code === 'database_expired') return 'Срок действия базы истёк в очереди. Задание не выдано исполнителю.';
  if (code === 'database_timestamp_invalid') return 'Дата базы недоступна или некорректна. Задание не выдано исполнителю.';
  return null;
}

// Interpret legacy runner_error only for the matching scanner and failed attempt.
export function diagnosticMessage(job: CoverageJob, attempt: Attempt) {
  if (attempt.status !== 'failed') return null;
  switch (attempt.diagnostic_code) {
    case 'report_invalid_json': return 'При подготовке отчёта не удалось прочитать JSON.';
    case 'report_preparation_failed': return 'Исполнитель не смог подготовить отчёт для передачи в Devard.';
    case 'report_rejected': return 'Devard отклонил отчёт при загрузке. Проверьте формат и размер отчёта.';
    case 'report_upload_failed': return 'Исполнитель не получил подтверждение загрузки отчёта от Devard.';
  }
  if (job.scanner === 'codeql' && (attempt.diagnostic_code === 'runner_error' ||
      attempt.diagnostic_code.startsWith('codeql_'))) {
    switch (attempt.exit_code) {
      case 99: return 'CodeQL не хватило памяти. Проверьте лимиты процесса и контейнера.';
      case 32: return 'CodeQL не извлёк код для анализа. Проверьте язык исходников и профиль сборки.';
      case 33: return 'CodeQL не успел выполнить запросы за отведённое время.';
    }
  }
  if (['grype', 'trivy'].includes(job.scanner) && attempt.diagnostic_code === 'runner_error') {
    const built = Date.parse(job.scanner_profile?.database_built_at ?? '');
    const started = Date.parse(attempt.started_at ?? '');
    if (started - built > 72 * 3600 * 1000) {
      return 'На момент выдачи задания база была старше 72 часов. Текст ошибки сканера не сохранён.';
    }
  }
  return null;
}

function failedJavaScriptExtraction(job: CoverageJob) {
  const {attempt} = job;
  if (job.scanner !== 'codeql' || job.status !== 'failed' || attempt?.status !== 'failed' ||
      attempt.exit_code !== 32 || !['runner_error', 'codeql_no_extracted_code'].includes(attempt.diagnostic_code)) {
    return false;
  }
  // A multilingual run can have passed the JavaScript stage before another language failed.
  const last = attempt.progress?.at(-1);
  return last?.stage === 'codeql_database' && last.language === 'javascript';
}

export function RunExplanation({run, jobs}: {run: Run; jobs: CoverageJob[]}) {
  if (run.status !== 'partial' && run.status !== 'failed') return null;
  const input = run.input_summary;
  const docs = input?.readme_only || input?.documentation_only;
  const extraction = jobs.some(failedJavaScriptExtraction);
  if (!docs && !extraction) return null;

  const saved = jobs
    .filter(job => job.status === 'succeeded' && (job.coverage === 'complete' || job.coverage === 'partial'))
    .map(job => names[job.scanner])
    .filter(Boolean);
  return <>
    {docs && <p className="notice" role="note">
      <strong>{input.readme_only ? 'В снимке только README.' : 'В снимке только документация.'}</strong>{' '}
      В проверку не попали файлы с исходным кодом. Ноль находок не подтверждает безопасность приложения.{' '}
      {run.source.kind === 'gitlab'
        ? 'Выберите ветку или коммит с исходным кодом и повторите проверку.'
        : 'Загрузите архив с исходным кодом и повторите проверку.'}
    </p>}
    {extraction && <p className="notice" role="note">
      <strong>CodeQL не извлёк код JavaScript/TypeScript для анализа.</strong>{' '}
      Последний записанный этап — создание базы CodeQL. Код завершения — 32. При нехватке памяти CodeQL возвращает 99.{' '}
      {input && !docs && <>
        Всего файлов в снимке — {input.file_count}, из них JavaScript/TypeScript — {input.javascript_files},
        HTML/Vue — {input.markup_files}.{' '}
      </>}
      {saved.length > 0 && <>Результаты других проверок сохранены ({saved.join(', ')}).{' '}</>}
      Покрытие запуска неполное.
    </p>}
  </>;
}

export function RunApplicability({run, jobs}: {run: Run; jobs: CoverageJob[]}) {
  const represented = new Set([
    ...jobs.map(job => job.scanner),
    ...(run.static_plan?.map(stage => stage.scanner) ?? []),
    ...(run.ci?.stages.map(stage => stage.scanner) ?? []),
  ]);
  const inapplicable = (run.not_applicable_scanners ?? []).filter(name => !represented.has(name));
  const absent = terminal(run.status) && !represented.has('codeql') && !inapplicable.includes('codeql');
  if (!inapplicable.length && !absent) return null;
  return <div className="run-applicability">
    {inapplicable.length > 0 && <p>
      <strong>{inapplicable.map(name => names[name]).join(', ')}</strong> · В снимке нет подходящих файлов.
      Задания для этих инструментов не создавались и в подсчёт покрытия не входят.
    </p>}
    {absent && <p><strong>CodeQL</strong> не входил в этот запуск.</p>}
  </div>;
}

export function jobCovered(job: Pick<CoverageJob, 'status' | 'coverage'>) {
  return job.status === 'succeeded' && job.coverage === 'complete';
}

function failure(job: CoverageJob) {
  const reason = failureReason(job);
  const latest = job.attempt?.status === job.status && job.attempt.progress?.at(-1);
  return latest ? reason + ' Последний записанный этап — ' + progressLabel(latest, job.scanner) : reason;
}

function failureReason(job: CoverageJob) {
  const attempt = job.attempt;
  const database = databaseMessage(job.diagnostic_code);
  if (database) return database;
  if (job.status === 'timed_out') {
    if (attempt?.status === 'timed_out' && attempt.diagnostic_code === 'lease_expired') {
      return 'Истёк срок закрепления задания за исполнителем.';
    }
    return 'Истекло время выполнения задания.';
  }
  if (job.diagnostic_code === 'dependency_failed') return 'Предыдущее задание завершилось без результата.';
  if (job.diagnostic_code === 'dependency_artifact_missing') return 'Не получен отчёт предыдущего задания.';
  if (job.diagnostic_code === 'dependency_invalid') return 'Связь между заданиями некорректна.';
  if (attempt?.status === 'failed') {
    const exit = attempt.exit_code == null ? '' : ` Код завершения процесса — ${attempt.exit_code}.`;
    const known = diagnosticMessage(job, attempt);
    if (known) return known + exit;
    switch (attempt.diagnostic_code) {
      case 'report_validation_failed': return 'Devard не принял отчёт на этапе проверки.' + exit + ' Точная причина не записана.';
      case 'runner_error': return 'Исполнитель сообщил об ошибке выполнения.' + exit + ' Точная причина не записана.';
    }
    return 'Задание завершилось с ошибкой.' + exit;
  }
  return 'Задание завершилось с ошибкой.';
}

export function RunFailures({jobs}: {jobs: CoverageJob[]}) {
  const failed = jobs.filter(job => job.status === 'failed' || job.status === 'timed_out');
  if (!failed.length) return null;
  return <section className="run-coverage" aria-labelledby="run-failures-title">
    <div className="run-coverage-heading">
      <h3 id="run-failures-title">Ошибки выполнения</h3>
    </div>
    <ul>
      {failed.map(job => <li key={job.id}>
        <a href={'#scanner-job-' + job.id}>{names[job.scanner] ?? job.scanner}</a>
        <span>{failure(job)}</span>
      </li>)}
    </ul>
  </section>;
}

// Only explain recorded outcomes. An unsuccessful attempt is never evidence
// that the snapshot had no supported files or no components.
function explanation(job: CoverageJob, fileCount?: number, inventory?: CoverageJob, sbom?: SBOMSummary) {
  if (job.status === 'skipped') {
    return job.diagnostic_code === 'dependency_empty'
      ? 'Пропущено. В перечне компонентов Syft нет записей для проверки.'
      : 'Задание пропущено.';
  }
  if (job.status === 'failed' || job.status === 'timed_out') return failure(job);
  if (job.status === 'cancelled') return 'Задание отменено.';
  if (job.status !== 'succeeded') return 'Результат задания не подтверждён.';
  if (job.coverage === 'unsupported') {
    if (job.scanner === 'semgrep') {
      if (fileCount === 0) return 'В снимке нет файлов.';
      return fileCount === undefined
        ? 'В снимке нет файлов, подходящих для профиля Semgrep.'
        : `Для профиля Semgrep подходит 0 файлов из ${fileCount}.`;
    }
    if (job.scanner === 'syft') return 'В перечне программных компонентов (SBOM) — 0 записей.';
    return 'В этом снимке нет подходящих данных для проверки.';
  }
  if (job.coverage === 'partial') {
    if (job.scanner === 'semgrep' && job.attempt?.status === 'succeeded' && job.attempt.semgrep_coverage) {
      return semgrepSummary(job.attempt.semgrep_coverage);
    }
    if (job === inventory) {
      const details = ['Перечень компонентов (SBOM) неполный.'];
      if (sbom?.unresolved_version_count) {
        details.push(`Без точной версии — ${sbom.unresolved_version_count} из ${sbom.component_count}.`);
      }
      if (sbom?.missing_purl_count) {
        details.push(`Без идентификатора пакета (PURL) — ${sbom.missing_purl_count} из ${sbom.component_count}.`);
      }
      return details.join(' ');
    }
    if ((job.scanner === 'grype' || job.scanner === 'trivy') &&
        inventory?.coverage === 'partial' && job.depends_on === inventory.id) {
      return 'Проверка зависимостей опирается на неполный SBOM.';
    }
    if (job.scanner === 'osv') return 'Проверка зависимостей по файлам проекта выполнена частично.';
    return 'Задание выполнено, покрытие подтверждено лишь частично.';
  }
  return 'Полнота проверки не подтверждена.';
}

export function RunCoverage({jobs, fileCount, sbom}: {jobs: CoverageJob[]; fileCount?: number; sbom?: SBOMSummary}) {
  const inventory = jobs.find(job => isInventory(job) && job.status === 'succeeded');
  const covered = jobs.filter(jobCovered);
  const groups = new Map<string, CoverageJob[]>();
  for (const job of jobs) {
    if (jobCovered(job)) continue;
    const reason = explanation(job, fileCount, inventory, sbom);
    const group = groups.get(reason) ?? [];
    group.push(job);
    groups.set(reason, group);
  }
  if (!groups.size) return null;
  const sast = covered.filter(job => job.scanner === 'semgrep' || job.scanner === 'codeql');
  const other = covered.filter(job => !sast.includes(job));
  if (sast.length) groups.set('Анализ исходного кода (SAST) завершён с полным покрытием в рамках профиля.', sast);
  if (other.length) groups.set('Полное покрытие в рамках профиля.', other);

  return <section className="run-coverage" aria-labelledby="run-coverage-title">
    <div className="run-coverage-heading">
      <h3 id="run-coverage-title">Почему покрытие неполное</h3>
      <span>Заданий с полным покрытием — <strong>{covered.length} из {jobs.length}</strong></span>
    </div>
    <ul>
      {[...groups].map(([reason, group]) => <li key={reason}>
        <span className="run-coverage-scanners">{group.map(job =>
          <a key={job.id} href={'#scanner-job-' + job.id}>{names[job.scanner] ?? job.scanner}</a>
        )}</span>
        <span>{reason}{inventory?.coverage === 'partial' && group.includes(inventory) &&
          <> <a href="#run-sbom">Состав зависимостей</a></>}</span>
      </li>)}
    </ul>
  </section>;
}
