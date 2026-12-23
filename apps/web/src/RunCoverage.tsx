import {labelTable, msg} from './i18n';
import {terminal, type JobList, type Run} from './api';
import type {Attempt, SBOMSummary, SemgrepCoverage} from '../../../packages/contracts/client';
import {progressLabel} from './ScannerActivity';
import {reportMessage} from './reportDiagnostics';

type CoverageJob = Pick<JobList['results'][number], 'id' | 'scanner' | 'status' | 'coverage' | 'diagnostic_code' | 'attempt'>
  & Partial<Pick<JobList['results'][number], 'scanner_profile' | 'depends_on'>>;

const names: Record<string, string> = labelTable(() => ({
  semgrep: 'Semgrep', syft: 'Syft', grype: 'Grype', trivy: 'Trivy',
  gitleaks: 'Gitleaks', checkov: 'Checkov', osv: 'OSV-Scanner', codeql: 'CodeQL',
  'sbom-import': msg("Импорт SBOM"), sonar: 'SonarQube',
}));

type PlanStatus = NonNullable<Run['static_plan']>[number]['status'];
const planLabels: Record<PlanStatus, string> = labelTable(() => ({
  scheduled: msg("Запланировано"),
  not_configured: msg("Нет настройки"),
  not_applicable: msg("Нет подходящих файлов"),
  gitlab_required: msg("Требуется импорт из GitLab"),
  ref_mismatch: msg("Ветка не соответствует привязке"),
  busy: msg("Уже идёт другая проверка"),
  private_only: msg("Только для приватных репозиториев"),
}));

export function StaticPlan({plan}: {plan: Run['static_plan']}) {
  if (!plan?.length) return null;
  const groups = new Map<PlanStatus, string[]>();
  for (const {scanner, status} of plan) {
    const group = groups.get(status) ?? [];
    group.push(names[scanner] ?? scanner);
    groups.set(status, group);
  }
  return <div className="run-applicability">
    <h3>{msg("План статического анализа ·")} {groups.get('scheduled')?.length ?? 0} {msg("из")} {plan.length}</h3>
    {Array.from(groups, ([status, scanners]) =>
      <p key={status}><strong>{scanners.join(', ')}</strong> · {planLabels[status] ?? status}</p>)}
  </div>;
}

export function isInventory(job: Pick<CoverageJob, 'scanner'>) {
  return job.scanner === 'syft' || job.scanner === 'sbom-import';
}

export function semgrepSummary(data: SemgrepCoverage) {
  if (!data.expected_files && !data.scanned_files && !data.error_count) {
    return msg("Для профиля Semgrep нет подходящих файлов. Анализ кода не выполнялся.");
  }
  return (msg("Файлов в отчёте Semgrep — {0} из {1} подходящих.", data.scanned_files, data.expected_files) + " ") +
    msg("Ошибок — {0}, из них при разборе файлов — {1}.", data.error_count, data.parse_error_count);
}

export function jobDiagnosticMessage(code: string) {
  switch (code) {
    case 'database_expired': return msg("Срок действия базы истёк в очереди. Задание не выдано исполнителю.");
    case 'database_timestamp_invalid': return msg("Дата базы недоступна или некорректна. Задание не выдано исполнителю.");
    case 'dependency_empty': return msg("SBOM не содержит распознанных компонентов. Проверка уязвимостей не выполнялась.");
    case 'dependency_failed': return msg("Предыдущее задание завершилось без результата.");
    case 'dependency_artifact_missing': return msg("Не получен отчёт предыдущего задания.");
    case 'dependency_invalid': return msg("Связь между заданиями некорректна.");
    default: return reportMessage(code);
  }
}

// Interpret legacy runner_error only for the matching scanner and failed attempt.
export function diagnosticMessage(job: CoverageJob, attempt: Attempt) {
  if (attempt.status !== 'failed') return null;
  if (attempt.diagnostic_code === 'dependency_artifact_missing') {
    return jobDiagnosticMessage(attempt.diagnostic_code);
  }
  const report = reportMessage(attempt.diagnostic_code);
  if (report) return report;
  if (job.scanner === 'codeql' && (attempt.diagnostic_code === 'runner_error' ||
      attempt.diagnostic_code.startsWith('codeql_'))) {
    switch (attempt.exit_code) {
      case 99: return msg("CodeQL не хватило памяти. Проверьте лимиты процесса и контейнера.");
      case 32: return msg("CodeQL не извлёк код для анализа. Проверьте язык исходников и профиль сборки.");
      case 33: return msg("CodeQL не успел выполнить запросы за отведённое время.");
    }
  }
  if (['grype', 'trivy'].includes(job.scanner) && attempt.diagnostic_code === 'runner_error') {
    const built = Date.parse(job.scanner_profile?.database_built_at ?? '');
    const started = Date.parse(attempt.started_at ?? '');
    if (started - built > 72 * 3600 * 1000) {
      return msg("На момент выдачи задания база была старше 72 часов. Текст ошибки сканера не сохранён.");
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
      <strong>{input.readme_only ? msg("В снимке только README.") : msg("В снимке только документация.")}</strong>{' '}
      {msg("В проверку не попали файлы с исходным кодом. Ноль находок не подтверждает безопасность приложения.")}{' '}
      {run.source.kind === 'gitlab'
        ? msg("Выберите ветку или коммит с исходным кодом и повторите проверку.")
        : msg("Загрузите архив с исходным кодом и повторите проверку.")}
    </p>}
    {extraction && <p className="notice" role="note">
      <strong>{msg("CodeQL не извлёк код JavaScript/TypeScript для анализа.")}</strong>{' '}
      {msg("Последний записанный этап — создание базы CodeQL. Код завершения — 32. При нехватке памяти CodeQL возвращает 99.")}{' '}
      {input && !docs && <>
        {msg("Всего файлов в снимке —")} {input.file_count}{msg(", из них JavaScript/TypeScript —")} {input.javascript_files},
        HTML/Vue — {input.markup_files}.{' '}
      </>}
      {saved.length > 0 && <>{msg("Результаты других проверок сохранены (")}{saved.join(', ')}).{' '}</>}
      {msg("Покрытие запуска неполное.")}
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
      <strong>{inapplicable.map(name => names[name]).join(', ')}</strong> {msg("· В снимке нет подходящих файлов. Задания для этих инструментов не создавались и в подсчёт покрытия не входят.")}
    </p>}
    {absent && <p><strong>CodeQL</strong> {msg("не входил в этот запуск.")}</p>}
  </div>;
}

export function jobCovered(job: Pick<CoverageJob, 'status' | 'coverage'>) {
  return job.status === 'succeeded' && job.coverage === 'complete';
}

function failure(job: CoverageJob) {
  const reason = failureReason(job);
  const latest = job.attempt?.status === job.status && job.attempt.progress?.at(-1);
  return latest ? reason + (" " + msg("Последний записанный этап —") + " ") + progressLabel(latest, job.scanner) : reason;
}

function failureReason(job: CoverageJob) {
  const attempt = job.attempt;
  const reason = jobDiagnosticMessage(job.diagnostic_code);
  // A queue or dependency error may follow an older, unrelated attempt.
  if (reason && !job.diagnostic_code.startsWith('report_')) return reason;
  if (job.status === 'timed_out') {
    if (attempt?.status === 'timed_out' && attempt.diagnostic_code === 'lease_expired') {
      return msg("Истёк срок закрепления задания за исполнителем.");
    }
    return msg("Истекло время выполнения задания.");
  }
  if (attempt?.status === 'failed') {
    const exit = attempt.exit_code == null ? '' : (" " + msg("Код завершения процесса — {0}.", attempt.exit_code));
    const known = reason ?? diagnosticMessage(job, attempt);
    if (known) return known + exit;
    if (attempt.diagnostic_code === 'runner_error') {
      return msg("Исполнитель сообщил об ошибке выполнения.") + exit + (" " + msg("Точная причина не записана."));
    }
    return msg("Задание завершилось с ошибкой.") + exit;
  }
  return reason ?? msg("Задание завершилось с ошибкой.");
}

export function RunFailures({jobs}: {jobs: CoverageJob[]}) {
  const failed = jobs.filter(job => job.status === 'failed' || job.status === 'timed_out');
  if (!failed.length) return null;
  return <section className="run-coverage" aria-labelledby="run-failures-title">
    <div className="run-coverage-heading">
      <h3 id="run-failures-title">{msg("Ошибки выполнения")}</h3>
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
      ? msg("Пропущено. В перечне компонентов Syft нет записей для проверки.")
      : msg("Задание пропущено.");
  }
  if (job.status === 'failed' || job.status === 'timed_out') return failure(job);
  if (job.status === 'cancelled') return msg("Задание отменено.");
  if (job.status !== 'succeeded') return msg("Результат задания не подтверждён.");
  if (job.coverage === 'unsupported') {
    if (job.scanner === 'semgrep') {
      if (fileCount === 0) return msg("В снимке нет файлов.");
      return fileCount === undefined
        ? msg("В снимке нет файлов, подходящих для профиля Semgrep.")
        : msg("Для профиля Semgrep подходит 0 файлов из {0}.", fileCount);
    }
    if (job.scanner === 'syft') return msg("В перечне программных компонентов (SBOM) — 0 записей.");
    return msg("В этом снимке нет подходящих данных для проверки.");
  }
  if (job.coverage === 'partial') {
    if (job.scanner === 'semgrep' && job.attempt?.status === 'succeeded' && job.attempt.semgrep_coverage) {
      return semgrepSummary(job.attempt.semgrep_coverage);
    }
    if (job === inventory) {
      const details = [msg("Перечень компонентов (SBOM) неполный.")];
      if (sbom?.unresolved_version_count) {
        details.push(msg("Без точной версии — {0} из {1}.", sbom.unresolved_version_count, sbom.component_count));
      }
      if (sbom?.missing_purl_count) {
        details.push(msg("Без идентификатора пакета (PURL) — {0} из {1}.", sbom.missing_purl_count, sbom.component_count));
      }
      return details.join(' ');
    }
    if ((job.scanner === 'grype' || job.scanner === 'trivy') &&
        inventory?.coverage === 'partial' && job.depends_on === inventory.id) {
      return msg("Проверка зависимостей опирается на неполный SBOM.");
    }
    if (job.scanner === 'osv') return msg("Проверка зависимостей по файлам проекта выполнена частично.");
    return msg("Задание выполнено, покрытие подтверждено лишь частично.");
  }
  return msg("Полнота проверки не подтверждена.");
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
  if (sast.length) groups.set(msg("Анализ исходного кода (SAST) завершён с полным покрытием в рамках профиля."), sast);
  if (other.length) groups.set(msg("Полное покрытие в рамках профиля."), other);

  return <section className="run-coverage" aria-labelledby="run-coverage-title">
    <div className="run-coverage-heading">
      <h3 id="run-coverage-title">{msg("Почему покрытие неполное")}</h3>
      <span>{msg("Заданий с полным покрытием —")} <strong>{covered.length} {msg("из")} {jobs.length}</strong></span>
    </div>
    <ul>
      {[...groups].map(([reason, group]) => <li key={reason}>
        <span className="run-coverage-scanners">{group.map(job =>
          <a key={job.id} href={'#scanner-job-' + job.id}>{names[job.scanner] ?? job.scanner}</a>
        )}</span>
        <span>{reason}{inventory?.coverage === 'partial' && group.includes(inventory) &&
          <> <a href="#run-sbom">{msg("Состав зависимостей")}</a></>}</span>
      </li>)}
    </ul>
  </section>;
}
