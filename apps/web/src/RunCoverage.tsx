import type {JobList} from './api';

type CoverageJob = Pick<JobList['results'][number], 'id' | 'scanner' | 'status' | 'coverage' | 'diagnostic_code'>;

const names: Record<string, string> = {
  semgrep: 'Semgrep', syft: 'Syft', grype: 'Grype', trivy: 'Trivy',
  gitleaks: 'Gitleaks', checkov: 'Checkov', osv: 'OSV-Scanner', codeql: 'CodeQL',
};

function complete(job: CoverageJob) {
  return job.status === 'succeeded' && job.coverage === 'complete';
}

// Only explain recorded outcomes. An unsuccessful attempt is never evidence
// that the snapshot had no supported files or no components.
function explanation(job: CoverageJob, fileCount?: number) {
  if (job.status === 'skipped') {
    return job.diagnostic_code === 'dependency_empty'
      ? 'Пропущено. В перечне компонентов Syft нет записей для проверки.'
      : 'Задание пропущено.';
  }
  if (job.status === 'failed') return 'Задание завершилось с ошибкой.';
  if (job.status === 'timed_out') return 'Истекло время выполнения задания.';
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
  if (job.coverage === 'partial') return 'Задание выполнено, покрытие подтверждено лишь частично.';
  return 'Полнота проверки не подтверждена.';
}

export function RunCoverage({jobs, fileCount}: {jobs: CoverageJob[]; fileCount?: number}) {
  const covered = jobs.filter(complete);
  const groups = new Map<string, CoverageJob[]>();
  for (const job of jobs) {
    if (complete(job)) continue;
    const reason = explanation(job, fileCount);
    const group = groups.get(reason) ?? [];
    group.push(job);
    groups.set(reason, group);
  }
  if (!groups.size) return null;
  if (covered.length) groups.set('Полное покрытие в рамках профиля.', covered);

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
        <span>{reason}</span>
      </li>)}
    </ul>
  </section>;
}
