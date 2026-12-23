import type {GateEvaluation} from '../../../packages/contracts/client';

const planLabels = {
  scheduled: 'Нет обязательного задания',
  unspecified: 'Запуск не подтверждён',
  not_applicable: 'Неприменим к этому снимку',
  not_configured: 'Не настроен',
  private_only: 'За пределами области проверки',
  conflict: 'Противоречие в плане запуска',
};

type Props = Pick<GateEvaluation, 'inputs' | 'reasons'>;

function coverage(scanner: 'semgrep' | 'codeql', {inputs, reasons}: Props) {
  const job = inputs.jobs?.find(row => row.scanner === scanner);
  const hasReason = (code: string) => reasons.some(r => r.scanner === scanner && r.code === code);
  if (hasReason('codeql_plan_mismatch')) return planLabels.conflict;
  if (hasReason('missing_scanner')) return planLabels.scheduled;
  if (!job) return scanner === 'semgrep' ? planLabels.scheduled
    : planLabels[inputs.codeql_plan ?? 'unspecified'];
  if (job.limited_scope || hasReason('restricted_semgrep')) return 'Выбраны отдельные правила или пути';
  if (job.uncovered_languages) return 'Часть языков пропущена';
  if (job.status !== 'succeeded') return ['queued', 'running', 'blocked', 'collecting', 'starting'].includes(job.status)
    ? 'Ожидается результат' : 'Нет успешного результата';
  return job.coverage === 'complete' ? 'Полное покрытие' : 'Покрытие неполное';
}

export function SastGate(props: Props) {
  return <>
    <dl aria-label="Покрытие кода на момент решения">
      <dt>Semgrep</dt><dd>{coverage('semgrep', props)}</dd>
      <dt>CodeQL</dt><dd>{coverage('codeql', props)}</dd>
    </dl>
    <p className="muted">
      Обязателен полный профиль Semgrep. Если CodeQL включён в план или запускался,
      он тоже должен завершиться с полным покрытием. Неизвестная критичность исключает PASS.
    </p>
  </>;
}
