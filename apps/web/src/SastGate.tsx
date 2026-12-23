import {labelTable, msg} from './i18n';
import type {GateEvaluation} from '../../../packages/contracts/client';

const planLabels = labelTable(() => ({
  scheduled: msg("Нет обязательного задания"),
  unspecified: msg("Запуск не подтверждён"),
  not_applicable: msg("Неприменим к этому снимку"),
  not_configured: msg("Не настроен"),
  private_only: msg("За пределами области проверки"),
  conflict: msg("Противоречие в плане запуска"),
}));

type Props = Pick<GateEvaluation, 'inputs' | 'reasons'>;

function coverage(scanner: 'semgrep' | 'codeql', {inputs, reasons}: Props) {
  const job = inputs.jobs?.find(row => row.scanner === scanner);
  const hasReason = (code: string) => reasons.some(r => r.scanner === scanner && r.code === code);
  if (hasReason('codeql_plan_mismatch')) return planLabels.conflict;
  if (hasReason('missing_scanner')) return planLabels.scheduled;
  if (!job) return scanner === 'semgrep' ? planLabels.scheduled
    : planLabels[inputs.codeql_plan ?? 'unspecified'];
  if (job.limited_scope || hasReason('restricted_semgrep')) return msg("Выбраны отдельные правила или пути");
  if (job.uncovered_languages) return msg("Часть языков пропущена");
  if (job.status !== 'succeeded') return ['queued', 'running', 'blocked', 'collecting', 'starting'].includes(job.status)
    ? msg("Ожидается результат") : msg("Нет успешного результата");
  return job.coverage === 'complete' ? msg("Полное покрытие") : msg("Покрытие неполное");
}

export function SastGate(props: Props) {
  return <>
    <dl aria-label={msg("Покрытие кода на момент решения")}>
      <dt>Semgrep</dt><dd>{coverage('semgrep', props)}</dd>
      <dt>CodeQL</dt><dd>{coverage('codeql', props)}</dd>
    </dl>
    <p className="muted">
      {msg("Обязателен полный профиль Semgrep. Если CodeQL включён в план или запускался, он тоже должен завершиться с полным покрытием. Неизвестная критичность исключает PASS.")}
    </p>
  </>;
}
