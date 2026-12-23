import {labelTable, msg, severityLabel} from './i18n';
import type {Detail, FindingEvidence, SastRating} from '../../../packages/contracts/client';

const reviewQueries = new Set([
  'py/devard/decoded-execution',
  'py/devard/alternate-approval',
  'js/devard/eval-decoded-literal',
  'java/devard/decoded-class',
]);

export function policyKind(finding: Pick<Detail, 'occurrences' | 'codeql' | 'rule_id'>) {
  const rule = finding.rule_id;
  if (finding.codeql?.length || finding.occurrences.some(item => item.provenance.scanner === 'codeql')) {
    if (reviewQueries.has(rule)) return 'review';
    if (/^(py|js|java)\/devard\//.test(rule)) return 'logic';
  }
  if (finding.occurrences.some(item => item.provenance.scanner === 'semgrep')) {
    if (rule.startsWith('appsec.review.')) return 'review';
    if (rule.startsWith('appsec.logic.')) return 'logic';
  }
}

function ratingText(rating: SastRating) {
  switch (rating.source) {
    case 'security-score': return msg("Оценка безопасности по правилу — {0} из 10.", rating.security_score);
    case 'quality-tags': return msg("Замечание по качеству кода. У правила нет оценки риска безопасности.");
    case 'missing-score': return msg("Оценка безопасности отсутствует. Нужна ручная проверка.");
    case 'invalid-score': return msg("У правила некорректная оценка безопасности. Нужна ручная проверка.");
    case 'rule-security': return msg("Критичность задана в метаданных правила Semgrep.");
    case 'rule-level': return msg("Критичность определена по уровню правила из закреплённого набора Semgrep.");
    case 'recorded': return msg("Сохранённая оценка. Исходные данные об уровне правила недоступны.");
  }
}

type RatingEvidence = Pick<FindingEvidence, 'scanner' | 'sast' | 'severity' | 'observation_id' | 'run_id'>;

export function SastRatings({evidence, cardSeverity}: {evidence: RatingEvidence[]; cardSeverity: string}) {
  return <>{evidence.map(({scanner, sast, severity, observation_id, run_id}) => {
    if (!sast || !['semgrep', 'codeql'].includes(scanner)) return null;
    const signals = [
      sast.problem_severity && 'problem.severity · ' + sast.problem_severity,
      sast.result_level && 'SARIF · ' + sast.result_level,
      sast.engine_level && (msg("Движок ·") + " ") + sast.engine_level,
      sast.rule_level && (msg("Правило ·") + " ") + sast.rule_level,
    ].filter(Boolean);
    return <div className="sast-rating" key={observation_id}>
      <strong>{scanner === 'codeql' ? 'CodeQL' : 'Semgrep'} · {severityLabel(severity)}</strong>
      {run_id && <> · <a href={'/scan-runs/' + run_id}>{msg("Запуск")} {run_id.slice(0, 8)}</a></>}
      {run_id === null && scanner === 'codeql' && <> {msg("· Персональная проверка")}</>}
      <p>{ratingText(sast)} {scanner === 'semgrep' && severity === 'info' &&
        msg("Проверьте контекст вручную. INFO не исключает риск.")}</p>
      {signals.length > 0 && <div className="sast-signals">{signals.map(signal =>
        <code key={String(signal)}>{signal}</code>)}</div>}
      {severity !== cardSeverity && <p className="muted">
        {msg("У этого наблюдения другая оценка. В заголовке указана общая критичность карточки.")}
      </p>}
    </div>;
  })}</>;
}

export function PolicyNotice({kind}: {kind: ReturnType<typeof policyKind>}) {
  if (kind === 'review') return <p className="notice">
    {msg("Возможный признак бэкдора. Проверьте назначение кода, источник данных и историю изменений. Одного срабатывания недостаточно, чтобы подтвердить наличие бэкдора.")}
  </p>;
  if (kind === 'logic') return <p className="notice">
    {msg("Возможная логическая ошибка. Сверьте результат с требованиями и добавьте тест для граничного случая.")}
  </p>;
  return null;
}

const filters = labelTable(() => ([
  ['', msg("Все правила")],
  ['appsec.review.', msg("Признаки бэкдора")],
  ['appsec.logic.', msg("Логические ошибки")],
] as const));

export function RuleFilters({rules, search, filter}: {
  rules: string[]; search: string; filter: (value: string) => void;
}) {
  const options = filters.filter(([prefix]) => rules.some(id => id.startsWith(prefix)));
  if (options.length < 2) return null;
  return <div className="rule-filters" role="group" aria-label={msg("Фильтр списка правил")}>
    {options.map(([prefix, title]) =>
      <button type="button" className="ghost" key={prefix}
        aria-pressed={search.trim().toLowerCase() === prefix}
        onClick={() => filter(prefix)}>{title}</button>)}
  </div>;
}
