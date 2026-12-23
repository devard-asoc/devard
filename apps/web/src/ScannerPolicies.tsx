import {labelTable, msg} from './i18n';
import type {Detail} from '../../../packages/contracts/client';

const reviewQueries = new Set([
  'py/devard/decoded-execution',
  'py/devard/alternate-approval',
  'js/devard/eval-decoded-literal',
  'java/devard/decoded-class',
]);

export function policyKind(finding: Pick<Detail, 'occurrences' | 'codeql' | 'rule_id'>) {
  const rule = finding.rule_id;
  if (finding.codeql?.length) {
    if (reviewQueries.has(rule)) return 'review';
    if (/^(py|js|java)\/devard\//.test(rule)) return 'logic';
  }
  if (finding.occurrences.some(item => item.provenance.scanner === 'semgrep')) {
    if (rule.startsWith('appsec.review.')) return 'review';
    if (rule.startsWith('appsec.logic.')) return 'logic';
  }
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
