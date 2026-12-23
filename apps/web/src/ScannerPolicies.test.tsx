import {renderToStaticMarkup} from 'react-dom/server';
import {expect, it} from 'vitest';
import type {Occurrence} from '../../../packages/contracts/client';
import {PolicyNotice, policyKind, RuleFilters, SastRatings} from './ScannerPolicies';
import {SourceCode} from './SourceCode';

const entry: Occurrence = {
  id: 'id', snapshot_id: 'snapshot', provenance: {scanner: 'semgrep'},
  location: {start_line: 1, end_line: 1},
};
const codeql = [{snapshot_id: 'snapshot', start_line: 1, cwes: []}];

it('distinguishes review signals, logic findings and unrelated engines', () => {
  const semgrep = {occurrences: [entry], rule_id: 'appsec.review.source.direction-override'};
  expect(policyKind(semgrep)).toBe('review');
  expect(policyKind({...semgrep, rule_id: 'appsec.logic.python.empty-range'})).toBe('logic');
  expect(policyKind({...semgrep, occurrences: []})).toBeUndefined();
  const query = {occurrences: [], codeql, rule_id: 'py/devard/alternate-approval'};
  expect(policyKind(query)).toBe('review');
  expect(policyKind({rule_id: query.rule_id,
    occurrences: [{...entry, provenance: {scanner: 'codeql'}}]})).toBe('review');
  expect(policyKind({...query, rule_id: 'js/devard/async-array-predicate'})).toBe('logic');
  expect(policyKind({...query, rule_id: 'py/standard-rule'})).toBeUndefined();
  expect(renderToStaticMarkup(<PolicyNotice kind="logic"/>)).not.toContain('бэкдор');
  expect(renderToStaticMarkup(<PolicyNotice kind="review"/>)).toContain('недостаточно');
});

it('shows the risk, diagnostic and recorded engine level separately', () => {
  const view = renderToStaticMarkup(<SastRatings cardSeverity="high" evidence={[
    {scanner: 'codeql', severity: 'info', observation_id: 'a', run_id: null,
      sast: {policy: 'code-security-v1', source: 'quality-tags', problem_severity: 'error'}},
    {scanner: 'semgrep', severity: 'info', observation_id: 'b', run_id: 'example',
      sast: {policy: 'code-security-v1', source: 'rule-security', engine_level: 'ERROR'}},
  ]}/>);
  expect(view).toContain('CodeQL · INFO');
  expect(view).toContain('Персональная проверка');
  expect(view).toContain('по качеству кода');
  expect(view).toContain('problem.severity · error');
  expect(view).toContain('Движок · ERROR');
  expect(view).toContain('Проверьте контекст вручную');
  expect(view).toContain('общая критичность карточки');
  expect(view).not.toContain('из 10');
  const rated = renderToStaticMarkup(<SastRatings cardSeverity="high" evidence={[
    {scanner: 'codeql', severity: 'high', observation_id: 'c', run_id: 'a3d94abc-example',
      sast: {policy: 'code-security-v1', source: 'security-score', security_score: 7.5}},
  ]}/>);
  expect(rated).toContain('7.5 из 10');
  expect(rated).toContain('href="/scan-runs/a3d94abc-example"');
  expect(rated).toContain('Запуск a3d94abc');
  expect(rated).not.toContain('другая оценка');
});

it('only offers filters included in the approved Semgrep profile', () => {
  function render(rules: string[]) {
    return renderToStaticMarkup(<RuleFilters rules={rules} search="appsec.review." filter={() => {}}/>);
  }
  expect(render(['old'])).toBe('');
  const view = render(['appsec.review.source.direction-override']);
  expect(view).toContain('Все правила');
  expect(view).toContain('aria-pressed="true"');
  expect(view).not.toContain('Логические ошибки');
});

it('reveals direction controls without changing stored evidence or ordinary RTL text', () => {
  const lines = ['# שלום \u202e \u2069', '# مرحبا'];
  const occurrence = {...entry, source_context: {start_line: 1, total_lines: 2, lines}};
  const view = renderToStaticMarkup(<SourceCode occurrence={occurrence} path="test.py" flagged/>);
  expect(view).toContain('שלום ⟦U+202E⟧ ⟦U+2069⟧');
  expect(view).toContain('مرحبا');
  expect(view).not.toContain('\u202e');
  expect(view).not.toContain('Уязвимая строка');
  expect(lines[0]).toContain('\u202e');
  const plain = renderToStaticMarkup(<SourceCode occurrence={{...entry, snippet: '# שלום'}} path="a.py"/>);
  expect(plain).not.toContain('невидимые символы');
});
