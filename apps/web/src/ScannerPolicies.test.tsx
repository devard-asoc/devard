import {renderToStaticMarkup} from 'react-dom/server';
import {expect, it} from 'vitest';
import type {Occurrence} from '../../../packages/contracts/client';
import {PolicyNotice, policyKind, RuleFilters} from './ScannerPolicies';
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
  expect(policyKind({...query, rule_id: 'js/devard/async-array-predicate'})).toBe('logic');
  expect(policyKind({...query, rule_id: 'py/standard-rule'})).toBeUndefined();
  expect(renderToStaticMarkup(<PolicyNotice kind="logic"/>)).not.toContain('бэкдор');
  expect(renderToStaticMarkup(<PolicyNotice kind="review"/>)).toContain('недостаточно');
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
