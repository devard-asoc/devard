import {renderToStaticMarkup} from 'react-dom/server';
import {describe, expect, it} from 'vitest';
import type {ComponentProps} from 'react';
import type {FindingEvidence, Occurrence} from '../../../packages/contracts/client';
import {FindingRules, ruleLabel} from './FindingRules';

type Props = ComponentProps<typeof FindingRules>;
const finding: Props['finding'] = {rule_id: 'card-rule', path: 'demo.py', occurrences: []};
const occurrence: Occurrence = {
  id: 'o1', snapshot_id: 's1',
  provenance: {scanner: 'semgrep', scanner_version: '1.2', run_id: 'current', rules_sha256: 'c'.repeat(64)},
  location: {rule_id: 'detector-a', start_line: 4, end_line: 6, cwes: ['CWE-123']},
  snippet: 'sensitive text',
};
const evidence: FindingEvidence = {
  observation_id: 'one', scanner: 'semgrep', version: '1.2', rule: 'detector-a',
  snapshot_id: 's1', severity: 'high', run_id: 'current', run_url: '/scan-runs/current',
  observed_at: '2026-12-22', verification: 'scanner-claimed', database_built_at: null,
};
function render(overrides: Partial<Props>) {
  return renderToStaticMarkup(<FindingRules finding={finding} runId={null} {...overrides} />);
}

describe('detection rules', () => {
  it('shows the exact scanner, rule, version, digest and location without exposing evidence', () => {
    const html = render({finding: {...finding, occurrences: [occurrence, occurrence]}, data: {
      evidence: [evidence], knowledge: {references: [], entries: [{
        publisher: 'MITRE CWE', identifier: 'CWE-123', title: 'Название класса',
        url: 'https://cwe.mitre.org/data/definitions/123.html', scope: 'weakness', language: 'ru',
        description: null, version: null, conditions: [], impacts: [], mitigations: [],
      }]},
    }});
    expect(html).toContain('Semgrep 1.2');
    expect(html.match(/detector-a/g)).toHaveLength(1);
    expect(html).toContain('demo.py:4–6');
    expect(html).toContain('CWE-123 · Название класса');
    expect(html).toContain('c'.repeat(64));
    expect(html).toContain('href="/scan-runs/current"');
    expect(html).not.toContain('sensitive text');
  });

  it('keeps independent rules per tool and per id, even without enrichment', () => {
    const second = {...occurrence, location: {...occurrence.location, rule_id: 'other'}};
    const third = {...occurrence, provenance: {scanner: 'checkov'}, location: {
      ...occurrence.location, resource: 'service.storage',
    }};
    const html = render({finding: {...finding, occurrences: [occurrence, second, third]}});
    expect(html.match(/class="rule-match"/g)).toHaveLength(3);
    expect(html).toContain('other');
    expect(html).toContain('Checkov');
    expect(html).toContain('service.storage');
  });

  it('never substitutes another run or its location for selected evidence beyond history', () => {
    const props = {finding: {...finding, occurrences: [occurrence]}, runId: 'previous'};
    const html = render({...props, data: {evidence: [evidence, {...evidence,
      run_id: 'previous', version: '1.0', snapshot_id: 'older', rule: 'previous-rule',
    }]}});
    expect(html).toContain('previous-rule');
    expect(html).toContain('Semgrep 1.0');
    expect(html).not.toMatch(/detector-a|current|demo.py|CWE-123|card-rule/);
    expect(render(props)).toContain('Нет данных о правиле для выбранного запуска.');
  });

  it('shows dependency advisories with the package and the recorded alias', () => {
    const html = render({finding: {...finding, occurrences: [{
      ...occurrence, provenance: {scanner: 'grype'}, location: {
        rule_id: 'CVE-2024-12345', vulnerability_id: 'GHSA-0123-4567-8901',
        package_name: 'fixture', package_version: '2.5', start_line: null, end_line: null,
      },
    }]}});
    expect(html).toContain('Бюллетень');
    expect(html).toContain('fixture 2.5');
    expect(html).toContain('GHSA-0123-4567-8901');
    expect(html).not.toContain('demo.py');
  });

  it('matches a dynamic template by observation and escapes the description', () => {
    const html = render({finding: {...finding, dynamic: [{
      id: 'one', scanner: 'zap', run_id: 'current', target_id: 'a', target_revision: 1,
      endpoint: '/', method: 'GET', cwe: 'CWE-7', description: '<b>example</b>',
      remediation: '', evidence: {http_response: 'private response'}, deployment_provenance: 'unknown',
    }]}, data: {evidence: [{...evidence, scanner: 'zap', rule: 'template-17', snapshot_id: null}]}});
    expect(html).toContain('Шаблон проверки');
    expect(html).toContain('template-17');
    expect(html).toContain('&lt;b&gt;example&lt;/b&gt;');
    expect(html).not.toMatch(/card-rule|private response|\/scan-runs\//);
  });

  it('keeps personal CodeQL, missing data and secret checks distinct', () => {
    const html = render({finding: {...finding, codeql: [{snapshot_id: 's', start_line: 9, cwes: []}]}});
    expect(html).toContain('Запрос CodeQL');
    expect(html).toContain('Персональная проверка');
    expect(html).toContain('demo.py:9');
    expect(html).not.toContain('href');
    expect(render({})).toContain('card-rule');
    expect(ruleLabel('gitleaks')).toBe('Правило');
    expect(ruleLabel('osv')).toBe('Бюллетень');
  });

  it('links to the actual configuration path on the saved revision and the matching local evidence', () => {
    const checkov = {...occurrence, provenance: {
      scanner: 'checkov', source_kind: 'gitlab', gitlab_web_url: 'https://git.example.invalid/team/repo',
      commit_sha: 'd'.repeat(40), run_id: 'current',
    }, location: {...occurrence.location, path: 'ops/settings #1.yml', resource: 'db.primary'}};
    const html = render({finding: {...finding, id: 'f1', occurrences: [checkov]}, runId: 'current'});
    expect(html).toContain('https://git.example.invalid/team/repo/-/blob/' + 'd'.repeat(40) + '/ops/settings%20%231.yml#L4-6');
    expect(html).toContain('href="/findings/f1?run_id=current#finding-source-o1"');
    expect(html).toContain('db.primary');
    expect(html).toContain('проверку политики Checkov');
    expect(html).not.toMatch(/demo.py|sensitive text/);
    const denied = render({finding: {...finding, id: 'f1', occurrences: [checkov]},
      data: {source_access: false, evidence: []}});
    expect(denied).toContain('source:read');
    expect(denied).not.toMatch(/git.example|#finding-source/);
  });

  it('uses the pinned reason only for the exact observation and escapes the rule conditions', () => {
    const match = {...occurrence, observation_id: 'one',
      rule_basis: {kind: 'alternatives' as const, message: 'Review the configured setting.', condition: 'pattern: <flag>'}};
    const other = {...occurrence, observation_id: 'two', location: {...occurrence.location, path: 'other.py'}};
    const props = {finding: {...finding, id: 'f1', occurrences: [other, match]}};
    const html = render({...props, data: {source_access: true, evidence: [evidence]}});
    expect(html).toContain('одним из шаблонов');
    expect(html).toContain('Review the configured setting.');
    expect(html).toContain('pattern: &lt;flag&gt;');
    expect(html).not.toMatch(/other.py|sensitive text/);
    expect(render({...props, data: {source_access: false, evidence: [evidence]}})).not.toContain('pattern:');
    expect(render({...props, data: {evidence: [{...evidence, observation_id: 'absent'}]}}))
      .not.toMatch(/pattern:|demo.py|other.py|finding-source/);
    expect(render({finding: {...finding, occurrences: [other]}})).toContain('Подробное условие срабатывания не сохранено.');
  });

  it('uses only the redacted local view for secret findings and skips empty evidence', () => {
    const secret = {...occurrence, provenance: {scanner: 'gitleaks', source_kind: 'gitlab',
      gitlab_web_url: 'https://git.example.invalid/team/repo', commit_sha: 'd'.repeat(40)}};
    const context = {start_line: 4, lines: ['[REDACTED]'], total_lines: 4};
    const html = render({finding: {...finding, id: 'f1', occurrences: [{...secret, source_context: context}]}});
    expect(html).toContain('href="/findings/f1#finding-source-o1"');
    expect(html).toContain('Действительность ключа не проверялась.');
    expect(html).not.toMatch(/git.example|sensitive text/);
    expect(render({finding: {...finding, id: 'f1', occurrences: [secret]}})).not.toContain('finding-source');
  });

  it('retains the exact personal CodeQL snapshot and states when no source line is known', () => {
    const html = render({finding: {...finding, id: 'f1', codeql: [{
      observation_id: 'p1', snapshot_id: 's', start_line: null, cwes: [],
      source_context: {start_line: 1, lines: ['private'], total_lines: 1},
    }]}});
    expect(html).toContain('href="/findings/f1#finding-source-personal-p1"');
    expect(html).toContain('Сканер не указал номер строки.');
    expect(html).not.toMatch(/demo.py:1|private/);
  });
});
