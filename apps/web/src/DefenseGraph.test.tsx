import {renderToStaticMarkup} from 'react-dom/server';
import {MemoryRouter} from 'react-router-dom';
import {expect, it} from 'vitest';
import type {DefenseGroup, DefenseRecord, DefenseReference} from '../../../packages/contracts/client';
import {BriefContent} from './DefenseBrief';
import {DefenseGraph, visibleEdges} from './DefenseGraph';

const reference: DefenseReference = {
  publisher: 'MITRE CWE', identifier: 'CWE-284', language: 'ru',
  url: 'https://cwe.mitre.org/data/definitions/284.html', impacts: ['Impact from catalog'],
  mitigations: ['Advice from catalog'],
};
const record: DefenseRecord = {
  scanner: 'semgrep', rule: 'rule.current', observed_at: '2026-01-14T16:50:00Z', run_id: 'run-1',
  snapshot_id: 'snap-1', cwes: ['CWE-284'], references: [reference], package_name: null,
  package_version: null, fixed_versions: [],
};
const group: DefenseGroup = {
  id: 'g1', size: 3, basis: 'confirmed', areas: ['access'], joint_impacts: [],
  members: [[2], [1, 3], [2]].map((related, index) => ({
    id: 'f' + index, title: 'Title ' + index, severity: 'medium', number: index + 1,
    areas: ['access'], record, related, related_count: related.length,
  })),
};

function brief(source: DefenseRecord | null) {
  const member = {...group.members[0], record: source};
  if (source?.package_name) member.areas = ['dependencies'];
  const updated = {...group, members: [member, ...group.members.slice(1)]};
  return renderToStaticMarkup(<MemoryRouter><BriefContent member={member} group={updated}
    active={13} basis="Confirmed" project="Demo"/></MemoryRouter>);
}

it('draws each recorded relationship once, without inferring indirect links or directions', () => {
  expect(visibleEdges(group)).toEqual([{a: 1, b: 2}, {a: 2, b: 3}]);
  const html = renderToStaticMarkup(<DefenseGraph group={group} selected={group.members[0]} choose={() => {}}/>);
  expect(html.match(/<line /g)).toHaveLength(2);
  expect(html).not.toContain('marker-end');
  expect(html).not.toContain('marker-start');
  expect(visibleEdges({...group, members: group.members.slice(1)})).toEqual([{a: 2, b: 3}]);
});

it('separates hypotheses, file and component matches, and unrelated findings', () => {
  expect(visibleEdges({...group, basis: 'hypothesis', members: group.members.slice(1)})).toEqual([{a: 2, b: 3}]);
  for (const basis of ['file', 'component'] as const) {
    expect(visibleEdges({...group, basis})).toEqual([{a: 1, b: 0}, {a: 2, b: 0}, {a: 3, b: 0}]);
  }
  expect(visibleEdges({...group, basis: 'single'})).toEqual([]);
});

it('uses only relevant approved references and points to the recorded run', () => {
  const html = brief({...record, references: [
    reference,
    {...reference, url: 'https://untrusted.invalid', mitigations: ['Untrusted advice']},
    {...reference, identifier: 'CWE-200', url: 'https://cwe.mitre.org/data/definitions/200.html',
      mitigations: ['Different weakness']},
  ]});
  for (const text of ['href="/scan-runs/run-1"', 'snap-1', 'rule.current', 'Advice from catalog',
    'Impact from catalog', 'Данные проекта не меняются', '<b>12</b>']) expect(html).toContain(text);
  expect(html).not.toMatch(/Untrusted advice|Different weakness|untrusted\.invalid/);
});

it('displays recorded versions, distinguishes missing fixes and withholds advice without evidence', () => {
  const dependency = {...record, scanner: 'trivy', package_name: 'demo', package_version: '1.2',
    references: [], cwes: [], fixed_versions: ['1.3', '2.0']};
  expect(brief(dependency)).toContain('1.3, 2.0');
  expect(brief({...dependency, fixed_versions: []})).toContain('не указал версию');
  expect(brief(null)).not.toMatch(/План защиты|rule.current|Advice from catalog/);
});
