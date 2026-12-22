import {QueryClient, QueryClientProvider} from '@tanstack/react-query';
import {renderToStaticMarkup} from 'react-dom/server';
import {MemoryRouter} from 'react-router-dom';
import {expect, it} from 'vitest';
import type {OverviewRun, Portfolio, SeverityCounts} from '../../../packages/contracts/client';
import {Projects} from './Projects';
import {Overview} from './Overview';
import {projectPageParams} from './ProjectPagination';

function renderProjects(total: number, page: number, size = 20, counts: SeverityCounts = {}) {
  const params = projectPageParams(new URLSearchParams({q: 'ui & api', gate: 'fail'}), page).toString();
  const client = new QueryClient();
  const data: Portfolio = {
    total,
    next_page: page * size < total ? page + 1 : null,
    results: Array.from({length: Math.min(size, total - (page - 1) * size)}, (_, i) => ({
      project: {id: String(i), name: 'App', organization_id: 'org', group_id: null,
        permissions: [], sources: [], team_name: '', technology_stack: ''},
      owners: [], organization: 'Example', namespace: null, scan: null,
      severity_counts: counts, gate_status: 'fail', has_active_run: false,
    })),
  };
  client.setQueryData(['portfolio', params], data);
  const html = renderToStaticMarkup(
    <MemoryRouter initialEntries={['/?' + params]}>
      <QueryClientProvider client={client}><Projects/></QueryClientProvider>
    </MemoryRouter>
  );
  client.clear();
  return html;
}

it('shows informational and unrated project findings even when all four rated counts are zero', () => {
  const html = renderProjects(1, 1, 20, {info: 5, unknown: 1});
  for (const label of ['C: 0', 'H: 0', 'M: 0', 'L: 0', 'Info: 5', 'Unknown: 1']) {
    expect(html).toContain(label);
  }
  expect(html).toContain('Информационные замечания 5');
  expect(html).toContain('Без оценки критичности 1');
  expect(renderProjects(1, 1, 20, {info: 0, unknown: 0})).not.toMatch(/Info:|Unknown:/);
  const info = renderProjects(1, 1, 20, {low: 2, info: 5});
  expect(info).toContain('L: 2');
  expect(info).toContain('Info: 5');
  expect(info).not.toContain('Unknown:');
});

function renderOverview(counts: SeverityCounts, runs: OverviewRun[] = []) {
  const client = new QueryClient();
  const active = Object.values(counts).reduce((total, n) => total + n, 0);
  const html = renderToStaticMarkup(<MemoryRouter><QueryClientProvider client={client}>
    <Overview project={{id: 'demo', name: 'App', organization_id: 'org', group_id: null,
      permissions: [], sources: [], team_name: '', technology_stack: ''}}
      data={{project_id: 'demo', active_findings: active, total_findings: active + 3,
        severity_counts: counts, weekly: {new: 0, resolved: 0}, trend: [], runs,
        categories: [{name: 'SAST', count: active - (counts.unknown ?? 0)}, {name: 'Secrets', count: 0},
          {name: 'Vulnerable dependencies', count: 0}, {name: 'IaC', count: counts.unknown ?? 0}],
        latest_gate: null, observed_at: ''}}/>
  </QueryClientProvider></MemoryRouter>);
  client.clear();
  return html;
}

it('links each active severity from Home and renders the fourth source category', () => {
  const html = renderOverview({info: 5, unknown: 1});
  for (const key of ['critical', 'high', 'medium', 'low', 'info', 'unknown']) {
    expect(html).toContain('href="/projects/demo/findings?active_only=true&amp;severity=' + key + '"');
  }
  expect(html).toMatch(/INFO<.*?<strong>5<\/strong>/);
  expect(html).toMatch(/UNKNOWN<.*?<strong>1<\/strong>/);
  expect(html).toContain('conic-gradient');
  expect(html).not.toContain('undefined');
  expect(html).toContain('Среди активных находок только информационные замечания');
  expect(renderOverview({unknown: 1})).toContain('не определена критичность');
  expect(renderOverview({info: 5, low: 1})).not.toContain('kpi-explanation');
  expect(renderOverview({})).not.toContain('kpi-explanation');
});

it('explains five active Info findings without adding both runs of the same revision', () => {
  const runs: OverviewRun[] = ['run-2', 'run-1'].map(id => ({
    severity_counts: {info: 5}, jobs_total: 8, jobs_finished: 8,
    run: {
      id, project_id: 'demo', snapshot_id: 'snapshot', status: 'partial', coverage: 'partial',
      source: {kind: 'gitlab', instance_url: 'https://example.test', remote_project_id: 1,
        repository_path: 'test/demo', ref: 'main', commit_sha: 'a'.repeat(40), tree_sha: 'b'.repeat(40),
        web_url: 'https://example.test/test/demo'},
      scanner_profile: {id: 'profile', languages: [], rule_count: null, scanner_version: null,
        rules_sha256: null, database_sha256: null, database_built_at: null, database_schema: null},
      blocked_reason: null, created_at: '2026-01-01T00:00:00Z', started_at: null, finished_at: null,
    },
  }));
  const html = renderOverview({info: 5}, runs);
  expect(html).toContain('Все активные находки — информационные замечания (Info).');
  const cards = html.split('class="kpi-grid"')[1].split('class="analytics-grid"')[0];
  expect(cards.match(/<strong>5<\/strong>/g)).toHaveLength(1);
  expect(cards.match(/<strong>0<\/strong>/g)).toHaveLength(5);
  expect(html.match(/5 Info/g)).toHaveLength(2);
});

it('offers direct links above and below the project rows', () => {
  const html = renderProjects(61, 1);
  expect(html.match(/Страница 1 из 4/g)).toHaveLength(2);
  expect(html.match(/aria-current="page">1</g)).toHaveLength(2);
  for (const page of [2, 3, 4]) expect(html).toContain('aria-label="Страница ' + page + '"');
  expect(html).not.toContain('Предыдущая страница');
  expect(html).toContain('Следующая страница');
});

it('preserves both filters and leaves the first page URL canonical', () => {
  const html = renderProjects(121, 3);
  expect(html).toContain('href="/?q=ui+%26+api&amp;gate=fail"');
  expect(html).toContain('href="/?q=ui+%26+api&amp;gate=fail&amp;page=4"');
  expect(html).not.toContain('&amp;page=1"');
  expect(html).toContain('Предыдущая страница');
  expect(html).toContain('Следующая страница');
});

it('uses the last page number even when only one project remains', () => {
  const html = renderProjects(181, 10);
  expect(html).toContain('Страница 10 из 10');
  expect(html).toContain('aria-label="Страница 1"');
  expect(html).toContain('aria-label="Страница 9"');
  expect(html).not.toContain('Следующая страница');
});

it('keeps the page window bounded with links to both ends of a large list', () => {
  const html = renderProjects(10000, 42, 10);
  expect(html.match(/aria-label="Страница \d+"/g)).toHaveLength(8);
  for (const page of [1, 41, 43, 1000]) expect(html).toContain('aria-label="Страница ' + page + '"');
  expect(html).toContain('aria-current="page">42<');
  expect(html).toContain('…');
});

it('hides navigation if the filters leave one page or no projects', () => {
  expect(renderProjects(20, 1)).not.toContain('portfolio-pagination');
  expect(renderProjects(0, 1)).not.toContain('portfolio-pagination');
});
