import {QueryClient, QueryClientProvider} from '@tanstack/react-query';
import {renderToStaticMarkup} from 'react-dom/server';
import {MemoryRouter} from 'react-router-dom';
import {expect, it} from 'vitest';
import type {Overview as OverviewData, Portfolio, Project} from '../../../packages/contracts/client';
import {Overview} from './Overview';
import {Projects} from './Projects';
import {RepositoryLanguages} from './RepositoryLanguages';

const sample: Project = {
  id: 'one', name: 'Example', organization_id: 'org', group_id: null, team_name: '',
  technology_stack: '', permissions: [], sources: [], gitlab_path: 'example/app',
  language_source: 'gitlab',
  language_percentages: {HTML: 0, CSS: 1.6, Shell: 0.8, Dockerfile: 0.1, Python: 77.6, TypeScript: 19.9},
};

function renderRow(project: Project) {
  const query = new QueryClient();
  const data: Portfolio = {
    total: 1, next_page: null,
    results: [{project, owners: [], organization: 'Example', namespace: null, scan: null,
      severity_counts: {}, gate_status: 'not_evaluated', has_active_run: false}],
  };
  query.setQueryData(['portfolio', 'view=list'], data);
  const html = renderToStaticMarkup(<MemoryRouter initialEntries={['/?view=list']}>
    <QueryClientProvider client={query}><Projects/></QueryClientProvider>
  </MemoryRouter>);
  query.clear();
  return html;
}

it('shows a compact breakdown before any scan and links to the full project', () => {
  const html = renderRow(sample);
  expect(html).toContain('href="/projects/one"');
  expect(html).not.toContain('Стек не указан');
  expect(html).toMatch(/aria-label="Языки репозитория · По данным GitLab · Python 77,6% · TypeScript 19,9%.*HTML 0%"/);
  expect(html.match(/class="repo-language-dot"/g)).toHaveLength(3);
  expect(html).toContain('ещё 3');
  expect(html.match(/flex-grow:/g)).toHaveLength(5);
  expect(renderRow({...sample, technology_stack: 'React & Django'})).toContain('React &amp; Django');
});

it('shows all language names including reported zeros on Home and attributes snapshot estimates', () => {
  const data: OverviewData = {
    project_id: sample.id, active_findings: 0, total_findings: 0, severity_counts: {},
    weekly: {new: 0, resolved: 0}, trend: [], categories: [], runs: [], latest_gate: null, observed_at: '',
  };
  const query = new QueryClient();
  const html = renderToStaticMarkup(<MemoryRouter><QueryClientProvider client={query}>
    <Overview project={{...sample, language_source: 'snapshot'}} data={data}/>
  </QueryClientProvider></MemoryRouter>);
  query.clear();
  expect(html).toContain('Оценка по размеру распознанных файлов снимка');
  expect(html.match(/class="repo-language-dot"/g)).toHaveLength(6);
  expect(html).toMatch(/<bdi>HTML<\/bdi>.*?>0%<\/span>/);
  expect(html).not.toContain('flex-grow:0;');
});

it('preserves names without inventing shares when statistics are absent or inconsistent', () => {
  const missing: Project['language_percentages'][] = [undefined, {}, {Java: 0}, {Java: 43}, {Java: NaN}];
  for (const language_percentages of missing) {
    const html = renderRow({...sample, language_percentages, repository_languages: ['Java', 'C++']});
    expect(html).toContain('<bdi>Java</bdi>');
    expect(html).not.toMatch(/repo-languages-bar|repo-language-percent|NaN/);
  }
  expect(renderToStaticMarkup(<RepositoryLanguages project={{}}/>)).toBe('');
});

it('escapes untrusted language names and uses a safe color for unknown languages', () => {
  const html = renderToStaticMarkup(<RepositoryLanguages
    project={{language_percentages: {'constructor': 60, '<script>': 40}}}/>);
  expect(html).toContain('&lt;script&gt;');
  expect(html).not.toContain('<script>');
  expect(html).toContain('background-color:hsl(');
});

it('labels only verified empty repositories, never missing statistics', () => {
  const empty = renderToStaticMarkup(<RepositoryLanguages project={{repository_empty: true}} compact/>);
  expect(empty).toContain('Репозиторий пуст');
  expect(empty).not.toContain('repo-languages-bar');
  expect(renderToStaticMarkup(<RepositoryLanguages project={{repository_languages: []}}/>)).toBe('');
});
