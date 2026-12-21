import {QueryClient, QueryClientProvider} from '@tanstack/react-query';
import {renderToStaticMarkup} from 'react-dom/server';
import {MemoryRouter} from 'react-router-dom';
import {expect, it} from 'vitest';
import type {Portfolio} from '../../../packages/contracts/client';
import {Projects} from './Projects';
import {projectPageParams} from './ProjectPagination';

function renderProjects(total: number, page: number, size = 20) {
  const params = projectPageParams(new URLSearchParams({q: 'ui & api', gate: 'fail'}), page).toString();
  const client = new QueryClient();
  const data: Portfolio = {
    total,
    next_page: page * size < total ? page + 1 : null,
    results: Array.from({length: Math.min(size, total - (page - 1) * size)}, (_, i) => ({
      project: {id: String(i), name: 'App', organization_id: 'org', group_id: null,
        permissions: [], sources: [], team_name: '', technology_stack: ''},
      owners: [], organization: 'Example', namespace: null, scan: null,
      severity_counts: {}, gate_status: 'fail', has_active_run: false,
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
