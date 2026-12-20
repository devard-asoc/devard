import {QueryClient, QueryClientProvider} from '@tanstack/react-query';
import {renderToStaticMarkup} from 'react-dom/server';
import {MemoryRouter} from 'react-router-dom';
import {expect, it} from 'vitest';
import {Scanning} from './Scanning';

function screen(search: string) {
  const project = {
    id: 'project', name: 'Example', group_id: null, organization_id: 'org',
    technology_stack: '', team_name: '', sources: [], permissions: ['source:read', 'scan:run:static'],
  };
  const query = new QueryClient({defaultOptions: {queries: {staleTime: Infinity}}});
  query.setQueryData(['repository', project.id], {
    bindings: [], can_manage: false, approved_instances: [], can_approve_instance: false,
    connection: {id: 'repo', instance_url: 'https://git.example.invalid', remote_project_id: 7,
      revision: 1, verified_at: '2026-01-01T10:00:00Z', ready: true, repository_path: 'test/service',
      allowed_refs: ['main'], languages: [], default_branch: 'main', web_url: 'https://git.example.invalid/test/service'},
  });
  query.setQueryData(['repository-branches', project.id, 'repo', 1, '2026-01-01T10:00:00Z'], {
    pages: [{branches: ['main'], default_branch: 'main', empty: false, next_page: null}],
    pageParams: [1],
  });
  query.setQueryData(['capabilities', project.id], {
    static_scanners: [{scanner: 'syft', ready: true, profile: {id: 'example-syft-v1'}}],
    git_available: true, dast_available: false,
  });
  const html = renderToStaticMarkup(
    <MemoryRouter initialEntries={['/scanning?' + search]}>
      <QueryClientProvider client={query}><Scanning project={project}/></QueryClientProvider>
    </MemoryRouter>
  );
  query.clear();
  return html;
}

it('keeps the CI trust, credentials and release tools out of the manual GitLab form', () => {
  const page = screen('source=gitlab');
  expect(page).toContain('Шаблон GitLab');
  expect(page).toContain('Ветка · выбрать коммит');
  expect(page).toContain('Получить код из GitLab');
  expect(page).not.toContain('Доверенная проверка GitLab CI');
  expect(page).not.toContain('GitLab Security Gate');
  expect(page).not.toContain('Архив исходников');
  expect(page).toContain('example-syft-v1');
});

it('keeps CI-only controls in a dedicated view without manual upload or import', () => {
  const page = screen('mode=ci&source=gitlab');
  expect(page).toContain('Доверенная проверка GitLab CI');
  expect(page).toContain('GitLab Security Gate');
  expect(page).not.toContain('Шаблон GitLab');
  expect(page).not.toContain('История импорта исходников');
  expect(page).not.toContain('Архив исходников');
  expect(page).toContain('example-syft-v1');
});

it('retains the explicit ZIP path, project profiles and upload controls', () => {
  const page = screen('source=zip');
  expect(page).toContain('Шаблон ZIP');
  expect(page).toContain('Архив исходников');
  expect(page).toContain('Предварительный анализ ZIP');
  expect(page).toContain('example-syft-v1');
  expect(page).not.toContain('GitLab Security Gate');
  expect(page).not.toContain('Получить код из GitLab');
});
