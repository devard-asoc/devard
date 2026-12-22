import {QueryClient, QueryClientProvider} from '@tanstack/react-query';
import {renderToStaticMarkup} from 'react-dom/server';
import {MemoryRouter} from 'react-router-dom';
import {expect, it} from 'vitest';
import type {PersonalCodeQLHistory, PersonalCodeQLJob, Project, ScannerCapability} from '../../../packages/contracts/client';
import {PersonalCodeQL} from './PersonalCodeQL';
import {Scanning} from './Scanning';

const project: Project = {
  id: 'project', name: 'Example', group_id: null, organization_id: 'org',
  technology_stack: '', team_name: '', sources: [], permissions: ['source:read', 'scan:run:static'],
};
const job: PersonalCodeQLJob = {
  id: 'private-job', snapshot_id: 'private-snapshot', created_at: '2026-01-01T10:00:00Z',
  status: 'failed', diagnostic: 'private-diagnostic', findings: null, commit_sha: null,
};
const unavailable = 'Личный CodeQL недоступен';
const snapshotKey = ['personal-codeql', project.id, job.snapshot_id];

function scanning(search: string, history: PersonalCodeQLHistory, extra: ScannerCapability[] = []) {
  const query = new QueryClient({defaultOptions: {queries: {staleTime: Infinity}}});
  const verifiedAt = '2026-01-01T10:00:00Z';
  query.setQueryData(['repository', project.id], {
    bindings: [], can_manage: false, approved_instances: [], can_approve_instance: false,
    connection: {id: 'repo', instance_url: 'https://git.example.invalid', remote_project_id: 7,
      revision: 1, verified_at: verifiedAt, ready: true, repository_path: 'test/service',
      allowed_refs: ['main'], languages: [], default_branch: 'main', web_url: 'https://git.example.invalid/test/service'},
  });
  query.setQueryData(['repository-branches', project.id, 'repo', 1, verifiedAt], {
    pages: [{branches: ['main'], default_branch: 'main', empty: false, next_page: null}],
    pageParams: [1],
  });
  query.setQueryData(['capabilities', project.id], {
    static_scanners: [{scanner: 'syft', ready: true, profile: {id: 'example-syft-v1'}}, ...extra],
    codeql_scope: 'automatic',
    git_available: true, dast_available: false,
  });
  query.setQueryData(['personal-codeql', project.id, 'all'], history);
  const html = renderToStaticMarkup(
    <MemoryRouter initialEntries={['/scanning?' + search]}>
      <QueryClientProvider client={query}><Scanning project={project}/></QueryClientProvider>
    </MemoryRouter>
  );
  query.clear();
  return html;
}

it('explains a blocking profile without disabling branch selection', () => {
  const html = scanning('source=gitlab', {enabled: false, jobs: []}, [{
    scanner: 'grype', ready: false, profile: null, unavailable_code: 'grype_database_expired',
    database_expires_at: '2026-01-02T06:00:00Z', blocks_standard_run: true,
  }]);
  expect(html).toContain('Стандартный запуск заблокирован');
  expect(html).toContain('срок действия базы истёк');
  expect(html).toContain('Проверить профили');
  expect(html).toContain('Входит в стандартный профиль GitLab и ZIP');
  expect(html).toContain('main');
  expect(html).toMatch(/<button[^>]*disabled[^>]*>Получить код из GitLab/);
});

it('explains a conditional check without blocking all imports', () => {
  const html = scanning('source=gitlab', {enabled: false, jobs: []}, [{
    scanner: 'osv', ready: false, profile: null, unavailable_code: 'osv_database_expired',
    database_expires_at: '2026-01-02T06:00:00Z', blocks_standard_run: false,
  }]);
  expect(html).toContain('применяется при наличии подходящих файлов');
  expect(html).not.toContain('Стандартный запуск заблокирован');
  expect(html).toMatch(/<button type="button">Получить код из GitLab/);
});

function personal(query: QueryClient) {
  const html = renderToStaticMarkup(
    <QueryClientProvider client={query}>
      <PersonalCodeQL projectId={project.id} snapshotId={job.snapshot_id}/>
    </QueryClientProvider>
  );
  query.clear();
  return html;
}

it.each(['source=gitlab', 'source=zip', 'mode=ci&source=gitlab'])(
  'shows CodeQL as information only alongside the configured engines for %s', search => {
    const ci = search.includes('mode=ci');
    const page = scanning(search, {enabled: ci, jobs: [job]});
    const engines = page.match(/<article\b[^>]*\bengine-card\b.*?<\/article>/gs) ?? [];
    const cards = engines.filter(card => card.includes('CodeQL'));
    expect(cards).toHaveLength(1);
    expect(cards[0]).toContain('SAST');
    expect(cards[0]).not.toMatch(/<input\b|<button\b|role="checkbox"/);
    expect(cards[0]).not.toMatch(/Профиль доступен|успешн|заверш[её]н|\b(?:completed|passed|succeeded)\b/i);
    expect(page).not.toMatch(/<input\b[^>]*codeql/i);
    expect(page).toContain('example-syft-v1');
    expect(page).not.toContain(job.diagnostic);
    expect(page).not.toContain(job.snapshot_id);
    if (ci) expect(page).not.toContain(unavailable);
    else expect(page).toContain(unavailable);
  }
);

it('requires a snapshot even with access to personal history', () => {
  const page = scanning('source=zip', {enabled: true, jobs: [job]});
  expect(page).toContain(job.diagnostic);
  expect(page).not.toContain(unavailable);
  expect(page).not.toMatch(/<button\b[^>]*>[^<]*CodeQL/);
});

it('hides snapshot actions and history when personal CodeQL is explicitly disabled', () => {
  const query = new QueryClient();
  query.setQueryData(snapshotKey, {enabled: false, jobs: [job]});
  const html = personal(query);
  expect(html).toContain(unavailable);
  expect(html).not.toContain(job.diagnostic);
  expect(html).not.toMatch(/<button\b|<table\b|role="alert"/);
});

it('does not infer personal access or denial while loading', () => {
  const html = personal(new QueryClient());
  expect(html).not.toContain(unavailable);
  expect(html).not.toMatch(/<button\b|<table\b|role="alert"/);
});

it('shows a refresh error without exposing cached personal history or actions', async () => {
  const query = new QueryClient({defaultOptions: {queries: {retry: false, refetchOnMount: false}}});
  query.setQueryData(snapshotKey, {enabled: true, jobs: [job]});
  await query.prefetchQuery({
    queryKey: snapshotKey, queryFn: async () => {throw new Error('history-error');},
  });
  const html = personal(query);
  expect(html).toContain('role="alert"');
  expect(html).toContain('history-error');
  expect(html).not.toContain(unavailable);
  expect(html).not.toContain(job.diagnostic);
  expect(html).not.toMatch(/<button\b|<table\b/);
});

it('keeps the separate snapshot action and history for enabled personal CodeQL', () => {
  const query = new QueryClient();
  query.setQueryData(snapshotKey, {enabled: true, jobs: [job]});
  const html = personal(query);
  expect(html).toMatch(/<button\b[^>]*>[^<]*CodeQL/);
  expect(html).toContain(job.diagnostic);
  expect(html).not.toContain(unavailable);
});
