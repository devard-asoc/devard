import {QueryClient, QueryClientProvider} from '@tanstack/react-query';
import {renderToStaticMarkup} from 'react-dom/server';
import {MemoryRouter} from 'react-router-dom';
import {expect, it} from 'vitest';
import type {Project} from './api';
import {DastScanning} from './DastScanning';
import {GitLabSource} from './GitLabSource';
import {PersonalCodeQL} from './PersonalCodeQL';
import {RegistryInventory} from './RegistryInventory';
import {SonarSummaryPanel} from './SonarSummaryPanel';

it.each([true, false])('keeps logs lazy across all histories (logs:read = %s)', async canReadLogs => {
  const project: Project = {
    id: 'p', name: 'Test', organization_id: 'org', group_id: null, sources: [],
    permissions: canReadLogs ? ['run:read', 'logs:read'] : ['run:read'],
    team_name: '', technology_stack: '',
  };
  const cache = new QueryClient({
    defaultOptions: {queries: {staleTime: Infinity, retry: false, retryOnMount: false}},
  });
  const row = {id: 'item', status: 'failed', created_at: '2026-01-01T00:00:00Z'};
  cache.setQueryData(['dast-runs', project.id], {results: [{...row, scanner: 'zap'}]});
  cache.setQueryData(['personal-codeql', project.id, 'all'], {enabled: true, jobs: [{...row, snapshot_id: 's'}]});
  cache.setQueryData(['sonar-submissions', 'run'], {results: [{...row, status: 'interrupted'}]});
  cache.setQueryData(['registry-imports', project.id], {registry_hosts: [], results: [row]});
  cache.setQueryData(['source-imports', project.id], {results: [{...row, ref: 'main', run_id: null}]});
  await cache.prefetchQuery({
    queryKey: ['repository', project.id],
    queryFn: async () => { throw new Error('GitLab unavailable'); },
  });
  const html = renderToStaticMarkup(<QueryClientProvider client={cache}><MemoryRouter>
    <DastScanning project={project}/>
    <PersonalCodeQL projectId={project.id} canReadLogs={canReadLogs}/>
    <SonarSummaryPanel runId="run" canReadLogs={canReadLogs}/>
    <RegistryInventory project={project}/>
    <GitLabSource project={project}/>
  </MemoryRouter></QueryClientProvider>);
  expect(html).toContain('GitLab unavailable');
  expect(html).toContain('Импорт не выполнен');
  expect(html.match(/<details class="scan-journal"/g) ?? []).toHaveLength(canReadLogs ? 5 : 0);
  expect(cache.getQueriesData({queryKey: ['scan-journal']})).toHaveLength(0);
  cache.clear();
});
