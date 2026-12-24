import {QueryClient, QueryClientProvider} from '@tanstack/react-query';
import {renderToStaticMarkup} from 'react-dom/server';
import {expect, it} from 'vitest';
import type {RepositoryBranches, RepositoryConnection} from '../../../packages/contracts/client';
import {BranchMenu, BranchNotice, branchOptions, loadBranchBatch, selectedBranch} from './GitLabBranches';
import {GitLabConnectionForm} from './GitLabConnectionForm';
import {GitLabImportForm} from './GitLabImportForm';

const connection: RepositoryConnection = {
  id: 'repo', revision: 2, remote_project_id: 7, repository_path: 'team/project',
  instance_url: 'https://gitlab.example.invalid', web_url: 'https://gitlab.example.invalid/team/project',
  default_branch: 'old-default', allowed_refs: ['main', 'release/*'],
  verified_at: '2026-01-12T00:00:00Z', ready: true, languages: [],
};
const page: RepositoryBranches = {
  branches: ['main', 'release/v2'], default_branch: 'main', empty: false, next_page: null,
};
const branchKey = ['repository-branches', 'p', connection.id, connection.revision, connection.verified_at];

function renderImport(client: QueryClient) {
  return renderToStaticMarkup(
    <QueryClientProvider client={client}>
      <GitLabImportForm projectId="p" connection={connection}/>
    </QueryClientProvider>
  );
}

it('merges pages in order, deduplicates and only preselects a returned default', () => {
  const first = {...page, branches: ['release/v2'], default_branch: null, next_page: 6};
  const partial = branchOptions([first]);
  expect(partial.more).toBe(6);
  expect(selectedBranch(partial, null)).toBe('');
  const loaded = branchOptions([first, page]);
  expect(loaded.branches).toEqual(['release/v2', 'main']);
  expect(loaded.more).toBeNull();
  expect(selectedBranch(loaded, null)).toBe('main');
  expect(selectedBranch(loaded, 'release/v2')).toBe('release/v2');
  expect(selectedBranch(branchOptions([{...page, default_branch: 'hidden'}]), null)).toBe('');
});

it('follows cursors across filtered or short pages to a permitted branch and later default', async () => {
  const requested: number[] = [];
  const batch = await loadBranchBatch(1, async n => {
    requested.push(n);
    if (n === 1) return {...page, branches: [], default_branch: null, next_page: 6};
    if (n === 6) return {...page, branches: ['release/v2'], default_branch: null, next_page: 7};
    return page;
  }, new AbortController().signal);
  expect(requested).toEqual([1, 6, 7]);
  expect(batch.branches).toEqual(['release/v2', 'main']);
  expect(batch.default_branch).toBe('main');
  expect(batch.next_page).toBeNull();
});

it('bounds automatic loading and offers explicit continuation without declaring a branch missing', async () => {
  const fetch = async (n: number) => ({...page, default_branch: null, branches: ['test/' + n], next_page: n + 5});
  const batch = await loadBranchBatch(1, fetch, new AbortController().signal);
  expect(batch.next_page).toBe(16);
  const html = renderToStaticMarkup(<BranchNotice options={branchOptions([batch])}
    selected="test/16" error={null} busy={false} loadMore={() => {}}/>);
  expect(html).toContain('Загружено веток — 3. Список неполный.');
  expect(html).toContain('Загрузить ещё ветки');
  expect(html).not.toContain('Выберите ветку заново');
  const next = await loadBranchBatch(batch.next_page!, fetch, new AbortController().signal);
  expect(selectedBranch(branchOptions([batch, next]), 'test/16')).toEqual('test/16');
});

it('does not query subsequent pages after leaving the repository or accept a repeating cursor', async () => {
  const controller = new AbortController();
  const visits: number[] = [];
  await expect(loadBranchBatch(1, async n => {
    visits.push(n);
    controller.abort();
    return {...page, next_page: 2};
  }, controller.signal)).rejects.toMatchObject({name: 'AbortError'});
  expect(visits).toEqual([1]);
  await expect(loadBranchBatch(6, async () => ({...page, next_page: 6}),
    new AbortController().signal)).rejects.toThrow('Не удалось получить список веток.');
});

it('keeps reserved defaults for empty previews and distinguishes restricted branch lists', async () => {
  const empty = {...page, branches: [], empty: true, empty_repo: true};
  const batch = await loadBranchBatch(1, async () => empty, new AbortController().signal);
  expect(branchOptions([batch]).reserved).toEqual('main');
  const render = (allowedRefs: string[]) => renderToStaticMarkup(<BranchNotice allowedRefs={allowedRefs}
    options={branchOptions([{...page, branches: ['main']}])} busy={false} error={null} loadMore={() => {}}/>);
  expect(render(['main'])).toContain('Подключение разрешает только ветку main.');
  expect(render(['main', 'release/*'])).toContain('Список ограничен правилами подключения.');
  expect(render(['*'])).not.toContain('ограничен');
});

it('keeps all returned names visible as a read-only list when the setup rule limit is reached', () => {
  const html = renderToStaticMarkup(<BranchNotice preview full options={branchOptions([page])}
    busy={false} error={null} loadMore={() => {}}/>);
  expect(html).toContain('Ветки · 2');
  expect(html).toContain('<code>main</code>');
  expect(html).toContain('<code>release/v2</code>');
  expect(html).not.toMatch(/<(select|input|button)/);
});

it('does not replace a removed selection with a different default after refresh', () => {
  const options = branchOptions([page]);
  const selected = 'release/removed';
  expect(selectedBranch(options, selected)).toBe('');
  const html = renderToStaticMarkup(
    <BranchNotice options={options} busy={false} error={null} loadMore={() => {}} selected={selected}/>
  );
  expect(html).toContain('release/removed');
  expect(html).toContain('Выберите ветку заново');
});

it('reserves an empty repository default only for connection setup', () => {
  const options = branchOptions([{...page, branches: [], empty: true, empty_repo: true}]);
  expect(options.reserved).toBe('main');
  expect(selectedBranch(options, null)).toBe('');
  const notice = (preview: boolean) => renderToStaticMarkup(
    <BranchNotice preview={preview} options={options} busy={false} error={null} loadMore={() => {}}/>
  );
  expect(notice(true)).toContain('main');
  expect(notice(false)).toContain('первый коммит');
});

it('replaces the import form when GitLab confirms an empty repository and restores it after the first commit', () => {
  const client = new QueryClient({defaultOptions: {queries: {staleTime: Infinity}}});
  const empty = {...page, branches: [], default_branch: null, empty: true, empty_repo: true};
  client.setQueryData(branchKey, {pages: [empty], pageParams: [1]});
  const html = renderImport(client);
  expect(html).toContain('Репозиторий подключён, но пока пуст');
  expect(html).toContain('Обновить ветки');
  expect(html).toContain(connection.web_url);
  expect(html).not.toContain('Ожидаемый SHA');
  expect(html).not.toContain('Шаблон GitLab');
  expect(html).not.toContain('Получить код из GitLab');
  expect(html).not.toContain('<select');
  expect(html).not.toContain('role="alert"');
  client.setQueryData(branchKey, {pages: [page], pageParams: [1]});
  const updated = renderImport(client);
  expect(updated).toContain('aria-label="Ветка"');
  expect(updated).not.toContain('пока пуст');
  client.clear();
});

it.each([null, false, undefined])('does not treat an empty branch list as proof of no commits (%s)', empty_repo => {
  const client = new QueryClient({defaultOptions: {queries: {staleTime: Infinity}}});
  const value = {...page, branches: [], default_branch: null, empty: true, empty_repo};
  client.setQueryData(branchKey, {pages: [value], pageParams: [1]});
  const html = renderImport(client);
  expect(html).toContain('GitLab не вернул веток');
  expect(html).not.toContain('пока пуст');
  expect(html).not.toContain('первый коммит');
  expect(html).not.toContain('Ожидаемый SHA');
  expect(html).toMatch(/<button[^>]*disabled[^>]*>Получить код из GitLab/);
  client.clear();
});

it('requires a GitLab preview before a new connection can be saved', () => {
  const html = renderToStaticMarkup(
    <QueryClientProvider client={new QueryClient()}>
      <GitLabConnectionForm projectId="p" onConnected={() => {}} settings={{
        connection: null, approved_instances: [connection.instance_url], bindings: [],
        can_manage: true, can_approve_instance: false,
      }}/>
    </QueryClientProvider>
  );
  expect(html).toContain('Загрузить ветки');
  expect(html).not.toContain('Проверить и сохранить подключение');
  expect(html).not.toContain('<textarea');
});

it('uses a separate add menu and disables it while loading', () => {
  const html = renderToStaticMarkup(
    <BranchMenu adding options={branchOptions([page])} value="" busy disabled={false}
      refresh={() => {}} change={() => {}}/>
  );
  expect(html).toMatch(/<select[^>]*aria-label="Разрешённые ветки"[^>]*disabled/);
  expect(html).toMatch(/<button[^>]*aria-label="Обновить ветки"[^>]*disabled/);
  expect(html).not.toContain('<input');
});

it('offers real branch names instead of a text field or the saved default', () => {
  const client = new QueryClient({defaultOptions: {queries: {staleTime: Infinity}}});
  client.setQueryData(branchKey, {pages: [page], pageParams: [1]});
  const html = renderImport(client);
  expect(html).toMatch(/<select[^>]*aria-label="Ветка"/);
  expect(html).toContain('value="commit">Ветка · выбрать коммит');
  expect(html).toContain('value="release/v2"');
  expect(html).toMatch(/<option[^>]*value="main"[^>]*selected/);
  expect(html).not.toContain('old-default');
  expect(html).not.toContain('release/*');
  expect(html).not.toMatch(/<input[^>]*aria-label="Ветка"/);
  expect(html).toContain('Получить код из GitLab');
  expect(html).not.toMatch(/<button[^>]*disabled[^>]*>Получить код из GitLab/);
});

it('does not reuse branch names after a repository revision changes', () => {
  const client = new QueryClient({defaultOptions: {queries: {staleTime: Infinity}}});
  const previous = ['repository-branches', 'p', connection.id, 1, connection.verified_at];
  client.setQueryData(previous, {pages: [page], pageParams: [1]});
  const html = renderImport(client);
  expect(html).not.toContain('release/v2');
  expect(html).toContain('Проверяем список веток');
  expect(html).not.toContain('Получить код из GitLab');
  expect(html).not.toContain('Ожидаемый SHA');
});

it('disables launch when no branch passes the saved scope', () => {
  const client = new QueryClient({defaultOptions: {queries: {staleTime: Infinity}}});
  client.setQueryData(branchKey, {pages: [{...page, branches: [], default_branch: null}], pageParams: [1]});
  const html = renderImport(client);
  expect(html).toMatch(/<select[^>]*aria-label="Ветка"[^>]*disabled/);
  expect(html).toContain('Нет доступных веток в рамках этого подключения');
  expect(html).toMatch(/<button[^>]*disabled[^>]*>Получить код из GitLab/);
});

it('does not allow cached choices to start an import after a failed refresh', async () => {
  const client = new QueryClient({defaultOptions: {queries: {retry: false, refetchOnMount: false}}});
  client.setQueryData(branchKey, {pages: [page], pageParams: [1]});
  await client.prefetchQuery({
    queryKey: branchKey, queryFn: async () => {throw new Error('Недоступен источник');},
  });
  const html = renderImport(client);
  expect(html).toContain('role="alert"');
  expect(html).toContain('Недоступен источник');
  expect(html).not.toContain('release/v2');
  expect(html).toMatch(/<button[^>]*disabled[^>]*>Получить код из GitLab/);
});
