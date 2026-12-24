import {labelTable, localeTag, msg} from './i18n';
import {GitLabRelease} from './GitLabRelease';
import {useEffect,useState} from 'react';
import {Link} from 'react-router-dom';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {ScanJournal} from './ScanJournal';
import {api,type Project} from './api';
import {CISetup} from './CISetup';
import {GitLabImportForm} from './GitLabImportForm';
import {GitLabConnectionForm} from './GitLabConnectionForm';
import type {RepositorySettings,SourceImport} from '../../../packages/contracts/client';
const labels:Record<string,string>=labelTable(() => ({queued:msg("В очереди на импорт"),resolving:msg("Проверяем ветку и SHA"),fetching:msg("Получаем точный commit"),processing:msg("Сохраняем snapshot"),completed:msg("Запуск создан"),failed:msg("Импорт не выполнен"),cancelled:msg("Импорт отменён")}));
export const gitLabDiagnostics: Record<string, string> = labelTable(() => ({
  owner_access_revoked: msg("Импорт остановлен. У инициатора больше нет прав на запуск всех статических сканеров в этом проекте."),
  integration_configuration_unavailable: msg("Конфигурация внешнего сканера недоступна. Администратору нужно проверить интеграцию, её организацию и credential."),
  scanner_profile_unavailable: msg("При создании запуска обязательный профиль был недоступен. Проверьте состояние профилей и свежесть баз на сервере."),
  ref_not_found: msg("На момент импорта GitLab не нашёл эту ветку. В пустом репозитории ветка появится после первого коммита."),
  gitlab_visibility_unverified: msg("GitLab не вернул допустимое значение visibility для проекта. Проверьте ответ API проекта и повторите задание CI."),
  historical_commit_not_reachable: msg("Выбранного коммита больше нет в истории этой ветки. Обновите список коммитов и выберите версию заново."),
  ref_moved: msg("Ветка уже указывает на другой SHA. Проверьте ожидаемый commit и создайте новый импорт."),
  ref_not_allowed: msg("Ветка не разрешена для этого подключения."),
  connection_changed: msg("Подключение или его scope изменились. Проверьте настройки и повторите импорт."),
  binding_unavailable: msg("Доступ к репозиторию отозван или credential не настроен."),
  remote_access_denied: msg("GitLab отказал в доступе. Проверьте project ID и права credential."),
  remote_unavailable: msg("GitLab не ответил. Повторите импорт после восстановления связи."),
  git_fetch_failed: msg("Не удалось получить указанный commit. Проверьте read_repository и доступность SHA."),
  links_or_submodules_disabled: msg("Репозиторий содержит ссылки или submodules, не поддерживаемые текущим профилем импорта."),
  submodules_disabled: msg("Submodules в текущем профиле отключены."),
  lfs_disabled: msg("Git LFS в текущем профиле отключён. Snapshot с указателями вместо содержимого не создаётся."),
  snapshot_size_limit: msg("Исходники превысили лимит Git snapshot (250 MiB)."),
  fetch_resource_limit: msg("Достигнут лимит времени или размера загрузки."),
  import_interrupted: msg("Импорт прерван или истёк его срок. Создайте новую попытку."),
  source_import_failed: msg("Импорт завершился ошибкой. Этап сбоя для этой попытки не сохранился."),
  cancelled_by_user: msg("Импорт отменён пользователем."),
  grype_database_expired: msg("Истёк срок действия базы Grype. Анализ не запускался."),
  trivy_database_expired: msg("Истёк срок действия базы Trivy. Анализ не запускался."),
  osv_database_expired: msg("Истёк срок проверки базы OSV. Анализ не запускался."),
  source_resolution_failed: msg("Не удалось проверить источник или определить ревизию GitLab."),
  source_export_failed: msg("Сбой при подготовке архива из Git. Снимок не создан."),
  source_revalidation_failed: msg("Не удалось повторно проверить подключение и права перед сохранением снимка."),
  snapshot_storage_failed: msg("Ошибка при сохранении снимка. Проверьте доступность хранилища и свободное место."),
  snapshot_invalid: msg("Архив не прошёл проверку структуры и ограничений снимка."),
  run_creation_failed: msg("Не удалось создать запуск из подготовленного снимка."),
  import_storage_full: msg("При импорте закончилось свободное место или исчерпана квота. Проверьте временный каталог и хранилище."),
  git_tree_limit: msg("Превышен лимит количества файлов в дереве Git."),
  git_tree_invalid: msg("В дереве Git есть неподдерживаемые пути или записи."),
  git_blob_invalid: msg("Git не смог передать файл целиком."),
  import_expired_or_cancelled: msg("Истёк срок импорта или операция отменена."),
}));

export function GitLabSource({project, ci = false, blocked = false}: {project: Project; ci?: boolean; blocked?: boolean}) {
  const cache = useQueryClient();
  const [binding, setBinding] = useState('');
  const settings = useQuery({
    queryKey: ['repository', project.id],
    queryFn: () => api<RepositorySettings>(`/projects/${project.id}/repository`),
  });
  const imports = useQuery({
    queryKey: ['source-imports', project.id],
    queryFn: () => api<{results: SourceImport[]}>(`/projects/${project.id}/source-imports`),
    refetchInterval: 2000,
    enabled: !ci,
  });

  const latestImport = imports.data?.results.find(item => item.status === 'completed')?.id;
  useEffect(() => {
    if (!latestImport) return;
    void cache.invalidateQueries({queryKey: ['repository', project.id]});
    void cache.invalidateQueries({queryKey: ['project', project.id]});
    void cache.invalidateQueries({queryKey: ['portfolio']});
  }, [cache, project.id, latestImport]);

  function onConnected(data: RepositorySettings) {
    cache.setQueryData(['repository', project.id], data);
    for (const key of ['projects', 'portfolio', 'project-folders']) {
      void cache.invalidateQueries({queryKey: [key]});
    }
    for (const name of ['ci-settings', 'ci-trust', 'release-publications', 'repository', 'capabilities', 'project']) {
      void cache.invalidateQueries({queryKey: [name, project.id]});
    }
  }
  const connect = useMutation({
    mutationFn: () => api<RepositorySettings>(`/projects/${project.id}/repository`, {
      secret_ref: binding || settings.data?.bindings[0]?.secret_ref,
    }),
    onSuccess: onConnected,
  });
  const cancel = useMutation({
    mutationFn: (id: string) => api('/source-imports/' + id + '/cancel', {}),
    onSuccess: () => cache.invalidateQueries({queryKey: ['source-imports', project.id]}),
  });
  const c = settings.data?.connection;
  const version = c ? `${c.id}/${c.revision}/${c.verified_at}` : 'new';
  const canRun = project.permissions.includes('scan:run:static');
  const error = connect.error || cancel.error;
  return <>
    {settings.error ? <section className="card">
      <p role="alert" className="error">{settings.error.message}</p>
      <button type="button" className="ghost" onClick={() => void settings.refetch()}>{msg("Обновить подключение")}</button>
    </section> : <section className="card">
      <div className="step-heading"><span>01</span><h2>{msg("GitLab-репозиторий")}</h2><span className="badge">{msg("Exact SHA")}</span></div>
      {settings.isPending ? <p>{msg("Проверяем настройки…")}</p> : c ? <>
        <p><a href={c.web_url} target="_blank" rel="noreferrer">{c.repository_path}</a>{' '}
          <span className={'badge ' + (c.ready ? 'completed' : 'failed')}>{c.ready ? msg("Подключён") : msg("Подключение недоступно")}</span>
        </p>
        <p className="muted">{c.instance_url} {msg("· Project ID")} {c.remote_project_id} {msg("· проверен")} {new Date(c.verified_at).toLocaleString(localeTag)}</p>
        <p className="muted gitlab-refs-summary">{project.repository_empty && !c.languages.length
          ? msg("По данным GitLab, репозиторий пуст.")
          : (msg("Языки по данным GitLab:") + " ") + (c.languages.join(', ') || msg("не определены")) + '.'} {msg("Правила доступа к веткам:")} {c.allowed_refs.join(', ')}</p>
      </> : <p className="notice">{msg("GitLab ещё не подключён. Укажите адрес сервера, Project ID и токен, затем выберите ветки. Подключение настраивает Maintainer или Owner. Новый сервер разрешает Owner организации.")}</p>}
      {settings.data?.can_manage &&
        <GitLabConnectionForm key={project.id + '/' + version} projectId={project.id} settings={settings.data} onConnected={onConnected}/>}
      {settings.data?.can_manage && settings.data.bindings.length > 0 &&
        <details>
          <summary>{msg("Использовать ранее настроенный доступ")}</summary>
          <form className="admin-grid" onSubmit={e => {e.preventDefault(); connect.mutate();}}>
            <label>{msg("Утверждённый доступ")}
              <select value={binding || settings.data.bindings[0].secret_ref} onChange={e => setBinding(e.target.value)}>
                {settings.data.bindings.map(b =>
                  <option key={b.secret_ref} value={b.secret_ref}>{b.instance_id} {msg("· Project")} {b.remote_project_id} · {b.secret_ref}</option>
                )}
              </select>
            </label>
            <button disabled={connect.isPending}>{connect.isPending ? msg("Проверяем доступ…") : msg("Проверить и подключить")}</button>
          </form>
        </details>}
      {!ci && canRun && c?.ready && <GitLabImportForm key={version} projectId={project.id} connection={c} blocked={blocked}/>}
      {ci && c?.ready && <p className="muted">{msg("Репозиторий подключён. Для запуска из pipeline нужна отдельная настройка GitLab CI.")}</p>}
      {error && <p role="alert" className="error">{error.message}</p>}
      <p className="muted footnote">{msg("Submodules, Git LFS и выполнение кода проекта отключены. Devard использует токен GitLab для чтения метаданных, проверки CI-контекста и получения исходников.")}</p>
    </section>}
    {ci ? !settings.error && <>
      <CISetup key={'ci-' + version} projectId={project.id}/>
      <GitLabRelease key={'release-' + version} projectId={project.id}/>
    </> : <section className="card">
      <h2>{msg("История импорта исходников")}</h2>
      {imports.error && <p role="alert" className="error">{imports.error.message}</p>}
      {imports.data?.results.length === 0 && <p className="muted">{msg("Импортов пока нет.")}</p>}
      {imports.data?.results.map(i => <article className="source-import" key={i.id}>
        <div><strong>{i.ref}</strong><span className={'badge ' + (i.status === 'completed' ? 'completed' : i.status === 'failed' ? 'failed' : '')}>{labels[i.status]}</span></div>
        <time className="muted" dateTime={i.created_at}>{new Date(i.created_at).toLocaleString(localeTag)}</time>
        {i.commit_sha && <p><code>{i.commit_sha}</code></p>}
        {i.diagnostic_code && <p className="notice">{gitLabDiagnostics[i.diagnostic_code] ?? msg("Импорт не завершён. Проверьте источник и повторите попытку.")}</p>}
        {i.run_id
          ? <Link to={'/scan-runs/' + i.run_id}>{msg("Открыть запуск →")}</Link>
          : !['failed', 'cancelled', 'completed'].includes(i.status) && canRun &&
            <button className="ghost" onClick={() => cancel.mutate(i.id)} disabled={cancel.isPending}>{msg("Отменить импорт")}</button>}
        {project.permissions.includes('logs:read') && <ScanJournal endpoint={'/projects/' + project.id + '/source-imports/' + i.id + '/journal'}
          active={!['failed', 'cancelled', 'completed'].includes(i.status)} compact/>}
      </article>)}
    </section>}
  </>;
}
