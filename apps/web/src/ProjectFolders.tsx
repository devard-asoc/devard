import {localeTag, msg} from './i18n';
import {Fragment, useEffect, useMemo, useRef, useState} from 'react';
import {useMutation, useQuery, useQueryClient} from '@tanstack/react-query';
import {Link} from 'react-router-dom';
import type {FolderChange, Project, ProjectFolder} from '../../../packages/contracts/client';
import {api} from './api';
import {Icon} from './Icons';

export type FolderOrg = {id: string; name: string; can_create_project: boolean; can_run_all_static?: boolean};
export type FolderAction = 'create' | 'move' | 'delete';
const automatic = '//gitlab';
const chooseDestination = '//choose';

export function folderParams(org: string, path: string) {
  return new URLSearchParams(path ? {organization_id: org, folder: path} : {});
}

export function parentPath(path: string) {
  return path.slice(0, Math.max(0, path.lastIndexOf('/')));
}

export function projectLabel(project: Project) {
  return project.name === project.gitlab_path ? project.name.split('/').at(-1)! : project.name;
}

export function ProjectOptions({projects}: {projects: Project[]}) {
  const groups = useMemo(() => {
    const byPath = new Map<string, Project[]>();
    for (const project of projects) {
      const key = project.organization_id + '/' + (project.folder_path ?? '');
      const group = byPath.get(key) ?? [];
      group.push(project);
      byPath.set(key, group);
    }
    const collator = new Intl.Collator(localeTag, {numeric: true});
    for (const group of byPath.values()) {
      group.sort((a, b) => collator.compare(projectLabel(a), projectLabel(b)));
    }
    return [...byPath].sort(([, a], [, b]) =>
      collator.compare(a[0].folder_path ?? '', b[0].folder_path ?? ''));
  }, [projects, localeTag]);
  const multipleOrgs = new Set(groups.map(([, items]) => items[0].organization_id)).size > 1;
  return <>{groups.map(([key, items]) => {
    const first = items[0];
    const path = first.folder_path || msg("Вне папок");
    const prefix = multipleOrgs ? first.organization_id.slice(0, 8) + ' · ' : '';
    return <optgroup key={key} label={prefix + path}>
      {items.map(p => <option value={p.id} key={p.id} title={p.gitlab_path || p.name}>
        {p.folder_override && p.gitlab_path ? p.name : projectLabel(p)}
      </option>)}
    </optgroup>;
  })}</>;
}

export function FolderTrail({organization, path}: {organization: string; path: string}) {
  const parts = path ? path.split('/') : [];
  return <>
    <Link to="/">{msg("Все проекты")}</Link>
    {parts.map((name, i) => {
      const value = parts.slice(0, i + 1).join('/');
      return <Fragment key={value}>
        <span aria-hidden="true">/</span>
        <Link to={'/?' + folderParams(organization, value)}>{name}</Link>
      </Fragment>;
    })}
  </>;
}

export function projectCount(n: number) {
  const count = n.toLocaleString(localeTag);
  const plural = new Intl.PluralRules(localeTag).select(n);
  if (plural === 'one') return msg('{0} проект', count);
  if (plural === 'few') return msg('{0} проекта', count);
  return msg('{0} проектов', count);
}

export function FolderGrid({folders, multipleOrgs}: {folders: ProjectFolder[]; multipleOrgs: boolean}) {
  if (!folders.length) return null;
  return <section className="folder-section" aria-labelledby="folder-list-heading">
    <h2 id="folder-list-heading">{msg("Папки")} <span>{folders.length}</span></h2>
    <div className="folder-grid">
      {folders.map(folder => <Link key={folder.organization_id + '/' + folder.path}
        to={'/?' + folderParams(folder.organization_id, folder.path)} className="folder-tile">
        <span className="folder-symbol"><Icon name="folder" size={21}/></span>
        <span className="folder-info">
          <strong>{folder.path.split('/').at(-1)}</strong>
          <small>{projectCount(folder.project_count)}{folder.gitlab && ' · GitLab'}{multipleOrgs && ' · ' + folder.organization}</small>
        </span>
        <Icon name="chevron" size={15}/>
      </Link>)}
    </div>
  </section>;
}

type Props = {
  action: FolderAction; current?: ProjectFolder; folders: ProjectFolder[]; owners: FolderOrg[];
  close: () => void; done: (org: string, path: string, message: string) => void;
};

export function FolderDialog({action, current, folders, owners, close, done}: Props) {
  const cache = useQueryClient();
  const dialog = useRef<HTMLDialogElement>(null);
  const [organization, setOrganization] = useState(current?.organization_id ?? owners[0]?.id ?? '');
  const initialTarget = action === 'move' ? chooseDestination : '';
  const [target, setTarget] = useState(current?.path ?? initialTarget);
  const [name, setName] = useState('');
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const creating = action === 'create';
  const deleting = action === 'delete';
  const path = creating ? (target ? target + '/' : '') + name.trim() : target;
  const choices = folders.filter(f => f.organization_id === organization);
  const projects = useQuery({
    queryKey: ['projects'], queryFn: () => api<{results: Project[]}>('/projects'), enabled: !deleting,
  });
  const candidates = (projects.data?.results ?? []).filter(p => p.organization_id === organization &&
    p.permissions.includes('project:edit') && (target !== automatic || p.folder_override));
  const visible = candidates.filter(p =>
    [p.name, p.gitlab_path, p.folder_path, p.id].some(value => value?.toLocaleLowerCase().includes(query.trim().toLocaleLowerCase()))
  ).sort((a, b) => a.name.localeCompare(b.name, localeTag, {numeric: true}));
  const invalid = creating && (!name.trim() || /[\\/]/.test(name) || ['.', '..'].includes(name.trim()) || path.length > 500);
  const cannotSave = invalid || selected.size > 1000 ||
    (action === 'move' && (target === chooseDestination || !selected.size));
  const save = useMutation({
    mutationFn: async () => {
      const body = {organization_id: organization, path: path === automatic ? null : path};
      if (deleting) {
        await api('/project-folders', body, 'DELETE');
        return {path: parentPath(path), count: 0};
      }
      return api<FolderChange>(creating ? '/project-folders' : '/project-folders/move',
        {...body, project_ids: [...selected]});
    },
    onSuccess: async result => {
      await Promise.all(['project-folders', 'portfolio', 'projects', 'project'].map(key =>
        cache.invalidateQueries({queryKey: [key]})));
      done(organization, result.path ?? '', deleting ? msg("Пустая папка удалена.")
        : creating ? (msg("Папка создана. Добавлено проектов —") + " ") + result.count
        : result.path === null ? (msg("Группировка по GitLab восстановлена. Проектов —") + " ") + result.count
        : (msg("Перемещено проектов —") + " ") + result.count);
    },
  });
  useEffect(() => {
    const node = dialog.current!;
    node.showModal();
    return () => node.close();
  }, []);
  function toggle(id: string) {
    const next = new Set(selected);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setSelected(next);
  }
  return <dialog ref={dialog} className="create-project-dialog folder-dialog" aria-labelledby="folder-dialog-title"
    onCancel={event => {event.preventDefault(); if (!save.isPending) close();}}>
    <section className="card">
      <div className="section-title">
        <h2 id="folder-dialog-title">{creating ? msg("Создать папку") : deleting ? msg("Удалить пустую папку") : msg("Переместить проекты")}</h2>
        <button type="button" aria-label={msg("Закрыть")} className="ghost" disabled={save.isPending} onClick={close}>×</button>
      </div>
      <form onSubmit={e => {e.preventDefault(); if (!cannotSave && !save.isPending) save.mutate();}}>
        <fieldset disabled={save.isPending}>
          {deleting ? <p>{msg("Удалить пустую папку «{0}» из Devard?", path)}</p> : <>
            <p className="muted">{msg("Папки видны команде в Devard. Права доступа, группы исполнителей и репозитории в GitLab останутся прежними.")}</p>
            {owners.length > 1 && <label>{msg("Организация")}<select value={organization} onChange={e => {
              setOrganization(e.target.value); setTarget(initialTarget); setSelected(new Set()); setQuery('');
            }}>{owners.map(org => <option key={org.id} value={org.id}>{org.name}</option>)}</select></label>}
            <label>{creating ? msg("Родительская папка") : msg("Куда переместить")}
              <select value={target} onChange={e => {
                setTarget(e.target.value);
                if (e.target.value === automatic) setSelected(new Set());
              }}>
                {!creating && <option value={chooseDestination} disabled>{msg("Выберите папку или действие")}</option>}
                {!creating && <option value={automatic}>{msg("Восстановить по пути GitLab")}</option>}
                <option value="">{msg("Корень · вне папок")}</option>
                {choices.map(f => <option value={f.path} key={f.path}>{f.path}</option>)}
              </select>
            </label>
            {creating && <label>{msg("Название папки")}<input autoFocus required maxLength={200} placeholder={msg("Например, Платежи")}
              value={name} onChange={e => setName(e.target.value)}/></label>}
            {creating && invalid && name && <p className="notice">{msg("Укажите одно имя без разделителей. Весь путь должен быть не длиннее 500 символов.")}</p>}
            <div className="folder-picker-heading">
              <strong>{creating ? msg("Добавить проекты") : msg("Выбрать проекты")}</strong>
              <span aria-live="polite">{msg("Выбрано —")} {selected.size}</span>
              {!!selected.size && <button type="button" onClick={() => setSelected(new Set())}>{msg("Снять выбор")}</button>}
            </div>
            {selected.size > 1000 && <p className="notice">{msg("За один раз можно переместить до 1000 проектов.")}</p>}
            <input type="search" aria-label={msg("Поиск проектов для переноса")} placeholder={msg("Название, путь или ID проекта")}
              value={query} onKeyDown={e => {if (e.key === 'Enter') e.preventDefault();}} onChange={e => setQuery(e.target.value)}/>
            <div className="folder-picker">
              {projects.isPending ? <p>{msg("Загрузка проектов…")}</p> : projects.isError ? <p role="alert">{projects.error.message}</p>
                : !visible.length ? <p>{target === automatic && !query ? msg("Нет проектов с ручным размещением.") : msg("Нет подходящих проектов для переноса.")}</p>
                : visible.map(p => <label key={p.id}>
                  <input type="checkbox" value={p.id} checked={selected.has(p.id)} onChange={() => toggle(p.id)}/>
                  <span>
                    <strong>{projectLabel(p)}</strong>
                    <small>{p.folder_path || msg("Вне папок")} · {p.id.slice(0, 8)}</small>
                    {p.folder_override && p.gitlab_path && <small>GitLab · {p.gitlab_path}</small>}
                  </span>
                </label>)}
            </div>
          </>}
          {save.error && <p className="error" role="alert">{save.error.message}</p>}
          <div className="folder-dialog-actions">
            <button className="ghost" type="button" onClick={close}>{msg("Отмена")}</button>
            <button type="submit" disabled={cannotSave}>
              {save.isPending ? msg("Сохранение…") : creating ? msg("Создать") : deleting ? msg("Удалить") : msg("Переместить")}
            </button>
          </div>
        </fieldset>
      </form>
    </section>
  </dialog>;
}
