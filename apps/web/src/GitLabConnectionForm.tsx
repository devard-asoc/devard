import {msg} from './i18n';
import {useEffect, useRef, useState} from 'react';
import {useMutation} from '@tanstack/react-query';
import {api} from './api';
import {BranchMenu, BranchNotice, branchOptions, loadBranchBatch} from './GitLabBranches';
import type {RepositoryBranches, RepositorySettings} from '../../../packages/contracts/client';

type Props = {
  projectId: string;
  settings: RepositorySettings;
  onConnected: (data: RepositorySettings) => void;
};

export function GitLabConnectionForm(props: Props) {
  const [open, setOpen] = useState(!props.settings.connection);
  return <div className="gitlab-connection-form">
    <button type="button" className="ghost" aria-expanded={open} onClick={() => setOpen(!open)}>
      {open ? msg("Закрыть настройки") : props.settings.connection ? msg("Посмотреть ветки и изменить подключение") : msg("Добавить GitLab")}
    </button>
    {open && <ConnectionEditor {...props} onConnected={data => {setOpen(false); props.onConnected(data);}}/>}
  </div>;
}

function ConnectionEditor({projectId, settings, onConnected}: Props) {
  const origins = settings.approved_instances ?? [];
  const connection = settings.connection;
  const [url, setUrl] = useState(connection?.instance_url ?? origins[0] ?? '');
  const [remote, setRemote] = useState(connection?.remote_project_id.toString() ?? '');
  const [token, setToken] = useState('');
  const [approve, setApprove] = useState(false);
  const [pages, setPages] = useState<RepositoryBranches[]>([]);
  const [refs, setRefs] = useState<string[]>([]);
  const [pattern, setPattern] = useState('');
  const normalized = url.replace(/\/+$/, '');
  const unknown = !!url && !origins.includes(normalized);
  const same = normalized === connection?.instance_url && Number(remote) === connection.remote_project_id;
  const ready = !!url && !!remote && token.length >= 8 && (!unknown || approve);
  const path = '/projects/' + projectId + '/repository';
  const credentials = () => ({instance_url: url, remote_project_id: Number(remote), token, approve_instance: approve});
  const options = branchOptions(pages);
  const choices = options.reserved ? [options.reserved] : options.branches;
  const remaining = choices.filter(name => !refs.includes(name));
  const more = options.more;
  const previewRequest = useRef<AbortController | null>(null);
  useEffect(() => () => previewRequest.current?.abort(), []);
  const preview = useMutation({
    mutationFn: (first: number) => {
      const controller = new AbortController();
      previewRequest.current = controller;
      const access = credentials();
      return loadBranchBatch(first,
        page => api<RepositoryBranches>(path + '/branches', {...access, page}), controller.signal);
    },
    onSuccess: (result, page) => {
      const updated = page === 1 ? [result] : [...pages, result];
      const choices = branchOptions(updated);
      const preferred = choices.preferred ?? choices.reserved;
      if (!pages.length) {
        setRefs(same ? connection.allowed_refs : preferred ? [preferred] : []);
      }
      setPages(updated);
    },
    onError: () => {
      setToken('');
      setPages([]);
      setRefs([]);
    },
    retry: false,
    gcTime: 0,
  });
  const save = useMutation({
    mutationFn: () => api<RepositorySettings>(path + '/credentials', {...credentials(), allowed_refs: refs}),
    onSuccess: onConnected,
    onSettled: () => {setToken(''); setPages([]); setRefs([]);},
    retry: false,
    gcTime: 0,
  });
  function resetChoices() {
    setPages([]);
    setRefs([]);
    setPattern('');
    preview.reset();
    save.reset();
  }
  const busy = preview.isPending || save.isPending;
  const canSave = ready && pages.length > 0 && refs.length > 0 && !busy && !pattern;
  const full = refs.length >= 20;
  return <form onSubmit={e => {
    e.preventDefault();
    if (!busy && ready && !pages.length) preview.mutate(1);
  }}>
    <h3>{msg("Подключение GitLab")}</h3>
    <fieldset className="gitlab-access" disabled={busy}>
      <div className="admin-grid">
        <label>{msg("URL GitLab")}
          <input required type="url" autoComplete="url" list="approved-gitlab-origins" value={url}
            onChange={e => {setUrl(e.target.value); setToken(''); setApprove(false); resetChoices();}}
            maxLength={500} placeholder="https://gitlab.company.ru"/>
        </label>
        <datalist id="approved-gitlab-origins">{origins.map(u => <option key={u} value={u}/>)}</datalist>
        <label>{msg("Project ID в GitLab")}
          <input required type="number" min={1} step={1} value={remote}
            onChange={e => {setRemote(e.target.value); resetChoices();}} placeholder={msg("Числовой ID, например 123")}/>
        </label>
      </div>
      <label>{msg("Токен доступа")}
        <input required type="password" autoComplete="new-password" spellCheck={false} minLength={8} maxLength={4096}
          value={token} onChange={e => {setToken(e.target.value); resetChoices();}} placeholder={msg("Project access token")}/>
      </label>
      <p className="muted footnote">{msg("Нужны права read_api и read_repository. При загрузке веток Devard не сохраняет токен.")}</p>
      {connection && <p className="muted footnote">
        {msg("Загрузите ветки с токеном, чтобы увидеть доступные имена до фильтрации. Подключение изменится только после сохранения.")}
      </p>}
      {unknown && (settings.can_approve_instance
        ? <label className="instance-approval">
            <input type="checkbox" checked={approve} onChange={e => {setApprove(e.target.checked); resetChoices();}}/>
            <span>{msg("Разрешить этот сервер GitLab для организации")}</span>
          </label>
        : <p className="notice">{msg("Новый сервер может разрешить Owner организации. Выберите утверждённый адрес или обратитесь к нему.")}</p>)}
      {!pages.length && <button type="submit" disabled={!ready || busy}>
        {preview.isPending ? msg("Загружаем ветки…") : msg("Загрузить ветки")}
      </button>}
      {preview.error && <p role="alert" className="error">{preview.error.message}</p>}
      {pages.length > 0 && <>
        <BranchMenu adding full={full} options={{...options, branches: full ? [] : remaining}} value=""
          change={name => setRefs([...refs, name])} busy={preview.isPending} disabled={save.isPending}
          refresh={() => preview.mutate(1)}/>
        <BranchNotice preview full={full} options={options} busy={preview.isPending} error={null}
          loadMore={() => {if (more) preview.mutate(more);}}/>
        <div className="gitlab-chosen" aria-live="polite">
          {refs.map(name => <button className="ghost" type="button" key={name}
            aria-label={(msg("Убрать из разрешённых") + " ") + name} onClick={() => setRefs(refs.filter(r => r !== name))}>
            <span>{name}</span><span aria-hidden="true">×</span>
          </button>)}
        </div>
        <p className="muted footnote">{full ? msg("Выбран максимум из 20 правил.") : refs.length
          ? msg("В меню запуска будут доступны только разрешённые ветки. Нажмите ×, чтобы убрать правило.")
          : msg("Выберите хотя бы одну ветку для подключения.")}</p>
        <details>
          <summary>{msg("Дополнительно · маски веток и ссылки Merge Request")}</summary>
          <div className="admin-grid">
            <label>{msg("Маска или ссылка MR")}
              <input value={pattern} disabled={full} onChange={e => setPattern(e.target.value)}
                maxLength={200} placeholder="release/*"/>
            </label>
            <button type="button" className="ghost"
              disabled={full || !pattern || refs.includes(pattern) || /\s/.test(pattern) ||
                (!pattern.includes('*') && !/^refs\/merge-requests\/\d+\/(head|merge|train)$/.test(pattern))}
              onClick={() => {setRefs([...refs, pattern]); setPattern('');}}>{msg("Добавить правило")}</button>
          </div>
          {pattern && <small>{msg("Добавьте правило со знаком * или ссылку MR либо очистите поле перед сохранением.")}</small>}
        </details>
        <button type="button" disabled={!canSave} onClick={e => {
          if (canSave && e.currentTarget.form?.reportValidity()) save.mutate();
        }}>{save.isPending ? msg("Проверяем доступ…") : msg("Проверить и сохранить подключение")}</button>
      </>}
      {save.error && <p role="alert" className="error">{save.error.message}</p>}
    </fieldset>
  </form>;
}
