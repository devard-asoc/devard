import {msg} from './i18n';
import type {RepositoryBranches} from '../../../packages/contracts/client';

// GitLab pages may be short or entirely filtered by the connection policy.
// Follow the API cursor, keeping a manual continuation for very large repositories.
export async function loadBranchBatch(first: number, load: (page: number) => Promise<RepositoryBranches>,
                                     signal: AbortSignal): Promise<RepositoryBranches> {
  const pages: RepositoryBranches[] = [];
  const started = Date.now();
  let page = first;
  do {
    signal.throwIfAborted();
    const result = await load(page);
    signal.throwIfAborted();
    pages.push(result);
    if (result.next_page === null) break;
    if (!Number.isSafeInteger(result.next_page) || result.next_page <= page) {
      throw new Error(msg("Не удалось получить список веток."));
    }
    page = result.next_page;
  } while (pages.length < 3 && Date.now() - started < 8000);
  const options = branchOptions(pages);
  return {...pages[0], branches: options.branches, default_branch: options.preferred ?? options.reserved,
    next_page: options.more};
}

export function branchOptions(pages: RepositoryBranches[] = []) {
  const branches = [...new Set(pages.flatMap(page => page.branches))];
  const main = pages.find(page => page.default_branch !== null)?.default_branch;
  return {
    branches,
    preferred: main && branches.includes(main) ? main : null,
    empty: pages[0]?.empty ?? false,
    noCommits: pages[0]?.empty === true && pages[0].empty_repo === true,
    reserved: pages[0]?.empty ? pages[0].default_branch : null,
    more: pages.at(-1)?.next_page ?? null,
  };
}

type Choices = ReturnType<typeof branchOptions>;

export function selectedBranch(options: Choices, selected: string | null) {
  if (selected === null) return options.preferred ?? '';
  return options.branches.includes(selected) ? selected : '';
}

export function BranchMenu({options, value, change, busy, disabled, refresh, adding = false, full = false}: {
  options: Choices;
  value: string;
  change: (name: string) => void;
  busy: boolean;
  disabled: boolean;
  refresh: () => void;
  adding?: boolean;
  full?: boolean;
}) {
  const label = adding ? msg("Разрешённые ветки") : msg("Ветка");
  const placeholder = busy ? msg("Загружаем ветки…")
    : full ? msg("Выбран максимум из 20 правил.")
    : !options.branches.length && options.more ? msg("Есть ещё страницы веток")
    : !options.branches.length ? (adding ? msg("Нет других веток") : msg("Нет доступных веток"))
    : adding ? msg("Добавить ветку…") : msg("Выберите ветку");
  return (
    <div className="gitlab-branch-menu">
      <label>{label}
        <select aria-label={label} aria-busy={busy} required={!adding} value={value}
          title={value || undefined} onChange={e => change(e.target.value)}
          disabled={disabled || busy || !options.branches.length}>
          <option disabled value="">{placeholder}</option>
          {options.branches.map(name =>
            <option key={name} value={name}>{name}{name === options.preferred ? (" " + msg("· по умолчанию")) : ''}</option>
          )}
        </select>
      </label>
      <button type="button" className="ghost" aria-label={msg("Обновить ветки")} title={msg("Обновить ветки из GitLab")}
        disabled={busy || disabled} onClick={refresh}>
        <svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none"
          stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
          <path d="M20 5v5h-5M4 19v-5h5M20 10a8.25 8.25 0 0 0-15-3M4 14a8.25 8.25 0 0 0 15 3"/>
        </svg>
      </button>
    </div>
  );
}

export function BranchNotice({options, busy, error, loadMore, selected, preview = false, allowedRefs, full}: {
  options: Choices;
  busy: boolean;
  error: Error | null;
  loadMore: () => void;
  selected?: string | null;
  preview?: boolean;
  allowedRefs?: string[];
  full?: boolean;
}) {
  if (busy) return <p role="status" className="muted">{msg("Загружаем ветки из GitLab…")}</p>;
  if (error) return <p role="alert" className="error">{msg("Не удалось получить список веток.")} {error.message}</p>;
  if (options.empty) return (
    <p className="notice" role="status">
      {preview && options.reserved
        ? msg("В репозитории ещё нет коммитов. GitLab указывает ветку {0} по умолчанию. Её можно сохранить для будущего подключения.", options.reserved)
        : options.noCommits
          ? msg("В репозитории ещё нет коммитов. Добавьте первый коммит в GitLab и обновите список веток.")
          : msg("GitLab не вернул веток. Проверьте, есть ли в проекте ветки и доступны ли они этому подключению.")}
    </p>
  );
  return <>
    <p className="muted gitlab-refs-summary" role="status">
      {options.more
        ? msg("Загружено веток — {0}. Список неполный.", options.branches.length)
        : msg("Загружено веток — {0}.", options.branches.length)}
      {allowedRefs?.length && !allowedRefs.includes('*') ? ' ' + (
        allowedRefs.length === 1 && !allowedRefs[0].includes('*') && !allowedRefs[0].startsWith('refs/')
          ? msg("Подключение разрешает только ветку {0}.", allowedRefs[0])
          : msg("Список ограничен правилами подключения.")) : null}
    </p>
    {preview && full && options.branches.length > 0 && <details>
      <summary>{msg("Ветки")} · {options.branches.length}</summary>
      <ul className="gitlab-refs-summary" tabIndex={0} style={{maxHeight: '15rem', overflowY: 'auto'}}>
        {options.branches.map(name => <li key={name}><code>{name}</code></li>)}
      </ul>
    </details>}
    {options.more && <button className="ghost" type="button" onClick={loadMore}>{msg("Загрузить ещё ветки")}</button>}
    {!options.more && !options.branches.length && (
      <p className="notice" role="status">{preview
        ? msg("В GitLab нет веток, имена которых поддерживает Devard.")
        : msg("Нет доступных веток в рамках этого подключения. Проверьте разрешённые ветки в настройках GitLab.")}</p>
    )}
    {!options.more && !!selected && !options.branches.includes(selected) && !!options.branches.length &&
      <p className="notice" role="status">{msg("Ветки")} {selected} {msg("нет в загруженном списке. Выберите ветку заново.")}</p>}
  </>;
}
