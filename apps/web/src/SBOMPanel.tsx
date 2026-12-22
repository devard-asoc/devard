import {Fragment, useState} from 'react';
import {useQuery} from '@tanstack/react-query';
import type {SBOMComponent, SBOMComponents, SBOMSummary} from '../../../packages/contracts/client';
import {api, type Run} from './api';

const warnings: Record<string, string> = {
  scanner_diagnostics: 'Syft сообщил о проблемах при сборе списка компонентов. Часть зависимостей могла не попасть в отчёт.',
  execution_diagnostics_unknown: 'Нет подтверждения полноты диагностики Syft.',
  npm_lockfile_missing: 'Отсутствует файл блокировки npm, поэтому точные версии зависимостей не подтверждены.',
  unresolved_components: 'У части компонентов нет точной версии или идентификатора пакета (PURL).',
  inconsistent_package_version: 'Версия в идентификаторе пакета (PURL) отсутствует или расходится с версией в отчёте. Сверьте состав зависимостей с результатом сборки.',
  no_components: 'Компоненты не распознаны. У проекта всё ещё могут быть зависимости.',
  dotnet_inventory_evidence_missing: 'Для .NET найдены файлы проекта, но нет packages.lock.json, .deps.json или собранных DLL/EXE. TargetFramework в csproj не фиксирует версию установленной среды выполнения.',
};

export function useRunSBOM(runId: string, enabled: boolean) {
  return useQuery({
    queryKey: ['sbom', runId],
    queryFn: () => api<SBOMSummary>(`/scan-runs/${runId}/sbom`),
    enabled,
  });
}

export function InventorySummary({data}: {data: SBOMSummary}) {
  const imported = data.provenance.scanner === 'external-import';
  const unresolved = data.unresolved_component_count ?? 0;
  return <>
    <p>{imported ? 'Импортированный SBOM' : 'Syft'} · {imported && data.provenance.original_format
      ? data.provenance.original_format : 'CycloneDX ' + data.spec_version} · Компонентов — {data.component_count}</p>
    <p className="muted">{imported
      ? 'Показаны версии, указанные в загруженном отчёте.'
      : 'Syft составил список по снимку проекта без установки зависимостей.'}</p>
    {unresolved > 0 && <div className="notice">
      <strong>Неполные сведения о компонентах — {unresolved} из {data.component_count}</strong>
      <ul>
        {!!data.unresolved_version_count && <li>Без точной версии — {data.unresolved_version_count}</li>}
        {!!data.missing_purl_count && <li>Без идентификатора пакета (PURL) — {data.missing_purl_count}</li>}
      </ul>
      {!!data.unresolved_version_count && <>Для уточнения версий нужен список зависимостей из сборки этой же ревизии.</>}
    </div>}
    {data.warnings.filter(code => code !== 'unresolved_components' || !unresolved).map(code =>
      <p key={code} className="notice">{warnings[code] ?? code}</p>)}
  </>;
}

export function InventoryVersion({component}: {component: SBOMComponent}) {
  const value = component.version?.trim();
  switch (component.version_status) {
    case 'placeholder': return <>Не определена <small>В отчёте — <code>{value}</code></small></>;
    case 'variable': return <>Переменная без значения <small><code>{value}</code></small></>;
    case 'range': return <>Ограничение версии <small><code>{value}</code></small></>;
    default: return <>{value || 'Не определена'}</>;
  }
}

export function SBOMPanel({run, canDownload, summary}: {
  run: Run;
  canDownload: boolean;
  summary: ReturnType<typeof useRunSBOM>;
}) {
  const [cursor, setCursor] = useState('');
  const [search, setSearch] = useState('');
  const data = summary.data;
  const components = useQuery({
    queryKey: ['components', data?.id, cursor, search],
    queryFn: () => api<SBOMComponents>(`/sboms/${data!.id}/components?name=${encodeURIComponent(search)}${cursor ? '&cursor=' + cursor : ''}`),
    enabled: !!data && data.run_id === run.id,
  });
  return <section id="run-sbom" className="card">
    <h2>Состав зависимостей · SBOM</h2>
    {summary.isPending && <p>Загрузка…</p>}
    {data && data.run_id === run.id && <>
      <InventorySummary data={data}/>
      {canDownload && <a href={'/api/v1/artifacts/' + data.artifact_id + '/download'}>Скачать CycloneDX JSON</a>}
      <label>Поиск компонента<input value={search} onChange={e => {
        setSearch(e.target.value);
        setCursor('');
      }} maxLength={200}/></label>
      {components.isPending && <p>Загрузка компонентов…</p>}
      {!!components.data?.results.length && <div className="table"><table>
        <thead><tr><th>Компонент</th><th>Версия</th><th>Лицензии</th></tr></thead>
        <tbody>{components.data.results.map(c => <tr key={c.id}>
          <td>{c.name}<small><code>{c.purl || 'PURL не определён'}</code></small></td>
          <td><InventoryVersion component={c}/></td>
          <td>{c.licenses.join(', ') || 'Не определены'}</td>
        </tr>)}</tbody>
      </table></div>}
      {components.data?.results.length === 0 && <p className="empty">Нет компонентов по этому запросу.</p>}
      {components.data?.next_cursor && <button onClick={() => setCursor(components.data!.next_cursor!)}>Далее</button>}
      {cursor && <button className="ghost" onClick={() => setCursor('')}>К началу</button>}
      <details><summary>Происхождение SBOM</summary><dl>
        {Object.entries(data.provenance).map(([k,v]) =>
          <Fragment key={k}><dt>{k}</dt><dd><code>{v}</code></dd></Fragment>)}
      </dl></details>
    </>}
    {(summary.error || components.error) && <p role="alert" className="error">
      {(summary.error ?? components.error)?.message}
    </p>}
  </section>;
}
