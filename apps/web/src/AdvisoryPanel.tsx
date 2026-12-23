import {localeTag, msg} from './i18n';
import {useQuery} from '@tanstack/react-query';
import {api} from './api';
import type {FindingAdvisories} from '../../../packages/contracts/client';

export function AdvisoryPanel({id}: {id: string}) {
  const percent = new Intl.NumberFormat(localeTag, {style:'percent', maximumFractionDigits:3});
  const {data, error} = useQuery({queryKey:['finding-advisories', id], queryFn: () => api<FindingAdvisories>('/findings/' + id + '/advisories')});
  if (!error && !data?.results.length) return null;
  return <section className="card"><h2>{msg("Приоритет исправления по CVE")}</h2>
    {error && <p role="alert" className="error">{error.message}</p>}
    {data && <>
      {data.results.map(row => <dl key={row.cve}>
        <dt>{row.cve}</dt><dd>CISA KEV · {row.kev === null ? msg("данных нет") : row.kev ? msg("включена в каталог") : msg("в снимке каталога отсутствует")}</dd>
        <dt>{msg("EPSS за 30 дней")}</dt><dd>{row.epss === null ? msg("Оценка отсутствует") : percent.format(row.epss)}
          {row.percentile !== null && (" " + msg("· процентиль") + " ") + percent.format(row.percentile)}</dd>
      </dl>)}
      <p className="muted">{msg("KEV отражает известную эксплуатацию в мире. EPSS оценивает её вероятность в ближайшие 30 дней. Применимость к проекту проверяет аналитик.")}</p>
      <details><summary>{msg("Источники и свежесть")}</summary>
        {(['kev','epss'] as const).map(source => {
          const feed = data.feeds[source];
          return <div key={source}><strong>{source.toUpperCase()}</strong>{feed ? <>
            <p>{feed.fresh ? msg("Актуальный снимок") : msg("Снимок устарел")} {msg("· опубликовано")} {new Date(feed.published_at).toLocaleString(localeTag)} {msg("· получено")} {new Date(feed.fetched_at).toLocaleString(localeTag)}</p>
            <p>{feed.usage} · {feed.version} · <a href={feed.source_url} rel="noreferrer" target="_blank">{msg("Набор данных")}</a></p>
            <code>{feed.sha256}</code>
          </> : <p>{msg("Снимок недоступен")}</p>}</div>;
        })}
      </details>
    </>}
  </section>;
}
