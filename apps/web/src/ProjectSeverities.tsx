import {labelTable, msg, severityLabel} from './i18n';
import {Link} from 'react-router-dom';
import type {SeverityCounts} from '../../../packages/contracts/client';
import {Icon} from './Icons';

const rated = labelTable(() => ([
  ['critical', 'C', msg("Критический уровень")],
  ['high', 'H', msg("Высокий уровень")],
  ['medium', 'M', msg("Средний уровень")],
  ['low', 'L', msg("Низкий уровень")],
] as const));
const unrated = labelTable(() => ([
  ['info', msg("Info"), msg("Информационные замечания")],
  ['unknown', msg("Unknown"), msg("Без оценки критичности")],
] as const));
const levels = labelTable(() => ([...rated, ...unrated]));

export function ProjectSeverityBadges({counts}: {counts: SeverityCounts}) {
  const extra = unrated.filter(([key]) => counts[key] > 0);
  function badge([key, label, description]: typeof levels[number]) {
    const count = counts[key] ?? 0;
    return <span key={key} className={'badge ' + key + (count === 0 ? ' zero-count' : '')} title={description}>
      <span aria-hidden="true">{label}: {count}</span>
      <span className="sr-only">{description} {count}</span>
    </span>;
  }
  return <div className="portfolio-severities">
    <span className="mobile-caption">{msg("Активные находки")}</span>
    <div>
      <div>{rated.map(badge)}</div>
      {extra.length > 0 && <div>{extra.map(badge)}</div>}
    </div>
  </div>;
}

export function ProjectSeverityCards({projectId, counts, active}: {
  projectId: string; counts: SeverityCounts; active: number;
}) {
  const onlyUnrated = active > 0 && (counts.info ?? 0) + (counts.unknown ?? 0) === active;
  return <>
    {onlyUnrated && <p className="muted kpi-explanation">
      {counts.info === active ? msg("Все активные находки — информационные замечания (Info).")
        : counts.unknown === active ? msg("У всех активных находок не определена критичность (Unknown).")
        : msg("Среди активных находок только информационные замечания (Info) и находки без оценки критичности (Unknown).")}
    </p>}
    <div className="kpi-grid">
      {levels.map(([key, , description]) => {
        const count = counts[key] ?? 0;
        return <Link key={key} className={'card kpi kpi-' + key} title={description}
          to={'/projects/' + projectId + '/findings?active_only=true&severity=' + key}>
          <div><span>{severityLabel(key)}</span><Icon name="arrow" size={17}/></div>
          <strong>{count}</strong>
          <small>{msg("Активные находки")}</small>
          <div className="kpi-track"><i style={{width: (active ? count / active * 100 : 0) + '%'}}/></div>
        </Link>;
      })}
    </div>
  </>;
}
