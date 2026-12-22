import {Link} from 'react-router-dom';
import type {SeverityCounts} from '../../../packages/contracts/client';
import {Icon} from './Icons';

const rated = [
  ['critical', 'C', 'Критический уровень'],
  ['high', 'H', 'Высокий уровень'],
  ['medium', 'M', 'Средний уровень'],
  ['low', 'L', 'Низкий уровень'],
] as const;
const unrated = [
  ['info', 'Info', 'Информационные замечания'],
  ['unknown', 'Unknown', 'Без оценки критичности'],
] as const;
const levels = [...rated, ...unrated];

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
    <span className="mobile-caption">Активные находки</span>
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
      {counts.info === active ? 'Все активные находки — информационные замечания (Info).'
        : counts.unknown === active ? 'У всех активных находок не определена критичность (Unknown).'
        : 'Среди активных находок только информационные замечания (Info) и находки без оценки критичности (Unknown).'}
    </p>}
    <div className="kpi-grid">
      {levels.map(([key, , description]) => {
        const count = counts[key] ?? 0;
        return <Link key={key} className={'card kpi kpi-' + key} title={description}
          to={'/projects/' + projectId + '/findings?active_only=true&severity=' + key}>
          <div><span>{key.toUpperCase()}</span><Icon name="arrow" size={17}/></div>
          <strong>{count}</strong>
          <small>Активные находки</small>
          <div className="kpi-track"><i style={{width: (active ? count / active * 100 : 0) + '%'}}/></div>
        </Link>;
      })}
    </div>
  </>;
}
