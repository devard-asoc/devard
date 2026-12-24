import {useId} from 'react';
import type {DefenseGroup, DefenseMember} from '../../../packages/contracts/client';
import {msg, severityLabel} from './i18n';
import './defense-graph.css';

type Point = {x: number; y: number};
type Edge = {a: number; b: number};

function position(index: number, count: number): Point {
  if (count === 2) return {x: index ? 81 : 19, y: 50};
  if (count === 4) return {x: [21, 79, 79, 21][index], y: index < 2 ? 23 : 77};
  const angle = index * 2 * Math.PI / count - Math.PI / 2;
  return {
    x: 50 + Math.cos(angle) * (count > 6 ? 42 : 33),
    y: 50 + Math.sin(angle) * (count > 6 ? 41 : 33),
  };
}

// Zero denotes a shared resource. It is never a finding or an analyst link.
export function visibleEdges({basis, members}: DefenseGroup): Edge[] {
  if (basis === 'file' || basis === 'component') return members.map(m => ({a: m.number, b: 0}));
  if (basis === 'hypothesis' && members.length === 2) return [{a: members[0].number, b: members[1].number}];
  if (basis !== 'confirmed') return [];
  const numbers = new Set(members.map(m => m.number));
  return members.flatMap(m => m.related.filter(n => n > m.number && numbers.has(n))
    .map(n => ({a: m.number, b: n})));
}

export function DefenseGraph({group, selected, choose}: {
  group: DefenseGroup; selected: DefenseMember; choose: (member: DefenseMember) => void;
}) {
  const labelId = useId();
  const {basis, members, size} = group;
  if (members.length < 2) return null;
  const count = members.length;
  const points = new Map(members.map((m, index) => [m.number, position(index, count)]));
  points.set(0, {x: 50, y: 50});
  const shared = basis === 'file' || basis === 'component';
  const edges = visibleEdges(group);
  const legend = shared ? msg("Совпадение в снимке") :
    basis === 'hypothesis' ? msg("Гипотеза") : msg("Подтверждённая связь");
  return <figure className={'dr-graph ' + (count > 6 ? 'compact' : '')} data-basis={basis} aria-labelledby={labelId}>
    <figcaption>
      <strong id={labelId}>{msg("Граф связей")}</strong>
      <span><i aria-hidden="true"/>{legend}</span>
    </figcaption>
    <div className="dr-plot-scroll">
      <div className="dr-plot" style={{
        height: count === 2 ? 122 : count <= 4 ? 214 : count <= 6 ? 292 : Math.max(300, count * 21),
        minWidth: count > 6 ? Math.max(295, count * 23) : 0,
      }}>
        <svg aria-hidden="true" width="100%" height="100%">
          {edges.map(({a, b}) => {
            const start = points.get(a)!;
            const end = points.get(b)!;
            return <line key={a + '-' + b} x1={start.x + '%'} y1={start.y + '%'}
              x2={end.x + '%'} y2={end.y + '%'}
              opacity={!shared && count > 6 && a !== selected.number && b !== selected.number ? 0.22 : 1}/>;
          })}
        </svg>
        {shared && <span className="dr-resource">{basis === 'file' ? msg("Общий файл") : msg("Компонент")}</span>}
        {members.map(member => {
          const point = points.get(member.number)!;
          const label = '№' + member.number + ' · ' + severityLabel(member.severity) + ' · ' + member.title;
          return <button type="button" key={member.id} className="dr-node" title={label}
            aria-label={label} aria-pressed={member.id === selected.id} onClick={() => choose(member)}
            style={{left: point.x + '%', top: point.y + '%'}}>
            <span>№{member.number}<span className={'badge ' + member.severity}>{severityLabel(member.severity)}</span></span>
            <span className="dr-node-title">{member.title}</span>
          </button>;
        })}
      </div>
    </div>
    <small>{msg("Номера обозначают находки. Линии не показывают порядок событий или факт атаки.")}</small>
    {count < size && <small>{msg("Показаны узлы текущей страницы — {0} из {1}.", count, size)}</small>}
  </figure>;
}
