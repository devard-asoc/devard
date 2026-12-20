import {useQuery} from '@tanstack/react-query';
import {Link} from 'react-router-dom';
import type {RunnerIdentity} from '../../../packages/contracts/client';
import {api} from './api';
import {Icon} from './Icons';

export type StaticPath = 'manual' | 'ci';

export function StaticPaths({value, onChange, disabled}: {
  value: StaticPath;
  onChange: (path: StaticPath) => void;
  disabled: boolean;
}) {
  return <div className="static-paths" role="group" aria-label="Способ запуска статического анализа">
    <button type="button" aria-pressed={value === 'manual'} aria-label="Вручную" disabled={disabled}
      onClick={() => onChange('manual')}>
      <Icon name="play"/><span><strong>Вручную</strong><small>ZIP или версия из GitLab</small></span>
    </button>
    <button type="button" aria-pressed={value === 'ci'} aria-label="GitLab CI" disabled={disabled}
      onClick={() => onChange('ci')}>
      <Icon name="activity"/><span><strong>GitLab CI</strong><small>Проверки из pipeline</small></span>
    </button>
  </div>;
}

const zipPresets = [
  {id: 'code', title: 'Код и секреты', tools: ['semgrep', 'gitleaks']},
  {id: 'dependencies', title: 'Зависимости', tools: ['syft', 'grype', 'trivy', 'osv']},
  {id: 'iac', title: 'Инфраструктура', tools: ['checkov']},
];
const zipTools = zipPresets.flatMap(group => group.tools);
const presets = [...zipPresets, {id: 'all', title: 'Все семь инструментов', tools: zipTools}];

export function ZipProfile({chosen, ready, custom, modified, disabled, onChange}: {
  chosen: string[];
  ready: string[];
  custom: boolean;
  modified: boolean;
  disabled: boolean;
  onChange: (tools: string[] | null) => void;
}) {
  const matching = presets.find(p => p.tools.length === chosen.length && p.tools.every(t => chosen.includes(t)));
  const selected = !custom ? 'full' : modified || !matching ? 'custom' : matching.id;
  return <div className="zip-profile">
    <label>Шаблон ZIP
      <select value={selected} disabled={disabled} onChange={e => {
        const preset = presets.find(p => p.id === e.target.value);
        if (preset) onChange(preset.tools);
        else if (e.target.value === 'full') onChange(null);
      }}>
        <option value="full">Полный анализ · профиль сервера</option>
        <optgroup label="Предварительный анализ">
          {presets.map(p => {
            const missing = p.tools.filter(t => !ready.includes(t));
            return <option key={p.id} value={p.id} disabled={!!missing.length}>
              {p.title}{missing.length ? ' · недоступно (' + missing.join(', ') + ')' : ''}
            </option>;
          })}
          {selected === 'custom' && <option value="custom">Свой набор</option>}
        </optgroup>
      </select>
    </label>
    <p className="muted">{custom ? 'Состав предварительного анализа можно изменить в списке движков.'
      : 'Обязательные проверки зависят от профиля сервера и содержимого архива.'}</p>
  </div>;
}

export function StaticContact({projectId}: {projectId: string}) {
  const workers = useQuery({
    queryKey: ['static-contact', projectId],
    queryFn: () => api<{results: RunnerIdentity[]}>(`/projects/${projectId}/runners`),
    refetchInterval: 30000,
    retry: false,
  });
  const allowed = workers.data?.results.filter(worker => worker.project_id === projectId &&
    worker.usable && !worker.paused && !worker.revoked_at &&
    worker.scanners.some(tool => zipTools.includes(tool))) ?? [];
  const online = allowed.some(worker => worker.last_seen_at && Date.now() - Date.parse(worker.last_seen_at) < 120000);
  const state = workers.isPending ? 'Проверяем связь' : workers.isError ? 'Статус неизвестен'
    : online ? 'На связи' : allowed.length ? 'Нет связи более 2 мин' : 'Нет активного допуска';
  return <div className="static-contact">
    <Link to={`/projects/${projectId}/runners`}>
      <span className={'badge ' + (online ? 'completed' : '')}>Исполнитель · {state}</span>
    </Link>
    <span className="muted">Выбор источника и версии не запускает анализ.</span>
  </div>;
}
