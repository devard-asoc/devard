import {useEffect, useId, useRef, useState} from 'react';
import {createPortal} from 'react-dom';
import {Link} from 'react-router-dom';
import type {DefenseGroup, DefenseMember, DefenseRecord, DefenseReference} from '../../../packages/contracts/client';
import {approved} from './FindingKnowledge';
import {ruleLabel} from './FindingRules';
import {Icon} from './Icons';
import {DefenseGraph} from './DefenseGraph';
import {defensePlans} from './defensePlans';
import {language, localeTag, msg, severityLabel} from './i18n';
import './defense-brief.css';

type BriefProps = {
  member: DefenseMember;
  project: string;
  active: number;
  group: DefenseGroup;
  basis: string;
};

function sources(record: DefenseRecord) {
  const selected = new Map<string, DefenseReference>();
  for (const ref of record.references) {
    if (!approved(ref)) continue;
    const relevant = ref.publisher === 'MITRE CWE' && record.cwes.includes(ref.identifier)
      || record.scanner === 'checkov' && ref.identifier === record.rule
      || record.scanner === 'gitleaks' && ref.identifier === 'Secrets Management';
    if (!relevant) continue;
    const previous = selected.get(ref.url);
    if (!previous || ref.language === (language === 'ru' ? 'ru' : 'en')) selected.set(ref.url, ref);
  }
  return [...selected.values()];
}

function Evidence({record}: {record: DefenseRecord}) {
  const codeql = record.scanner === 'codeql' && !record.run_id;
  const date = new Date(record.observed_at);
  return <div className="brief-evidence">
    <div>
      <strong>{record.scanner || msg("Сканер не указан")}</strong>
      <span>{ruleLabel(record.scanner, !record.snapshot_id)} <code>{record.rule || msg("Не указано")}</code></span>
      {record.cwes.map(id => <code key={id}>{id}</code>)}
    </div>
    <div>
      <time dateTime={record.observed_at}>{date.toLocaleString(localeTag, {dateStyle: 'medium', timeStyle: 'short'})}</time>
      {record.run_id && <Link to={'/scan-runs/' + encodeURIComponent(record.run_id)}>
        {msg("Запуск")} {record.run_id.slice(0, 8)}
      </Link>}
      {codeql && <span>{msg("Персональная проверка")}</span>}
      {record.snapshot_id && <span>{msg("Снимок")} {record.snapshot_id.slice(0, 8)}</span>}
    </div>
    {record.package_name && <div>{msg("Зависимость · {0}", [record.package_name, record.package_version].filter(Boolean).join(' '))}</div>}
  </div>;
}

function Plan({member, record}: {member: DefenseMember; record: DefenseRecord}) {
  const references = sources(record);
  const areas = member.areas.length ? member.areas : ['review'] as const;
  const plans = areas.map(area => defensePlans[area]);
  const dependency = member.areas.includes('dependencies') && record.package_name;
  const suggestions = references.filter(ref => ref.mitigations.length);
  const impacts = references.filter(ref => ref.impacts.length);
  return <>
    <section className="brief-impact">
      <h3>{msg("Возможные последствия")}</h3>
      {impacts.length ? impacts.map(ref =>
        <p key={ref.url} lang={ref.language}>{ref.identifier} · {ref.impacts.join(' · ')}</p>)
        : <p>{msg("В источниках нет оценки последствий для этой находки.")}</p>}
      <small>{msg("Факт инцидента и ущерб для бизнеса требуют отдельного подтверждения.")}</small>
    </section>
    <section>
      <h3>{msg("План защиты")}</h3>
      <ol className="brief-steps">
        <li>
          <strong>{msg("Проверить применимость")}</strong>
          <p>{msg("Сверьте правило {0} с текущей версией проекта и подтвердите, что проблема сохраняется.", record.rule || msg("Не указано"))}</p>
        </li>
        <li>
          <strong>{msg("Временная мера")}</strong>
          {plans.map(plan => <p key={plan.title}>{plan.contain}</p>)}
          <small>{msg("Назначьте ответственного и дату пересмотра меры.")}</small>
        </li>
        <li>
          <strong>{msg("Как исправить")}</strong>
          {dependency && <p>{record.fixed_versions.length
            ? msg("Для {0} сканер указал версии с исправлением — {1}. Проверьте совместимость перед обновлением.", dependency, record.fixed_versions.join(', '))
            : msg("Сканер не указал версию с исправлением. Сверьтесь с бюллетенем поставщика.")}</p>}
          {suggestions.map(ref => <p key={ref.url} lang={ref.language}>{ref.identifier} · {ref.mitigations.join(' · ')}</p>)}
          {plans.map(plan => <p key={plan.title}>{plan.fix}</p>)}
        </li>
        <li>
          <strong>{msg("Как проверить")}</strong>
          {plans.map(plan => <p key={plan.title}>{plan.verify}</p>)}
          <p>{msg("Сравните результат той же проверки в новой сборке. Сохраните подтверждение перед закрытием находки.")}</p>
        </li>
      </ol>
      <small>{msg("Типовые меры по категории")} · {plans.map(plan => plan.title).join(' · ')}</small>
      {references.length > 0 && <div className="brief-references">
        {msg("Источник")}
        {references.map(ref => <a key={ref.url} href={ref.url} target="_blank" rel="noreferrer">
          {ref.publisher} · {ref.identifier}
        </a>)}
      </div>}
    </section>
  </>;
}

export function Forecast({size, active}: {size: number; active: number}) {
  const [all, setAll] = useState(false);
  const count = all && size > 1 ? size : 1;
  return <section className="brief-forecast">
    <h3>{msg("Что изменится после подтверждения исправлений")}</h3>
    {size > 1 && <div className="brief-scope" role="group" aria-label={msg("Объём исправлений")}>
      <button className="ghost" aria-pressed={!all} onClick={() => setAll(false)}>{msg("Эта находка")}</button>
      <button className="ghost" aria-pressed={all} onClick={() => setAll(true)}>{msg("Вся группа")} · {size}</button>
    </div>}
    <div className="brief-counts" aria-live="polite">
      <div><span>{msg("Активно в проекте")}</span><b>{active}</b></div>
      <div><span>{msg("Планируем закрыть")}</span><b>{count}</b></div>
      <div><span>{msg("Останется в проекте")}</span><b>{active - count}</b></div>
    </div>
    <small>{msg("Прогноз при неизменных остальных статусах. Данные проекта не меняются.")}</small>
  </section>;
}

export function BriefContent({member: initial, active, group, basis, project}: BriefProps) {
  const [id, select] = useState(initial.id);
  const member = group.members.find(item => item.id === id) ?? initial;
  const record = member.record;
  return <article className="brief-content">
    <div className="brief-kicker">Devard · {project}</div>
    <DefenseGraph group={group} selected={member} choose={next => select(next.id)}/>
    <h2 aria-live="polite">{group.size > 1 && '№' + member.number + ' · '}{member.title}</h2>
    <div className="brief-tags">
      <span className={'badge ' + member.severity}>{severityLabel(member.severity)}</span>
      <Link to={'/findings/' + member.id}>{msg("Открыть находку")} · {member.id.slice(0, 8)}</Link>
      <span>{basis}{group.size > 1 && ' · ' + msg("Находок в группе {0}", group.size)}</span>
    </div>
    {record ? <>
      <section>
        <h3>{msg("Последнее наблюдение")}</h3>
        <Evidence record={record}/>
      </section>
      <Plan member={member} record={record}/>
    </> : <p role="status">{msg("Для этой находки нет сохранённого наблюдения. Сначала проверьте источник в карточке находки.")}</p>}
    <Forecast size={group.size} active={active}/>
  </article>;
}

function Presentation({close, ...props}: BriefProps & {close: () => void}) {
  const ref = useRef<HTMLDialogElement>(null);
  const title = useId();
  useEffect(() => {
    const node = ref.current!;
    node.showModal();
    return () => node.close();
  }, []);
  return createPortal(
    <dialog className="defense-brief" ref={ref} aria-labelledby={title}
      onCancel={event => { event.preventDefault(); close(); }}>
      <div className="brief-bar">
        <strong id={title}>{msg("Разбор для руководства")}</strong>
        <button className="ghost" onClick={() => window.print()}>{msg("Печать или PDF")}</button>
        <button className="ghost" autoFocus onClick={close} aria-label={msg("Закрыть")}><Icon name="close" size={16}/></button>
      </div>
      <BriefContent {...props}/>
    </dialog>, document.body,
  );
}

export function DefenseBrief(props: BriefProps) {
  const [open, setOpen] = useState(false);
  return <>
    <button className="ghost brief-trigger" aria-haspopup="dialog" onClick={() => setOpen(true)}>
      {msg("Разбор для руководства")}
    </button>
    {open && <Presentation {...props} close={() => setOpen(false)}/>}
  </>;
}
