import {useId, useState} from 'react';
import {Link} from 'react-router-dom';
import {useQuery} from '@tanstack/react-query';
import type {DefenseGroup, DefenseReview} from '../../../packages/contracts/client';
import {api} from './api';
import {Icon} from './Icons';
import {DefenseBrief} from './DefenseBrief';
import {DefenseGraph} from './DefenseGraph';
import {msg, severityLabel} from './i18n';
import {defensePlans} from './defensePlans';
import './defense-review.css';

type Kind = DefenseReview['kind'];
type Selection = {kind?: Kind; page: number; focus?: {id: string; from: number}};
type Navigate = (next: Selection) => void;

function basisLabel(group: DefenseGroup) {
  switch (group.basis) {
    case 'confirmed': return msg("Связи подтверждены аналитиком");
    case 'hypothesis': return msg("Связь требует проверки");
    case 'file': return msg("Один файл в одном снимке");
    case 'component': return msg("Одна версия компонента в одном снимке");
    case 'single': return msg("Отдельная находка");
  }
}

function jointImpact(key: DefenseGroup['joint_impacts'][number]) {
  switch (key) {
    case 'privacy': return msg("Если обе проблемы затрагивают одну операцию, пользователь может увидеть чужую запись вместе с закрытыми полями. Проверьте права на запись и на каждое поле.");
    case 'interruption': return msg("Если от компонента зависит доступность сервиса, сбой может прервать операции клиентов. Проверьте восстановление сервиса и сохранность незавершённых операций.");
    case 'account_scope': return msg("Если секрет относится к учётной записи с избыточными правами, под угрозой могут оказаться данные нескольких пользователей. Сверьте права записи и историю её использования.");
  }
}

function Guidance({group}: {group: DefenseGroup}) {
  const [choice, setChoice] = useState(group.areas[0]);
  const area = group.areas.includes(choice) ? choice : group.areas[0];
  const plan = defensePlans[area];
  return <>
    {group.basis === 'confirmed' && group.joint_impacts.length > 0 && <div className="dr-joint">
      <strong>{msg("Возможный общий ущерб")}</strong>
      {group.joint_impacts.map(key => <div key={key}>{jointImpact(key)}</div>)}
    </div>}
    <div className="dr-actions" role="group" aria-label={msg("Меры защиты")}>
      {group.areas.length === 1 ? <strong>{plan.title}</strong> : group.areas.map(key =>
        <button key={key} className="ghost" aria-pressed={key === area} onClick={() => setChoice(key)}>
          {defensePlans[key].title}
        </button>)}
    </div>
    <dl className="dr-plan" aria-live="polite">
      <div><dt>{msg("Возможные последствия")}</dt><dd>{plan.impact}</dd></div>
      <div><dt>{msg("Временная мера")}</dt><dd>{plan.contain}</dd></div>
      <div><dt>{msg("Как исправить")}</dt><dd>{plan.fix}</dd></div>
      <div><dt>{msg("Как проверить")}</dt><dd>{plan.verify}</dd></div>
    </dl>
  </>;
}

function ReviewGroup({group, initial, expand, active, project}: {
  group: DefenseGroup; initial: boolean; expand?: () => void; active: number; project: string;
}) {
  const [open, setOpen] = useState(initial);
  const [selection, select] = useState(group.members[0].id);
  const selected = group.members.find(member => member.id === selection) ?? group.members[0];
  const [showList, setShowList] = useState(false);
  const hasGraph = group.members.length > 1;
  const id = useId();
  return <article className="dr-group">
    <h3><button aria-expanded={open} aria-controls={id} onClick={() => setOpen(!open)}>
      <span>{group.basis === 'single' ? group.members[0].title : basisLabel(group)}
        {!open && group.size > 1 && <small>{group.members[0].title}</small>}
      </span>
      {group.size > 1 && <span className="dr-count">{msg("Находок в группе {0}", group.size)}</span>}
      <Icon name="chevron" size={18}/>
    </button></h3>
    <div id={id} hidden={!open}>
      {open && hasGraph && <>
        <DefenseGraph group={group} selected={selected} choose={member => { select(member.id); setShowList(false); }}/>
        <button className="ghost" aria-expanded={showList} onClick={() => setShowList(!showList)}>
          {showList ? msg("Только выбранная находка") : msg("Показать список находок")}
        </button>
      </>}
      <ul className="dr-items" aria-live="polite">
        {group.members.map(item => <li key={item.id} hidden={hasGraph && !showList && selected.id !== item.id}>
          {group.size > 1 && <span className="dr-number">№{item.number}</span>}
          <span className={'badge ' + item.severity}>{severityLabel(item.severity)}</span>
          <div>
            <Link to={'/findings/' + item.id}>{item.title}</Link>
            <small>{item.areas.map(key => defensePlans[key].title).join(' · ')}
              {item.related.length > 0 && <> · {msg("Прямые связи с {0}", item.related.map(n => '№' + n).join(', '))}
                {item.related_count > item.related.length && ' +' + (item.related_count - item.related.length)}</>}
            </small>
          </div>
          <DefenseBrief member={item} project={project} active={active} group={group} basis={basisLabel(group)}/>
        </li>)}
      </ul>
      {expand && <button className="ghost" onClick={expand}>{msg("Открыть всю группу")}</button>}
      <Guidance group={group}/>
    </div>
  </article>;
}

export function DefenseReviewBody({review, focus, go, project}: {
  review: DefenseReview; focus?: Selection['focus']; go: Navigate; project: string;
}) {
  const {total, active, resolved, false_positive, kind, page, pages, counts, groups} = review;
  const tabs: [Kind, string][] = [
    ['confirmed', msg("Подтверждённые группы")], ['hypothesis', msg("Гипотезы")],
    ['shared', msg("Совместное исправление")], ['single', msg("Без связей")],
  ];
  return <div className="dr-body">
    <div className="dr-stats">
      <strong>{msg("В обзоре {0} из {1}", active, total)}</strong>
      <span>{msg("Устранено {0}", resolved)}</span>
      <span>{msg("Ложные срабатывания {0}", false_positive)}</span>
    </div>
    {!active ? <p>{msg("В проекте нет активных находок.")}</p> : <>
      <div className="dr-actions" role="group" aria-label={msg("Тип связи")}>
        {tabs.map(([key, label]) =>
          <button key={key} className="ghost" aria-pressed={key === kind}
            disabled={!counts[key] && key !== kind} onClick={() => go({kind: key, page: 1})}>
            {label} <span>{counts[key]}</span>
          </button>)}
      </div>
      <p className="muted">{{
        confirmed: msg("Показаны прямые связи внутри группы. Автор и обоснование доступны в карточке находки на вкладке «История и связи»."),
        hypothesis: msg("Каждая гипотеза показана отдельной парой. Одна находка может участвовать в нескольких парах и подтверждённых группах."),
        shared: msg("По последним наблюдениям эти находки можно проверить вместе. Совпадение файла или версии компонента не доказывает связь."),
        single: msg("Для этих находок пока нет связей или совпадений в одном снимке."),
      }[kind]}</p>
      <p className="muted">{msg("Последствия условны. Проверьте применимость мер к своей версии и назначьте срок пересмотра временной защиты.")}</p>
      {focus && <button className="ghost" onClick={() => go({kind, page: focus.from})}>{msg("К списку групп")}</button>}
      {groups.map((group, index) => <ReviewGroup key={group.id} group={group} initial={!index} project={project} active={active}
        expand={!focus && group.size > group.members.length
          ? () => go({kind, page: 1, focus: {id: group.id, from: page}}) : undefined}/>)}
      {!groups.length && <button className="ghost" onClick={() => go({page: 1})}>{msg("Вернуться к обзору")}</button>}
      {pages > 1 && <nav className="dr-actions" aria-label={focus ? msg("Находки группы") : msg("Страницы обзора")}>
        <button className="ghost" disabled={page <= 1} onClick={() => go({kind, page: page - 1, focus})}>{msg("Назад")}</button>
        <span>{msg("Страница {0} из {1}", page, pages)}</span>
        <button className="ghost" disabled={page >= pages} onClick={() => go({kind, page: page + 1, focus})}>{msg("Далее")}</button>
      </nav>}
    </>}
  </div>;
}

export function DefenseReviewPanel({projectId, project}: {projectId: string; project: string}) {
  const [open, setOpen] = useState(false);
  const [selection, go] = useState<Selection>({page: 1});
  const {kind, page, focus} = selection;
  const id = useId();
  const params = new URLSearchParams({page: String(page)});
  if (kind) params.set('kind', kind);
  if (focus) params.set('group', focus.id);
  const path = '/projects/' + projectId + '/defense-review?' + params;
  const review = useQuery({
    queryKey: ['findings', projectId, 'defense-review', path],
    queryFn: () => api<DefenseReview>(path),
    enabled: open,
    retry: false,
  });
  return <section className="dr-panel">
    <h2><button aria-expanded={open} aria-controls={id} onClick={() => setOpen(!open)}>
      <Icon name="shield" size={22}/>
      <span>{msg("Связи находок и меры защиты")}<small>{msg("Весь проект без учёта фильтров реестра")}</small></span>
      <Icon name="chevron"/>
    </button></h2>
    <div id={id} hidden={!open}>
      {open && (review.isError ? <div className="dr-actions" role="alert">
        {msg("Не удалось загрузить обзор.")}
        <button className="ghost" onClick={() => review.refetch()}>{msg("Повторить")}</button>
        {(kind || page > 1) && <button className="ghost" onClick={() => go({page: 1})}>{msg("Вернуться к обзору")}</button>}
      </div> : review.data ?
        <DefenseReviewBody key={path} project={project} review={review.data} focus={focus} go={go}/> :
        <p role="status">{msg("Загрузка…")}</p>)}
    </div>
  </section>;
}
