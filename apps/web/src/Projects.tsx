import {useEffect,useRef,useState} from 'react';
import {Link,Navigate,useSearchParams} from 'react-router-dom';
import {useQuery} from '@tanstack/react-query';
import type {Portfolio} from '../../../packages/contracts/client';
import {api,statuses,terminal} from './api';
import {ProjectCreator} from './ProjectAdmin';
import {ProjectPagination,projectPageParams} from './ProjectPagination';
import {Icon} from './Icons';
import {duration,timestamp} from './RunPage';
const gateLabels:Record<string,string>={pass:'PASSED',fail:'FAILED',not_evaluated:'NOT EVALUATED',pending:'PENDING',error:'ERROR',expired:'EXPIRED'};
export function Projects(){
 const [params,setParams]=useSearchParams();const [search,setSearch]=useState(params.get('q')??'');
 const query=params.get('q')??'';useEffect(()=>setSearch(query),[query]);
 const encoded=params.toString();
 const page=Number(params.get('page')??1);
 const heading=useRef<HTMLHeadingElement>(null);
 const previousPage=useRef(page);
 useEffect(()=>{
   if (previousPage.current===page) return;
   previousPage.current=page;
   heading.current?.focus({preventScroll:true});
   window.scrollTo({top:0});
 },[page]);
 const list=useQuery({queryKey:['portfolio',encoded],queryFn:()=>api<Portfolio>('/projects/portfolio'+(encoded?'?'+encoded:'')),refetchInterval:5000});
 // The portfolio returns a full slice whenever another page follows.
 const data=list.data;
 const pages=data?.results.length
   ? (data.next_page===null ? page : Math.ceil(data.total/data.results.length))
   : 0;
 if (page>1 && data?.results.length===0 && !list.isFetching && !list.error) {
   return <Navigate replace to={{search:projectPageParams(params,1).toString()}}/>;
 }
 function change(name:string,value:string){const next=projectPageParams(params,1);value?next.set(name,value):next.delete(name);setParams(next);}
 return <main className="portfolio-page"><div className="portfolio-heading"><div><div className="eyebrow">APPLICATION SECURITY / PORTFOLIO</div><h1 ref={heading} tabIndex={-1}>Все проекты</h1><p className="muted">Риски, gate и состояние анализа — в одном списке</p></div><div><ProjectCreator/></div></div><div className="portfolio-tools"><form onSubmit={e=>{e.preventDefault();change('q',search);}}><label className="sr-only" htmlFor="project-search">Поиск проектов</label><input id="project-search" value={search} onChange={e=>setSearch(e.target.value)} placeholder="Название, ID, стек или команда…" maxLength={200}/><button className="ghost">Найти</button></form><div className="portfolio-gate-filter" aria-label="Фильтр Security Gate">{[['','Все'],['fail','Failed'],['pass','Passed']].map(([value,label])=><button type="button" className={(params.get('gate')??'')===value?'selected':''} aria-pressed={(params.get('gate')??'')===value} key={value} onClick={()=>change('gate',value)}>{label}</button>)}</div><span className="portfolio-count">Доступно по фильтрам: <strong>{list.data?.total??'…'}</strong></span></div>{list.error&&<p role="alert" className="error">{list.error.message}</p>}{list.isPending?<p>Загрузка проектов…</p>:<>
 <ProjectPagination page={page} pages={pages} position="top"/>
 <div className="portfolio-columns" aria-hidden="true"><span>Проект и метаданные</span><span>Security gate</span><span>Активные находки</span><span>Последний / активный запуск</span><span/></div><div className="portfolio-rows">{list.data?.results.map(row=>{
 const p=row.project;const scan=row.scan;const r=scan?.run;
 return <Link className="portfolio-row" key={p.id} to={'/projects/'+p.id} data-testid={'project-'+p.id}><div className="portfolio-project"><span className="portfolio-icon"><Icon name="folder" size={22}/></span><div><h2>{p.name}</h2><code className="project-id">{p.id}</code><div className="project-meta"><span className="meta-chip">{r?.source.kind==='gitlab'?'GitLab · '+r.source.ref:'ZIP · ветка не задана'}</span><span className="meta-chip stack">{p.technology_stack||'Стек не указан'}</span></div><small>{p.team_name||row.namespace||row.organization}{row.owners.length>0&&' · Owner: '+row.owners.join(', ')}</small></div></div><div className="portfolio-gate"><span className="mobile-caption">Security gate</span><span className={'badge gate-badge '+row.gate_status}>{gateLabels[row.gate_status]}</span></div><div className="portfolio-severities"><span className="mobile-caption">Активные находки</span><div>{[['critical','C'],['high','H'],['medium','M'],['low','L']].map(([s,label])=><span key={s} className={'badge '+s+((row.severity_counts[s]??0)===0?' zero-count':'')} title={s}>{label}: {row.severity_counts[s]??0}</span>)}</div></div><div className="portfolio-scan">{r&&scan?<><span className={'scan-status '+(row.has_active_run?'is-live':'')}><Icon name={row.has_active_run?'activity':'clock'} size={13}/>{statuses[r.status]??r.status}</span>{row.has_active_run?<><progress aria-label={'Завершённые задания '+p.name} value={scan.jobs_finished} max={Math.max(1,scan.jobs_total)}/><small>{scan.jobs_finished} / {scan.jobs_total} заданий завершено</small></>:<><small>{timestamp(r.finished_at??r.created_at)}</small><small>{duration(r)}</small></>}{row.has_active_run&&terminal(r.status)&&<small>Ожидание обновления</small>}</>:<><span className="scan-status"><Icon name="clock" size={13}/> Ещё не сканировался</span><small>Запустите первую проверку ZIP</small></>}</div><span className="portfolio-open"><span>Открыть</span><Icon name="arrow" size={15}/></span></Link>;
 })}{list.data?.results.length===0&&<div className="empty"><Icon name="folder" size={30}/><p>По этим фильтрам проектов нет</p><button className="ghost" onClick={()=>{setSearch('');setParams({});}}>Сбросить фильтры</button></div>}</div>
 <ProjectPagination page={page} pages={pages} position="bottom"/>
 </>}<p className="muted footnote portfolio-footer">Gate относится к последнему созданному запуску. Новый проект не получает PASSED до анализа и оценки политики.</p><nav className="workspace-actions"><Link to="/groups">Группы и доступ →</Link></nav></main>;
}
