import {useEffect,useRef,useState} from 'react';
import {Link,Navigate,useSearchParams} from 'react-router-dom';
import {useQuery} from '@tanstack/react-query';
import type {Portfolio,PortfolioProject,ProjectFolders} from '../../../packages/contracts/client';
import {api,statuses,terminal} from './api';
import {ProjectCreator} from './ProjectAdmin';
import {RepositoryLanguages} from './RepositoryLanguages';
import {
  FolderDialog, FolderGrid, FolderTrail, folderParams, parentPath, projectCount, projectLabel,
  type FolderAction, type FolderOrg,
} from './ProjectFolders';
import './project-folders.css';
import {ProjectPagination,projectPageParams} from './ProjectPagination';
import {Icon} from './Icons';
import {duration,timestamp} from './RunPage';
const gateLabels:Record<string,string>={pass:'PASSED',fail:'FAILED',not_evaluated:'NOT EVALUATED',pending:'PENDING',error:'ERROR',expired:'EXPIRED'};
export function Projects(){
 const [params,setParams]=useSearchParams();const [search,setSearch]=useState(params.get('q')??'');
 const query=params.get('q')??'';useEffect(()=>setSearch(query),[query]);
 const encoded=params.toString();
 const [action,setAction]=useState<FolderAction|null>(null);
 const [message,setMessage]=useState('');
 useEffect(()=>{
   if (!message) return;
   const timer=window.setTimeout(()=>setMessage(''),6000);
   return ()=>window.clearTimeout(timer);
 },[message]);
 const flat=params.get('view')==='list';
 const path=flat?'':params.get('folder')??'';
 const org=params.get('organization_id')??'';
 const filtered=!!(query.trim()||params.get('gate'));
 const directory=useQuery({queryKey:['project-folders'],queryFn:()=>api<ProjectFolders>('/project-folders'),refetchInterval:15000});
 const orgs=useQuery({queryKey:['organizations'],queryFn:()=>api<{results:FolderOrg[]}>('/organizations')});
 const owners=orgs.data?.results.filter(o=>o.can_create_project)??[];
 const folders=directory.data?.results??[];
 const current=folders.find(f=>f.organization_id===org&&f.path===path);
 const children=folders.filter(f=>parentPath(f.path)===path&&(!path||f.organization_id===org))
   .sort((a,b)=>b.project_count-a.project_count||a.path.localeCompare(b.path,'ru',{numeric:true}));
 const canManage=directory.isSuccess && (!path ? owners.length>0 : !!current&&owners.some(o=>o.id===org));
 const showFolders=!flat&&!filtered;
 const request=new URLSearchParams(encoded);
 request.delete('view');
 if(flat){request.delete('folder');request.delete('organization_id');}
 else request.set('folder',path);
 const page=Number(params.get('page')??1);
 const heading=useRef<HTMLHeadingElement>(null);
 const previousPage=useRef(encoded);
 useEffect(()=>{
   if (previousPage.current===encoded) return;
   previousPage.current=encoded;
   heading.current?.focus({preventScroll:true});
   window.scrollTo({top:0});
   setAction(null);
 },[encoded]);
 const list=useQuery({queryKey:['portfolio',encoded],queryFn:()=>api<Portfolio>('/projects/portfolio?'+request),refetchInterval:5000});
 // The portfolio returns a full slice whenever another page follows.
 const data=list.data;
 const pages=data?.results.length
   ? (data.next_page===null ? page : Math.ceil(data.total/data.results.length))
   : 0;
 if (page>1 && data?.results.length===0 && !list.isFetching && !list.error) {
   return <Navigate replace to={{search:projectPageParams(params,1).toString()}}/>;
 }
 function change(name:string,value:string){const next=projectPageParams(params,1);value?next.set(name,value):next.delete(name);setParams(next);}
 function switchView(listView:boolean){
   const next=projectPageParams(params,1);
   next.delete('folder');next.delete('organization_id');
   if(listView)next.set('view','list');else next.delete('view');
   setParams(next);
 }
 function resetFilters(){
   const next=projectPageParams(params,1);
   next.delete('gate');next.delete('q');setSearch('');setParams(next);
 }
 const noProjects=!!data&&!data.results.length;
 const hasFolders=showFolders&&children.length>0;
 const count=showFolders?children.reduce((total,f)=>total+f.project_count,0)+(data?.total??0):data?.total;
 return <main className="portfolio-page">
   {path&&<nav aria-label="Путь к папке" className="folder-trail"><FolderTrail organization={org} path={path}/></nav>}
   <div className="portfolio-heading">
     <div>
       <div className="eyebrow">{path ? current?.organization : 'APPLICATION SECURITY / PORTFOLIO'}</div>
       <h1 ref={heading} tabIndex={-1}>{path?path.split('/').at(-1):'Все проекты'}</h1>
       <p className="muted">{path
         ? current?.gitlab?'Группировка по сохранённому пути GitLab':'Папка проектов Devard'
         : flat?'Все доступные проекты без группировки':'Папки GitLab и проекты, объединённые вручную'}</p>
     </div>
     <div className="folder-actions">
       {canManage&&<>
         <button className="ghost" onClick={()=>setAction('create')}><Icon name="folder" size={16}/>Создать папку</button>
         <button className="secondary" onClick={()=>setAction('move')}>Переместить проекты</button>
       </>}
       <ProjectCreator key={org+'/'+path} folder={canManage?current:undefined}/>
     </div>
   </div>
   {action&&canManage&&<FolderDialog action={action} current={current} folders={folders} owners={owners}
     close={()=>setAction(null)} done={(organization,next,notice)=>{
       setAction(null);setParams(folderParams(organization,next));setMessage(notice);
     }}/>}
   {message&&<div className="folder-success success" role="status">{message}
     <button className="ghost" aria-label="Скрыть сообщение" onClick={()=>setMessage('')}>×</button></div>}
   <div className="portfolio-tools">
     <div className="portfolio-gate-filter folder-tabs" role="group" aria-label="Вид проектов">
       <button className={!flat?'selected':''} aria-pressed={!flat} onClick={()=>switchView(false)}>Папки</button>
       <button className={flat?'selected':''} aria-pressed={flat} onClick={()=>switchView(true)}>Список</button>
     </div>
     <form onSubmit={e=>{e.preventDefault();change('q',search);}}>
       <label className="sr-only" htmlFor="project-search">Поиск проектов</label>
       <input type="search" id="project-search" value={search} onChange={e=>setSearch(e.target.value)}
         placeholder={path?'Поиск в папке и подпапках…':'Название, путь, ID, стек или команда…'} maxLength={200}/>
       <button className="ghost">Найти</button>
     </form>
     <div className="portfolio-gate-filter" role="group" aria-label="Фильтр Security Gate">
       {[['','Все'],['fail','Failed'],['pass','Passed']].map(([value,label])=>
         <button type="button" className={(params.get('gate')??'')===value?'selected':''}
           aria-pressed={(params.get('gate')??'')===value} key={value} onClick={()=>change('gate',value)}>{label}</button>)}
     </div>
     {filtered&&<button type="button" className="ghost" onClick={resetFilters}>Сбросить фильтры</button>}
     <span className="portfolio-count">
       {filtered?'По фильтрам':'Всего'} · <strong>{!data||count===undefined||(showFolders&&!directory.isSuccess)?'…':projectCount(count)}</strong>
     </span>
   </div>
   {directory.error&&!flat&&<p className="error" role="alert">Не удалось получить папки. {directory.error.message} <button className="ghost" onClick={()=>switchView(true)}>Открыть список</button></p>}
   {list.error&&<p role="alert" className="error">{list.error.message}</p>}
   {list.isPending||(directory.isPending&&showFolders)?<p>Загрузка проектов…</p>:<>
     {hasFolders&&<FolderGrid folders={children} multipleOrgs={new Set(children.map(f=>f.organization_id)).size>1}/>}
     {showFolders&&data&&data.total>0&&<h2 className="folder-project-title">
       {path?'Проекты в этой папке':'Вне папок'} <span>{data.total}</span>
     </h2>}
     <ProjectPagination page={page} pages={pages} position="top"/>
     {!noProjects&&data&&<>
      <div className="portfolio-columns" aria-hidden="true">
         <span>Проект и метаданные</span><span>Security gate</span><span>Активные находки</span>
         <span>Последний / активный запуск</span><span/>
       </div>
       <div className="portfolio-rows">
         {data.results.map(row=><ProjectRow key={row.project.id} row={row} inFolder={showFolders}/>)}
       </div>
     </>}
     {noProjects&&!hasFolders&&(!showFolders||directory.isSuccess)&&<div className="empty folder-empty">
       <Icon name="folder" size={30}/>
       <p>{filtered?'По этим фильтрам проектов нет':path&&directory.isSuccess&&!current?'Папка недоступна или больше не существует.':path?'В этой папке пока нет проектов.':'Нет доступных проектов.'}</p>
       {filtered?<button className="ghost" onClick={resetFilters}>Сбросить фильтры</button>:
         canManage&&current?<><button onClick={()=>setAction('move')}>Добавить проекты</button>
           {current.manual&&<button className="ghost" onClick={()=>setAction('delete')}>Удалить пустую папку</button>}</>:
           path&&<Link to="/">Ко всем проектам</Link>}
     </div>}
     <ProjectPagination page={page} pages={pages} position="bottom"/>
   </>}
   <p className="muted footnote portfolio-footer">Gate относится к последнему созданному запуску. Новый проект не получает PASSED до анализа и оценки политики.</p>
   <nav className="workspace-actions"><Link to="/groups">Группы и доступ →</Link></nav>
 </main>;
}

function ProjectRow({row, inFolder}: {row: PortfolioProject; inFolder: boolean}) {
  const {project: p, scan, has_active_run: active} = row;
  const run = scan?.run;
  const source = run?.source.kind === 'gitlab' ? 'GitLab · ' + run.source.ref
    : run?.source.kind === 'zip' ? 'ZIP' : p.gitlab_path ? 'GitLab' : 'Источник не указан';
  return <Link className="portfolio-row" to={'/projects/' + p.id} data-testid={'project-' + p.id}>
    <div className="portfolio-project">
      <span className="portfolio-icon"><Icon name="code" size={22}/></span>
      <div className="portfolio-project-info">
        <h2 title={p.name}>{inFolder ? projectLabel(p) : p.name}</h2>
        {!inFolder && p.folder_path && <small className="row-path">{p.folder_path}</small>}
        {inFolder && p.gitlab_path && (p.folder_override || p.name !== p.gitlab_path) &&
          <small className="row-path">GitLab · {p.gitlab_path}</small>}
        <code className="project-id">{p.id}</code>
        <div className="project-meta">
          <span className="meta-chip">{source}</span>
          {p.technology_stack && <span className="meta-chip stack">{p.technology_stack}</span>}
        </div>
        <RepositoryLanguages project={p} compact/>
        <small>{p.team_name || row.namespace || row.organization}
          {row.owners.length > 0 && ' · Owner: ' + row.owners.join(', ')}
        </small>
      </div>
    </div>
    <div className="portfolio-gate">
      <span className="mobile-caption">Security gate</span>
      <span className={'badge gate-badge ' + row.gate_status}>{gateLabels[row.gate_status]}</span>
    </div>
    <div className="portfolio-severities">
      <span className="mobile-caption">Активные находки</span>
      <div>{[['critical','C'], ['high','H'], ['medium','M'], ['low','L']].map(([severity, label]) => {
        const count = row.severity_counts[severity] ?? 0;
        return <span key={severity} className={'badge ' + severity + (count === 0 ? ' zero-count' : '')}
          title={severity}>{label}: {count}</span>;
      })}</div>
    </div>
    <div className="portfolio-scan">
      {run && scan ? <>
        <span className={'scan-status ' + (active ? 'is-live' : '')}>
          <Icon name={active ? 'activity' : 'clock'} size={13}/>{statuses[run.status] ?? run.status}
        </span>
        {active ? <>
          <progress aria-label={'Завершённые задания ' + p.name} value={scan.jobs_finished} max={Math.max(1, scan.jobs_total)}/>
          <small>{scan.jobs_finished} / {scan.jobs_total} заданий завершено</small>
        </> : <>
          <small>{timestamp(run.finished_at ?? run.created_at)}</small><small>{duration(run)}</small>
        </>}
        {active && terminal(run.status) && <small>Ожидание обновления</small>}
      </> : <>
        <span className="scan-status"><Icon name="clock" size={13}/> Ещё не сканировался</span>
        <small>Нет истории запусков</small>
      </>}
    </div>
    <span className="portfolio-open"><span>Открыть</span><Icon name="arrow" size={15}/></span>
  </Link>;
}
