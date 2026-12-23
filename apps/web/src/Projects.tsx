import {labelTable, localeTag, msg} from './i18n';
import {useEffect,useRef,useState} from 'react';
import {Link,Navigate,useSearchParams} from 'react-router-dom';
import {useQuery} from '@tanstack/react-query';
import type {Portfolio,PortfolioProject,ProjectFolders} from '../../../packages/contracts/client';
import {api,statuses,terminal} from './api';
import {ProjectCreator} from './ProjectAdmin';
import {ProjectSeverityBadges} from './ProjectSeverities';
import {RepositoryLanguages} from './RepositoryLanguages';
import {OrganizationStaticScans} from './OrganizationStaticScans';
import {
  FolderDialog, FolderGrid, FolderTrail, folderParams, parentPath, projectCount, projectLabel,
  type FolderAction, type FolderOrg,
} from './ProjectFolders';
import './project-folders.css';
import {ProjectPagination,projectPageParams} from './ProjectPagination';
import {Icon} from './Icons';
import {duration,timestamp} from './RunPage';
const gateLabels:Record<string,string>=labelTable(() => ({pass:msg("PASSED"),fail:msg("FAILED"),not_evaluated:msg("NOT EVALUATED"),pending:msg("PENDING"),error:msg("ERROR"),expired:msg("EXPIRED")}));
export function Projects(){
 const [params,setParams]=useSearchParams();const [search,setSearch]=useState(params.get('q')??'');
 const query=params.get('q')??'';useEffect(()=>setSearch(query),[query]);
 const portfolioParams=new URLSearchParams(params);
 portfolioParams.delete('scan_org');
 const encoded=portfolioParams.toString();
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
 const orgs=useQuery({queryKey:['organizations'],queryFn:()=>api<{results:FolderOrg[]}>('/organizations'),refetchInterval:60000});
 const owners=orgs.data?.results.filter(o=>o.can_create_project)??[];
 const folders=directory.data?.results??[];
 const current=folders.find(f=>f.organization_id===org&&f.path===path);
 const children=folders.filter(f=>parentPath(f.path)===path&&(!path||f.organization_id===org))
   .sort((a,b)=>b.project_count-a.project_count||a.path.localeCompare(b.path,localeTag,{numeric:true}));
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
   {path&&<nav aria-label={msg("Путь к папке")} className="folder-trail"><FolderTrail organization={org} path={path}/></nav>}
   <div className="portfolio-heading">
     <div>
       <div className="eyebrow">{path ? current?.organization : msg("APPLICATION SECURITY / PORTFOLIO")}</div>
       <h1 ref={heading} tabIndex={-1}>{path?path.split('/').at(-1):msg("Все проекты")}</h1>
       <p className="muted">{path
         ? current?.gitlab?msg("Группировка по сохранённому пути GitLab"):msg("Папка проектов Devard")
         : flat?msg("Все доступные проекты без группировки"):msg("Папки GitLab и проекты, объединённые вручную")}</p>
     </div>
     <div className="folder-actions">
       {canManage&&<>
         <button className="ghost" onClick={()=>setAction('create')}><Icon name="folder" size={16}/>{msg("Создать папку")}</button>
         <button className="secondary" onClick={()=>setAction('move')}>{msg("Переместить проекты")}</button>
       </>}
       <ProjectCreator key={org+'/'+path} folder={canManage?current:undefined}/>
     </div>
   </div>
   {!path&&orgs.isSuccess&&<OrganizationStaticScans organizations={orgs.data.results}/>}
   {action&&canManage&&<FolderDialog action={action} current={current} folders={folders} owners={owners}
     close={()=>setAction(null)} done={(organization,next,notice)=>{
       setAction(null);setParams(folderParams(organization,next));setMessage(notice);
     }}/>}
   {message&&<div className="folder-success success" role="status">{message}
     <button className="ghost" aria-label={msg("Скрыть сообщение")} onClick={()=>setMessage('')}>×</button></div>}
   <div className="portfolio-tools">
     <div className="portfolio-gate-filter folder-tabs" role="group" aria-label={msg("Вид проектов")}>
       <button className={!flat?'selected':''} aria-pressed={!flat} onClick={()=>switchView(false)}>{msg("Папки")}</button>
       <button className={flat?'selected':''} aria-pressed={flat} onClick={()=>switchView(true)}>{msg("Список")}</button>
     </div>
     <form onSubmit={e=>{e.preventDefault();change('q',search);}}>
       <label className="sr-only" htmlFor="project-search">{msg("Поиск проектов")}</label>
       <input type="search" id="project-search" value={search} onChange={e=>setSearch(e.target.value)}
         placeholder={path?msg("Поиск в папке и подпапках…"):msg("Название, путь, ID, стек или команда…")} maxLength={200}/>
       <button className="ghost">{msg("Найти")}</button>
     </form>
     <div className="portfolio-gate-filter" role="group" aria-label={msg("Фильтр Security Gate")}>
       {[['',msg("Все")],['fail',msg("Failed")],['pass',msg("Passed")]].map(([value,label])=>
         <button type="button" className={(params.get('gate')??'')===value?'selected':''}
           aria-pressed={(params.get('gate')??'')===value} key={value} onClick={()=>change('gate',value)}>{label}</button>)}
     </div>
     {filtered&&<button type="button" className="ghost" onClick={resetFilters}>{msg("Сбросить фильтры")}</button>}
     <span className="portfolio-count">
       {filtered?msg("По фильтрам"):msg("Всего")} · <strong>{!data||count===undefined||(showFolders&&!directory.isSuccess)?'…':projectCount(count)}</strong>
     </span>
   </div>
   {directory.error&&!flat&&<p className="error" role="alert">{msg("Не удалось получить папки.")} {directory.error.message} <button className="ghost" onClick={()=>switchView(true)}>{msg("Открыть список")}</button></p>}
   {list.error&&<p role="alert" className="error">{list.error.message}</p>}
   {list.isPending||(directory.isPending&&showFolders)?<p>{msg("Загрузка проектов…")}</p>:<>
     {hasFolders&&<FolderGrid folders={children} multipleOrgs={new Set(children.map(f=>f.organization_id)).size>1}/>}
     {showFolders&&data&&data.total>0&&<h2 className="folder-project-title">
       {path?msg("Проекты в этой папке"):msg("Вне папок")} <span>{data.total}</span>
     </h2>}
     <ProjectPagination page={page} pages={pages} position="top"/>
     {!noProjects&&data&&<>
      <div className="portfolio-columns" aria-hidden="true">
         <span>{msg("Проект и метаданные")}</span><span>{msg("Security gate")}</span><span>{msg("Активные находки")}</span>
         <span>{msg("Последний / активный запуск")}</span><span/>
       </div>
       <div className="portfolio-rows">
         {data.results.map(row=><ProjectRow key={row.project.id} row={row} inFolder={showFolders}/>)}
       </div>
     </>}
     {noProjects&&!hasFolders&&(!showFolders||directory.isSuccess)&&<div className="empty folder-empty">
       <Icon name="folder" size={30}/>
       <p>{filtered?msg("По этим фильтрам проектов нет"):path&&directory.isSuccess&&!current?msg("Папка недоступна или больше не существует."):path?msg("В этой папке пока нет проектов."):msg("Нет доступных проектов.")}</p>
       {filtered?<button className="ghost" onClick={resetFilters}>{msg("Сбросить фильтры")}</button>:
         canManage&&current?<><button onClick={()=>setAction('move')}>{msg("Добавить проекты")}</button>
           {current.manual&&<button className="ghost" onClick={()=>setAction('delete')}>{msg("Удалить пустую папку")}</button>}</>:
           path&&<Link to="/">{msg("Ко всем проектам")}</Link>}
     </div>}
     <ProjectPagination page={page} pages={pages} position="bottom"/>
   </>}
   <p className="muted footnote portfolio-footer">{msg("Gate относится к последнему созданному запуску. Новый проект не получает PASSED до анализа и оценки политики.")}</p>
   <nav className="workspace-actions"><Link to="/groups">{msg("Группы и доступ →")}</Link></nav>
 </main>;
}

function ProjectRow({row, inFolder}: {row: PortfolioProject; inFolder: boolean}) {
  const {project: p, scan, has_active_run: active} = row;
  const run = scan?.run;
  const source = run?.source.kind === 'gitlab' ? 'GitLab · ' + run.source.ref
    : run?.source.kind === 'zip' ? 'ZIP' : p.gitlab_path ? 'GitLab' : msg("Источник не указан");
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
          {row.owners.length > 0 && ' · ' + msg('Owner') + ': ' + row.owners.join(', ')}
        </small>
      </div>
    </div>
    <div className="portfolio-gate">
      <span className="mobile-caption">{msg("Security gate")}</span>
      <span className={'badge gate-badge ' + row.gate_status}>{gateLabels[row.gate_status]}</span>
    </div>
    <ProjectSeverityBadges counts={row.severity_counts}/>
    <div className="portfolio-scan">
      {run && scan ? <>
        <span className={'scan-status ' + (active ? 'is-live' : '')}>
          <Icon name={active ? 'activity' : 'clock'} size={13}/>{statuses[run.status] ?? run.status}
        </span>
        {active ? <>
          <progress aria-label={(msg("Завершённые задания") + " ") + p.name} value={scan.jobs_finished} max={Math.max(1, scan.jobs_total)}/>
          <small>{scan.jobs_finished} / {scan.jobs_total} {msg("заданий завершено")}</small>
        </> : <>
          <small>{timestamp(run.finished_at ?? run.created_at)}</small><small>{duration(run)}</small>
        </>}
        {active && terminal(run.status) && <small>{msg("Ожидание обновления")}</small>}
      </> : <>
        <span className="scan-status"><Icon name="clock" size={13}/> {msg("Ещё не сканировался")}</span>
        <small>{msg("Нет истории запусков")}</small>
      </>}
    </div>
    <span className="portfolio-open"><span>{msg("Открыть")}</span><Icon name="arrow" size={15}/></span>
  </Link>;
}
