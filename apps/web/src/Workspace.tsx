import {msg} from './i18n';
import {FolderTrail,projectLabel} from './ProjectFolders';
import {useParams} from 'react-router-dom';
import {useQuery} from '@tanstack/react-query';
import type {Overview as OverviewData} from '../../../packages/contracts/client';
import {api,type Project} from './api';
import {Overview,Pipeline} from './Overview';
import {Scanning} from './Scanning';
import {Environments,EnvironmentInfrastructure} from './Environments';
import {Findings} from './Findings';
import {useRunEvents} from './useRunEvents';
import {IssueTrackerSetup} from './IssueTrackerPanel';
import {Runners} from './Runners';
import {MergeControl} from './MergeControl';
import {ProjectMembers} from './ProjectAdmin';
export function Workspace(){const {id,tab='home'}=useParams();return <WorkspaceContent key={id+':'+tab} id={id!} tab={tab}/>;}
function WorkspaceContent({id,tab}:{id:string;tab:string}){
 const project=useQuery({queryKey:['project',id],queryFn:()=>api<Project>('/projects/'+id)});
 const overview=useQuery({queryKey:['overview',id],queryFn:()=>api<OverviewData>(`/projects/${id}/overview`),refetchInterval:5000,enabled:['home','scanning'].includes(tab)});
 useRunEvents(id,overview.data?.runs.map(item=>item.run));
 if(project.error)return <main><p role="alert" className="error">{project.error.message}</p></main>;
 if(!project.data)return <main>{msg("Загрузка проекта…")}</main>;
 const p=project.data;
 return <main className="project-workspace"><div className="breadcrumbs"><FolderTrail organization={p.organization_id} path={p.folder_path??''}/><span>/</span><span>{projectLabel(p)}</span><span>/</span><span>{tab==='infrastructure'?msg("Инфраструктура"):tab==='runners'?msg("Исполнители"):tab==='environments'?msg("Окружения"):tab==='scanning'?msg("Scanning"):tab==='findings'?msg("Findings"):msg("Home")}</span></div>{tab==='infrastructure'?<EnvironmentInfrastructure project={p}/>:tab==='runners'?<Runners project={p}/>:tab==='environments'?<Environments project={p}/>:tab==='findings'?<Findings projectId={id} projectName={projectLabel(p)}/>:tab==='scanning'?<><Scanning key={p.id} project={p}/>{overview.data&&<Pipeline data={overview.data} project={p}/>}</>:tab==='home'?<>{overview.isPending&&<p>{msg("Загрузка сводки…")}</p>}{overview.error&&<p role="alert" className="error">{overview.error.message}</p>}{overview.data&&<Overview data={overview.data} project={p}/>}<MergeControl project={p}/><IssueTrackerSetup project={p}/><section className="project-access">{p.permissions.includes('membership:manage')&&<ProjectMembers project={p}/>}</section></>:<h1>{msg("Раздел не найден")}</h1>}</main>;
}
