import {msg} from './i18n';
import {useState} from 'react';
import {Link} from 'react-router-dom';
import {useQuery} from '@tanstack/react-query';
import {api} from './api';
import {ProjectMembers} from './ProjectAdmin';
import {FindingPolicyEditor} from './FindingPolicyEditor';

type Organization={id:string;name:string};
type Group={id:string;name:string;parent_id:string|null;can_create_project:boolean};
function ErrorBox({error}:{error:unknown}){return error?<p className="error" role="alert">{error instanceof Error?error.message:msg("Не удалось загрузить данные")}</p>:null;}
function groupPath(group:Group,groups:Group[]){
 const parts=[group.name];const seen=new Set([group.id]);let parent=group.parent_id;
 while(parent&&!seen.has(parent)){
  seen.add(parent);const found=groups.find(g=>g.id===parent);if(!found)break;
  parts.unshift(found.name);parent=found.parent_id;
 }
 return parts.join(' / ');
}
export function GroupsPage(){
 const [organization,setOrganization]=useState('');
 const orgs=useQuery({queryKey:['organizations'],queryFn:()=>api<{results:Organization[]}>('/organizations')});
 const selected=orgs.data?.results.find(org=>org.id===organization)??orgs.data?.results[0];
 return <main><Link to="/">{msg("← Проекты")}</Link><h1>{msg("Группы и доступ")}</h1><p className="muted">{msg("Роли группы действуют в её проектах и дочерних группах. Право управлять группой само по себе не даёт доступа к исходному коду.")}</p><ErrorBox error={orgs.error}/>{orgs.isPending?<p>{msg("Загрузка…")}</p>:selected?<><label>{msg("Организация")}<select value={selected.id} onChange={e=>setOrganization(e.target.value)}>{orgs.data?.results.map(org=><option key={org.id} value={org.id}>{org.name}</option>)}</select></label><FindingPolicyEditor organizationId={selected.id}/><OrganizationGroups key={selected.id} organizationId={selected.id}/></>:<p className="empty">{msg("Нет доступных организаций.")}</p>}</main>;
}
function OrganizationGroups({organizationId}:{organizationId:string}){
 const [selection,setSelection]=useState('');
 const groups=useQuery({queryKey:['groups',organizationId],queryFn:()=>api<{results:Group[]}>(`/organizations/${organizationId}/groups`)});
 const list=groups.data?.results??[];const selected=list.find(group=>group.id===selection)??list[0];
 return <><ErrorBox error={groups.error}/>{groups.isPending?<p>{msg("Загрузка групп…")}</p>:selected?<><label>{msg("Группа")}<select value={selected.id} onChange={e=>setSelection(e.target.value)}>{list.map(group=><option key={group.id} value={group.id}>{groupPath(group,list)}</option>)}</select></label><p className="muted">{msg("Выбрана группа:")} {groupPath(selected,list)}</p>{selected.can_create_project?<ProjectMembers key={selected.id} groupId={selected.id} project={{id:selected.id,permissions:['membership:owner']}}/>:<p className="notice">{msg("Управление участниками доступно владельцу организации или владельцу этой группы и её родительских групп.")}</p>}</>:<p className="empty">{msg("В этой организации нет доступных групп. Создание групп доступно владельцам namespace в форме создания проекта.")}</p>}</>;
}
