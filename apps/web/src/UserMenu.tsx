import {labelTable, msg} from './i18n';
import {Link} from 'react-router-dom';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {api,type Project} from './api';
import {Icon} from './Icons';
import {useHeaderMenu} from './useHeaderMenu';
import type {UserProfile} from '../../../packages/contracts/client';

export const roleNames:Record<string,string>=labelTable(() => ({asoc_administrator:msg("ASOC Administrator"),viewer:msg("Viewer"),developer:msg("Developer"),security_analyst:msg("Security Analyst"),maintainer:msg("Maintainer"),owner:msg("Owner"),security_approver:msg("Security Approver"),group_owner:msg("Group Owner"),member:msg("Участник")}));
export function useProfile(){return useQuery({queryKey:['me'],queryFn:()=>api<UserProfile>('/me'),refetchInterval:30000,refetchOnWindowFocus:true});}
export function Avatar({profile,large=false}:{profile:UserProfile;large?:boolean}){
 const name=profile.display_name||profile.username;
 return <span className={'user-avatar'+(large?' large':'')}>{profile.avatar_url?<img src={profile.avatar_url} alt={msg("Аватар {0}", name)}/>:<span aria-hidden="true">{name.slice(0,2).toUpperCase()}</span>}</span>;
}
export function UserMenu({project}:{project?:Project}){
 const query=useProfile();const cache=useQueryClient();const menu=useHeaderMenu();
 const logout=useMutation({mutationFn:()=>api<{logout_url?:string}>('/session/logout',{}),onSuccess:r=>{cache.clear();window.location.assign(r.logout_url??'/');}});
 if(query.isPending)return <span role="status">{msg("Профиль…")}</span>;
 if(!query.data)return <button className="ghost" onClick={()=>query.refetch()}>{msg("Повторить загрузку профиля")}</button>;
 const p=query.data;const roles=[...new Set(project?.sources.map(s=>s.role)??[])].map(r=>roleNames[r]??r);
 const organization=p.organizations.find(o=>o.id===project?.organization_id);
 const system=p.system_role==='administrator'?msg("ASOC Administrator"):msg("Пользователь системы");
 const org=organization?(organization.role==='owner'?msg("Owner организации"):msg("Участник организации")):!project&&p.organizations.some(o=>o.role==='owner')?msg("Owner организации"):'';
 return <details className="user-menu" {...menu}>
 <summary aria-label={msg("Меню пользователя")}><Avatar profile={p}/><span className="user-header-identity"><strong title={p.display_name||p.username}>{p.display_name||p.username}</strong><small title={[system,org].filter(Boolean).join(' · ')}>{system}{org&&' · '+org}</small><small title={roles.join(', ')}>{msg("Проект:")} {project?(roles.join(', ')||msg("Нет назначенных ролей")):msg("не выбран")}</small></span><Icon name="chevron" size={16}/></summary>
 <div className="user-menu-panel"><strong>{p.display_name||p.username}</strong><small>{p.email||msg("Контактный email не указан")}</small><Link to="/profile">{msg("Мой профиль")}</Link><Link to="/profile#access">{msg("Мои роли и доступ")}</Link>{p.system_role==='administrator'&&<Link to="/admin">{msg("Администрирование ASOC")}</Link>}<p className="muted">{system}{org&&' · '+org}</p>{project&&<><strong>{project.name}</strong><ul>{project.sources.map((s,i)=><li key={i}>{roleNames[s.role]??s.role} <small>{s.kind==='system'?msg("Системный доступ ко всем проектам"):s.kind==='group'?msg("Унаследовано из группы"):msg("Назначено в проекте")}</small></li>)}</ul></>}<button className="ghost" disabled={logout.isPending} onClick={()=>logout.mutate()}>{msg("Выйти")}</button>{logout.error&&<p role="alert" className="error">{logout.error.message}</p>}</div></details>;
}
