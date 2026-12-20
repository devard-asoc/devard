import {useQuery} from '@tanstack/react-query';
import {Link} from 'react-router-dom';
import {api} from './api';
export type Pool={id:string;name:string;description:string;network_zone:string;scope:string;group_id:string|null;project_ids:string[];template_ids:string[];scanners:string[];paused:boolean;runner_count:number;online_count:number;free_slots:number};
export function PoolStatus({pool}:{pool:Pool}){return <span>{pool.paused?'Приостановлен':pool.online_count===0?'Ожидает подключения исполнителя':pool.free_slots===0?'Все исполнители заняты':`Доступно слотов: ${pool.free_slots}`}</span>;}
const admissionLabels: Record<string,string> = {
 unbound: 'Машина не подключена', pending: 'Ожидает решения',
 approved: 'Допущен', rejected: 'Допуск отклонён',
};
export function RunnerPools(){
 const query=useQuery({queryKey:['admin-runners'],queryFn:()=>api<{runners:{id:string;project_id:string;name:string;admission:string;revoked_at:string|null;scanners:string[]}[];projects:{id:string;name:string}[]}>('/admin/runner-pools'),refetchInterval:10000});
 return <section className="card"><h2>Исполнители проектов</h2><p>Каждый исполнитель закреплён за одним проектом. Откройте проект для подключения машины, решения о допуске или отзыва доступа.</p>{query.error&&<p role="alert">{query.error.message}</p>}{query.data?.projects.map(p=><article className="workflow-step" key={p.id}><h3><Link to={`/projects/${p.id}/runners`}>{p.name}</Link></h3><Link to={`/projects/${p.id}/infrastructure`}>Инфраструктурные профили</Link>{query.data.runners.filter(r=>r.project_id===p.id).map(r=><p key={r.id}>{r.name} · {r.revoked_at?'Отозван':admissionLabels[r.admission]??r.admission} · {r.scanners.join(', ')}</p>)}</article>)}</section>;
}
