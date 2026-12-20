import {useState} from 'react';
import {useMutation, useQuery, useQueryClient} from '@tanstack/react-query';
import type {Project} from '../../../packages/contracts/client';
import {api} from './api';
import {RunnerEnrollment} from './RunnerEnrollment';

type Runner = {
  id:string; name:string; scanners:string[]; created_by:string;
  last_seen_at:string|null; revoked_at:string|null; usable:boolean;
  admission:'unbound'|'pending'|'approved'|'rejected'; admitted_by:string|null;
  admission_reason:string; paused:boolean; active_jobs:number;
  can_decide:boolean; requires_security_approval:boolean;
};
type Settings = {results:Runner[]; can_manage:boolean; can_register:boolean};

export function Runners({project}:{project:Project}) {
  const base = `/projects/${project.id}/runners`;
  const query = useQuery({
    queryKey:['runners',project.id],
    queryFn:()=>api<Settings>(base),
    refetchInterval:5000,
  });
  return <section className="card runner-registry">
    <h2>Исполнители проекта</h2>
    <p className="muted">Регистрация закрепляет исполнителя за этим проектом. Для работы нужны подключённая машина и действующий допуск.</p>
    {query.error && <p className="error" role="alert">{query.error.message}</p>}
    {query.isPending ? <p>Загрузка исполнителей…</p> : query.data && (
      query.data.results.length
        ? query.data.results.map(r=><RunnerCard key={r.id} runner={r} base={base} canManage={query.data.can_manage}/>)
        : <p className="notice">В проекте нет зарегистрированных исполнителей.</p>
    )}
    {query.data?.can_register && <RunnerEnrollment key={project.id} projectId={project.id}/>}
  </section>;
}

function RunnerCard({runner:r,base,canManage}:{runner:Runner;base:string;canManage:boolean}) {
  const cache=useQueryClient();
  const [reason,setReason]=useState('');
  const action=useMutation({
    mutationFn:(a:string)=>api(`${base}/${r.id}/${a==='revoke'?'revoke':'admission'}`,a==='revoke'?{}:{action:a,reason}),
    onSuccess:()=>cache.invalidateQueries({queryKey:['runners']}),
  });
  const online=!!r.last_seen_at && Date.now()-new Date(r.last_seen_at).getTime()<120000;
  const unbound=r.admission==='unbound';
  const pending=r.admission==='pending';
  const state=r.revoked_at?'Отозван'
    :unbound?'Машина не подключена'
    :pending?(r.requires_security_approval?'Ожидает решения Security Approver':'Ожидает допуска')
    :r.admission==='rejected'?'Допуск отклонён'
    :!r.usable?'Требует проверки полномочий'
    :r.paused?'На паузе':r.active_jobs?'Выполняет задания':online?'Готов':'Нет связи';
  return <article className="workflow-step">
    <div className="section-title"><h3>{r.name}</h3><strong>{state}</strong></div>
    <p>{r.scanners.join(' · ')}</p>
    {unbound
      ? <p className="muted">Запись создана вместе с проектом. Доступ к заданиям и данным закрыт.</p>
      : <p className="muted">Подключил {r.created_by} · {r.last_seen_at?'Последний контакт '+new Date(r.last_seen_at).toLocaleString('ru-RU'):'Контактов ещё не было'}</p>}
    {!r.revoked_at && (unbound || pending) && <p>{r.requires_security_approval
      ? 'DAST требует независимого решения Security Approver. Каждая цель согласуется отдельно.'
      : 'Допуск подключённой машины проверяет Maintainer или Owner.'}</p>}
    {r.admitted_by && <p>{pending?'Предыдущее решение':'Решение'} · {r.admitted_by} · {r.admission_reason}</p>}
    {pending && r.can_decide && !r.revoked_at && <>
      <p>Проверьте владельца машины, установленное ПО и сетевой доступ.</p>
      <label>Основание решения<textarea minLength={3} maxLength={2000} value={reason} onChange={e=>setReason(e.target.value)}/></label>
      <button disabled={action.isPending||reason.trim().length<3} onClick={()=>action.mutate('approve')}>Допустить к заданиям</button>{' '}
      <button className="secondary" disabled={action.isPending||reason.trim().length<3} onClick={()=>action.mutate('reject')}>Отклонить подключение</button>
    </>}
    {canManage && !r.revoked_at && !unbound && r.admission!=='rejected' && <>
      <p className="muted">После отзыва для повторного подключения понадобится новый токен.</p>
      <button className="ghost danger" disabled={action.isPending} onClick={()=>action.mutate('revoke')}>Отозвать исполнителя</button>
    </>}
    {action.error && <p className="error" role="alert">{action.error.message}</p>}
  </article>;
}
