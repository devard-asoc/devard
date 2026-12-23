import {labelTable, msg} from './i18n';
import {useState} from 'react';
import {useMutation,useQuery} from '@tanstack/react-query';
import {Link} from 'react-router-dom';
import {api,type Run} from './api';
import type {ScanCapabilities} from '../../../packages/contracts/client';

const names:Record<string,string>=labelTable(() => ({osv:msg("OSV-Scanner · зависимости девяти экосистем"),checkov:msg("Checkov · политики инфраструктуры и CI")}));

export function SourceCheckActions({run}:{run:Run}){
  const [key,setKey]=useState(crypto.randomUUID());
  const [selected,setSelected]=useState<string[]|null>(null);
  const capabilities=useQuery({queryKey:['capabilities',run.project_id],queryFn:()=>api<ScanCapabilities>(`/projects/${run.project_id}/scan-capabilities`)});
  const enabled=capabilities.data?.static_scanners.filter(s=>names[s.scanner]&&s.ready).map(s=>s.scanner)??[];
  const chosen=enabled.filter(s=>selected===null||selected.includes(s));
  const start=useMutation({mutationFn:()=>api<Run>(`/projects/${run.project_id}/scan-runs`,{snapshot_id:run.snapshot_id,selected_scanners:chosen},'POST',{'Idempotency-Key':key})});
  if(!enabled.length)return null;
  return <section className="card"><h2>{msg("Дополнительный анализ коммита")}</h2>
    <p className="muted">{msg("Исходники берутся из этого GitLab snapshot. Результат сохраняется в отдельном предварительном запуске.")}</p>
    {enabled.map(s=><label key={s}><input type="checkbox" disabled={start.isPending} checked={chosen.includes(s)} onChange={e=>{
      setSelected(e.target.checked?[...chosen,s]:chosen.filter(item=>item!==s));
      setKey(crypto.randomUUID());start.reset();
    }}/>{names[s]}</label>)}
    {start.data?<Link to={'/scan-runs/'+start.data.id}>{msg("Открыть дополнительный запуск →")}</Link>:<button disabled={!chosen.length||start.isPending} onClick={()=>start.mutate()}>{msg("Запустить выбранные проверки")}</button>}
    {start.error&&<p role="alert" className="error">{start.error.message}</p>}
  </section>;
}
