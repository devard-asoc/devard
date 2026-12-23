import {msg} from './i18n';
import {useState} from 'react';
import {useMutation,useQuery} from '@tanstack/react-query';
import {api} from './api';
export function FindingIntroduction({id,snapshot,path,line}:{id:string;snapshot:string;path:string;line:number}) {
 const [enabled,setEnabled]=useState(false);const [key]=useState(crypto.randomUUID());
 const endpoint='/findings/'+id+'/introduction?'+new URLSearchParams({snapshot_id:snapshot,path,line:String(line)});
 const proof=useQuery({queryKey:['introduction',id,snapshot,path,line],enabled,queryFn:()=>api<{status:string;candidate_sha:string;parent_shas:string[];introduction_confirmed:boolean;runs:string[];reason:string;scanner?:string}>(endpoint),refetchInterval:enabled?15000:false});
 const start=useMutation({mutationFn:()=>api<{imports:{id:string;sha:string;status:string;run_id:string|null}[]}>(endpoint,{},'POST',{'Idempotency-Key':key})});
 return <details onToggle={e=>{if(e.currentTarget.open)setEnabled(true);}}><summary>{msg("Проверить коммит появления дефекта")}</summary><p className="muted">{msg("Коммит изменения строки и каждый его непосредственный родитель анализируются одинаковым профилем. Подтверждение относится к результату этого сканера.")}</p>{proof.data&&<><p>{proof.data.introduction_confirmed?msg("Подтверждено сканером: отсутствует в родителях, найдено в этом коммите."):proof.data.reason==='rule_already_present_in_parent'?msg("Правило уже срабатывало в родительском коммите. Этот кандидат не подтверждён."):msg("Нужны завершённые сопоставимые сканирования.")}</p><code>{proof.data.candidate_sha}</code><ul>{proof.data.runs.map(run=><li key={run}><a href={'/scan-runs/'+run}>{msg("Результат проверки")} {run.slice(0,8)}</a></li>)}</ul>{!proof.data.introduction_confirmed&&<button onClick={()=>start.mutate()} disabled={start.isPending}>{msg("Проверить ревизии (")}{proof.data.parent_shas.length+1})</button>}</>}{start.data&&<p role="status">{msg("Исторические проверки поставлены в общую очередь. Обновление доказательства выполняется автоматически.")}</p>}{(proof.error||start.error)&&<p className="error" role="alert">{(proof.error||start.error)?.message}</p>}</details>;
}
