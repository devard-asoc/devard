import {localeTag, msg} from './i18n';
import {useState} from 'react';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {api} from './api';

type Grant={id:string;name:string;scanners:string[];expires_at:string;consumed_at:string|null;revoked_at:string|null};
type Issued={id:string;token:string;expires_at:string};
const scanners=['semgrep','gitleaks','syft','grype','trivy','osv','checkov','nuclei','zap','nikto','sonar','codeql'];
export function RunnerEnrollment({projectId,poolId,allowedScanners=scanners}:{projectId:string;poolId?:string;allowedScanners?:string[]}) {
 const cache=useQueryClient();const base='/projects/'+projectId+'/runner-enrollments';
 const [name,setName]=useState('');const [selected,setSelected]=useState(allowedScanners.filter(s=>poolId?true:['semgrep','gitleaks'].includes(s)));
 const dynamic=selected.filter(s=>['zap','nikto','nuclei'].includes(s)).length;
 const mixed=dynamic>0 && dynamic<selected.length;
 const [issued,setIssued]=useState<Issued|null>(null);const [visible,setVisible]=useState(false);
 const [copyState,setCopyState]=useState('');
 const grants=useQuery({queryKey:['runner-enrollments',projectId],queryFn:()=>api<{results:Grant[]}>(base),refetchInterval:15000});
 const refresh=()=>cache.invalidateQueries({queryKey:['runner-enrollments',projectId]});
 const create=useMutation({mutationFn:()=>api<Issued>(base,{name,scanners:selected,...(poolId?{pool_id:poolId}:{})}),onSuccess:v=>{setIssued(v);setVisible(false);setCopyState('');void refresh();}});
 const cancel=useMutation({mutationFn:(id:string)=>api(base+'/'+id+'/revoke',{}),onSuccess:(_,id)=>{if(issued?.id===id)setIssued(null);void refresh();}});
 return <details><summary>{msg("Подключить runner по одноразовому токену")}</summary>
 <p>{msg("Задайте имя и разрешённые сканеры. Токен действует 15 минут и используется один раз.")} {poolId?msg("Исполнитель получит доступ к заданиям в области выбранного пула."):msg("Допуск DAST согласует независимый Security Approver. За статические проверки отвечает Maintainer или Owner. До допуска исходники и секреты недоступны.")}</p>
 <form onSubmit={e=>{e.preventDefault();create.mutate();}}><label>{msg("Имя исполнителя")}<input required maxLength={100} value={name} onChange={e=>setName(e.target.value)}/></label>
 <fieldset><legend>{msg("Разрешённые сканеры")}</legend>{allowedScanners.map(s=><label key={s}><input type="checkbox" checked={selected.includes(s)} onChange={e=>setSelected(v=>e.target.checked?[...v,s]:v.filter(x=>x!==s))}/>{s}</label>)}</fieldset>
 {selected.includes('codeql')&&<p className="notice">{msg("CodeQL выполняет специализированная служба. После регистрации запустите её с параметром")} <code>--identity-file</code>{msg(", указав сохранённый файл. Она учитывает допуск к проекту, паузу и лимит заданий. Bundle и toolchains должны быть установлены на этой машине.")}</p>}
 {mixed&&<p role="alert" className="notice">{msg("Для DAST требуется отдельная регистрация. Выберите инструменты одного типа.")}</p>}
 <button disabled={mixed||!name.trim()||!selected.length||create.isPending}>{msg("Создать токен подключения")}</button></form>
 {(create.error||cancel.error||grants.error)&&<p role="alert" className="error">{(create.error||cancel.error||grants.error)!.message}</p>}
 {issued&&<div className="notice"><strong>{msg("Сохраните токен: повторно получить его нельзя.")}</strong><p>{msg("Действует до")} {new Date(issued.expires_at).toLocaleString(localeTag)}{msg(". На подготовленном исполнителе выполните команду и введите токен в скрытом запросе:")}</p>
 <pre><code>python -m services.runner.register --api {window.location.origin}</code></pre>
 <label>{msg("Одноразовый токен")}<input readOnly autoComplete="off" type={visible?'text':'password'} value={issued.token}/></label>
 <button onClick={()=>setVisible(v=>!v)}>{visible?msg("Скрыть"):msg("Показать")}</button>{' '}
 <button onClick={()=>{void navigator.clipboard.writeText(issued.token).then(()=>setCopyState("Скопировано"),()=>setCopyState("Не удалось скопировать. Выделите токен вручную."));}}>{msg("Скопировать")}</button>{' '}
 <button onClick={()=>setIssued(null)}>{msg("Закрыть")}</button><p role="status">{msg(copyState)}</p></div>}
 {grants.data?.results.map(g=><p key={g.id}><strong>{g.name}</strong> · {g.consumed_at?msg("Подключён"):g.revoked_at?msg("Токен отозван"):new Date(g.expires_at).getTime()<=Date.now()?msg("Токен истёк"):msg("Ожидает подключения")} {!g.consumed_at&&!g.revoked_at&&new Date(g.expires_at).getTime()>Date.now()&&<button className="ghost" disabled={cancel.isPending} onClick={()=>cancel.mutate(g.id)}>{msg("Отозвать токен")}</button>}</p>)}
 <p className="muted">{msg("Отзыв токена подключения не отключает уже зарегистрированный runner. Для этого используйте «Отозвать runner» в таблице исполнителей.")}</p>
 </details>;
}
