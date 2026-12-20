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
 return <details><summary>Подключить runner по одноразовому токену</summary>
 <p>Задайте имя и разрешённые сканеры. Токен действует 15 минут и используется один раз. {poolId?'Исполнитель получит доступ к заданиям в области выбранного пула.':'Допуск DAST согласует независимый Security Approver. За статические проверки отвечает Maintainer или Owner. До допуска исходники и секреты недоступны.'}</p>
 <form onSubmit={e=>{e.preventDefault();create.mutate();}}><label>Имя исполнителя<input required maxLength={100} value={name} onChange={e=>setName(e.target.value)}/></label>
 <fieldset><legend>Разрешённые сканеры</legend>{allowedScanners.map(s=><label key={s}><input type="checkbox" checked={selected.includes(s)} onChange={e=>setSelected(v=>e.target.checked?[...v,s]:v.filter(x=>x!==s))}/>{s}</label>)}</fieldset>
 {selected.includes('codeql')&&<p className="notice">CodeQL выполняет специализированная служба. После регистрации запустите её с параметром <code>--identity-file</code>, указав сохранённый файл. Она учитывает допуск к проекту, паузу и лимит заданий. Bundle и toolchains должны быть установлены на этой машине.</p>}
 {mixed&&<p role="alert" className="notice">Для DAST требуется отдельная регистрация. Выберите инструменты одного типа.</p>}
 <button disabled={mixed||!name.trim()||!selected.length||create.isPending}>Создать токен подключения</button></form>
 {(create.error||cancel.error||grants.error)&&<p role="alert" className="error">{(create.error||cancel.error||grants.error)!.message}</p>}
 {issued&&<div className="notice"><strong>Сохраните токен: повторно получить его нельзя.</strong><p>Действует до {new Date(issued.expires_at).toLocaleString('ru-RU')}. На подготовленном исполнителе выполните команду и введите токен в скрытом запросе:</p>
 <pre><code>python -m services.runner.register --api {window.location.origin}</code></pre>
 <label>Одноразовый токен<input readOnly autoComplete="off" type={visible?'text':'password'} value={issued.token}/></label>
 <button onClick={()=>setVisible(v=>!v)}>{visible?'Скрыть':'Показать'}</button>{' '}
 <button onClick={()=>{void navigator.clipboard.writeText(issued.token).then(()=>setCopyState('Скопировано'),()=>setCopyState('Не удалось скопировать. Выделите токен вручную.'));}}>Скопировать</button>{' '}
 <button onClick={()=>setIssued(null)}>Закрыть</button><p role="status">{copyState}</p></div>}
 {grants.data?.results.map(g=><p key={g.id}><strong>{g.name}</strong> · {g.consumed_at?'Подключён':g.revoked_at?'Токен отозван':new Date(g.expires_at).getTime()<=Date.now()?'Токен истёк':'Ожидает подключения'} {!g.consumed_at&&!g.revoked_at&&new Date(g.expires_at).getTime()>Date.now()&&<button className="ghost" disabled={cancel.isPending} onClick={()=>cancel.mutate(g.id)}>Отозвать токен</button>}</p>)}
 <p className="muted">Отзыв токена подключения не отключает уже зарегистрированный runner. Для этого используйте «Отозвать runner» в таблице исполнителей.</p>
 </details>;
}
