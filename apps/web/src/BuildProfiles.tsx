import {msg} from './i18n';
import {useState} from 'react';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {api} from './api';
export function BuildProfiles({projectId}:{projectId:string}) {
 const cache=useQueryClient();const [text,setText]=useState<string|null>(null);const [reason,setReason]=useState('');
 const endpoint='/projects/'+projectId+'/build-profile';
 const query=useQuery({queryKey:['build-profile',projectId],queryFn:()=>api<{revision:number;data:unknown;can_edit:boolean}>(endpoint)});
 const save=useMutation({mutationFn:()=>api(endpoint,{revision:query.data!.revision,data:JSON.parse(text??JSON.stringify(query.data!.data)),reason},'PUT'),onSuccess:()=>{setText(null);setReason('');return cache.invalidateQueries({queryKey:['build-profile',projectId]});}});
 return <section className="card"><details><summary>{msg("Сборочные профили · CodeQL / Sonar")}</summary><p className="muted">{msg("Профиль фиксируется при создании задания. Kotlin использует реальную компиляцию; Swift — macOS worker. Для Maven/Gradle, C/C++, .NET и нестандартных сборок задайте команду и рабочую папку. Образ должен содержать SDK и подготовленные зависимости; сетевой доступ сборки ограничен runner.")}</p><pre>{JSON.stringify({codeql:{commands:{java:{cwd:'.',argv:['sh','gradlew','--offline','classes']}}},sonar:{commands:{build:{cwd:'.',argv:['dotnet','build','--no-restore']}}}},null,2)}</pre>{query.data?.can_edit?<form onSubmit={e=>{e.preventDefault();save.mutate();}}><label>{msg("Профиль сборки JSON")}<textarea rows={12} value={text??JSON.stringify(query.data.data,null,2)} onChange={e=>setText(e.target.value)} spellCheck={false}/></label><label>{msg("Причина изменения")}<input value={reason} onChange={e=>setReason(e.target.value)} required minLength={3} maxLength={2000}/></label><button disabled={save.isPending}>{msg("Сохранить профиль")}</button></form>:<pre>{JSON.stringify(query.data?.data??{},null,2)}</pre>}{(query.error||save.error)&&<p role="alert" className="error">{(query.error||save.error)?.message}</p>}{save.isSuccess&&<p role="status">{msg("Профиль сохранён для следующих запусков.")}</p>}</details></section>;
}
