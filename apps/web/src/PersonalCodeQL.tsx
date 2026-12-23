import {labelTable, localeTag, msg} from './i18n';
import {Fragment} from 'react';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {ScanJournal} from './ScanJournal';
import {api} from './api';
import type {PersonalCodeQLHistory} from '../../../packages/contracts/client';

const labels:Record<string,string>=labelTable(() => ({queued:msg("В очереди"),running:msg("Выполняется"),failed:msg("Ошибка"),completed:msg("Завершён"),cancelled:msg("Отменён")}));

export function PersonalCodeQL({projectId,snapshotId,canReadLogs = false}:{projectId:string;snapshotId?:string|null;canReadLogs?:boolean}){
  const cache=useQueryClient();
  const path='/projects/'+projectId+'/codeql';
  const key=['personal-codeql',projectId,snapshotId??'all'];
  const history=useQuery({queryKey:key,queryFn:()=>api<PersonalCodeQLHistory>(path+(snapshotId?'?snapshot_id='+snapshotId:'')),
    refetchInterval:q=>q.state.data?.jobs.some(j=>['queued','running'].includes(j.status))?2000:false});
  const start=useMutation({mutationFn:()=>api(path,{snapshot_id:snapshotId}),onSuccess:()=>cache.invalidateQueries({queryKey:['personal-codeql',projectId]})});
  if(history.error)return <p role="alert">{history.error.message}</p>;
  if(history.data?.enabled===false)return <p className="muted">
    {msg("Личный CodeQL недоступен для вашей учётной записи в этом проекте. Участие CodeQL в общем запуске определяется отдельно.")}
  </p>;
  if(history.data?.enabled!==true)return null;
  const jobs=history.data.jobs.filter(j=>!snapshotId||j.snapshot_id===snapshotId);
  const busy=jobs.some(j=>j.snapshot_id===snapshotId&&['queued','running'].includes(j.status));
  return <section className="card"><h2>CodeQL · SAST</h2>
    <p className="muted">{msg("Личные проверки")} {snapshotId?msg("этого снимка"):msg("проекта")} {msg("учитываются отдельно от общего запуска.")}</p>
    <p>{msg("Security and Quality · Python, JavaScript/TypeScript, Java, C/C++, C#, Go, Ruby, Rust (Cargo) и GitHub Actions. Языки определяются по файлам снимка. Для Rust используются зависимости из снимка или vendoring; сетевой доступ отключён.")}</p>
    {snapshotId?<button disabled={busy||start.isPending} onClick={()=>start.mutate()}>{msg("Запустить CodeQL")}</button>
      :<p className="muted">{msg("Загрузите ZIP выше или откройте карточку запуска GitLab, чтобы выбрать снимок исходников.")}</p>}
    {start.error&&<p role="alert">{start.error.message}</p>}
    {jobs.some(j=>!!j.findings)&&<p><a href={'/projects/'+projectId+'/findings?scanner=codeql'}>{msg("Открыть находки CodeQL проекта")}</a></p>}
    {jobs.length>0&&<div className="table"><table><thead><tr><th>{msg("Снимок")}</th><th>{msg("Запрос")}</th><th>{msg("Состояние")}</th><th>{msg("Результат")}</th></tr></thead><tbody>{jobs.map(job=><Fragment key={job.id}>
    <tr>
      <td><code title={job.snapshot_id}>{job.snapshot_id.slice(0,8)}</code>{job.commit_sha&&<small title={job.commit_sha}>Git · {job.commit_sha.slice(0,8)}</small>}</td><td>{new Date(job.created_at).toLocaleString(localeTag)}</td>
      <td>{labels[job.status]??job.status}{job.diagnostic&&<small>{job.diagnostic}</small>}</td>
      <td>{job.status==='completed'?<>{job.findings} {msg("находок ·")} <a href={'/api/v1'+path+'/'+job.id+'/sarif'} download>{msg("Скачать SARIF")}</a></>:'—'}</td>
    </tr>
    {canReadLogs && <tr><td colSpan={4} className="journal-row">
      <ScanJournal endpoint={path+'/'+job.id+'/journal'} active={['queued','running'].includes(job.status)} compact/>
    </td></tr>}
    </Fragment>)}</tbody></table></div>}
  </section>;
}
