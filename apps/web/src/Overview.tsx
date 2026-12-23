import {labelTable, localeTag, msg} from './i18n';
import {Link} from 'react-router-dom';
import {useMutation,useQueryClient} from '@tanstack/react-query';
import type {Overview as OverviewData,Project} from '../../../packages/contracts/client';
import {api,statuses,terminal} from './api';
import {timestamp,duration} from './RunPage';
import {Icon} from './Icons';
import {RunSeveritySummary} from './RunResults';
import {ProjectSeverityCards} from './ProjectSeverities';
import {CodeSecurity} from './CodeSecurity';
import {RepositoryLanguages} from './RepositoryLanguages';
const colors=['#818cf8','#fbbf24','#2dd4bf','#fb8da6'];
const gates:Record<string,string>=labelTable(() => ({pass:msg("PASSED"),fail:msg("FAILED"),error:msg("ERROR"),pending:msg("PENDING"),expired:msg("EXPIRED")}));
export function Pipeline({data,project}:{data:OverviewData;project:Project}){
 const cache=useQueryClient();const cancel=useMutation({mutationFn:(id:string)=>api('/scan-runs/'+id+'/cancel',{}),onSuccess:()=>Promise.all([cache.invalidateQueries({queryKey:['overview',project.id]}),cache.invalidateQueries({queryKey:['activity']})])});
 return <section className="card pipeline">
   <div className="section-title">
     <div>
       <h2><Icon name="activity" size={18}/> {msg("Состояние сканирований")}</h2>
       <p className="muted">{msg("Последние 10 запусков · прогресс по завершённым заданиям")}</p>
     </div>
     <Link to={'/projects/'+project.id+'/scanning'}>{msg("Настроить сканирование →")}</Link>
   </div>
   {cancel.error && <p role="alert" className="error">{cancel.error.message}</p>}
   {!data.runs.length ? <p className="empty">{msg("Сканирований ещё нет. Начните с загрузки ZIP.")}</p> :
     <div className="table"><table>
       <thead><tr><th>{msg("Запуск / источник")}</th><th>{msg("Статус и прогресс")}</th><th>{msg("Время")}</th><th>{msg("Находки запуска")}</th><th>{msg("Действие")}</th></tr></thead>
       <tbody>{data.runs.map(row => {
         const {run: r, jobs_finished, jobs_total} = row;
         return <tr key={r.id} data-testid={'run-'+r.id}>
           <td>
             <Link to={'/scan-runs/'+r.id}><code>{r.id.slice(0,8)}</code></Link>
             <small>{r.source.kind==='gitlab'?'GitLab · '+r.source.ref+' · '+r.source.commit_sha?.slice(0,8):'ZIP · '+r.snapshot_id.slice(0,8)}</small>
           </td>
           <td>
             <span className={'badge '+r.status}>{statuses[r.status]??r.status}</span>
             {!terminal(r.status) && <div className="job-progress">
               <progress aria-label={(msg("Завершённые задания") + " ")+r.id.slice(0,8)} value={jobs_finished} max={Math.max(1,jobs_total)}/>
               <small>{jobs_finished} / {jobs_total} {msg("заданий")}</small>
             </div>}
           </td>
           <td><small>{timestamp(r.finished_at??r.created_at)}</small><small>{duration(r)}</small></td>
           <td><RunSeveritySummary {...row}/></td>
           <td>{!terminal(r.status) && project.permissions.includes('scan:run:static')
             ? <button className="ghost danger" disabled={cancel.isPending} onClick={()=>cancel.mutate(r.id)}>{msg("Отменить")}</button>
             : <Link to={'/scan-runs/'+r.id}>{msg("Отчёт →")}</Link>}</td>
         </tr>;
       })}</tbody>
     </table></div>}
 </section>;
}
export function Overview({data,project}:{data:OverviewData;project:Project}){
 const axisDate = new Intl.DateTimeFormat(localeTag, {month: '2-digit', day: '2-digit', timeZone: 'UTC'});
 const gate=data.latest_gate;const recent=data.runs[0]?.run;
 const total=data.categories.reduce((a,c)=>a+c.count,0);let offset=0;
 const segments=data.categories.map((c,i)=>{const start=offset;offset+=total?c.count/total*100:0;return `${colors[i]} ${start}% ${offset}%`;}).join(',');
 const max=Math.max(1,...data.trend.flatMap(d=>[d.new,d.resolved]));
 return <><div className={'gate-banner gate-'+(gate?.status??'unknown')}><div className="gate-emblem"><Icon name="shield" size={30}/></div><div className="gate-copy"><div className="eyebrow">{msg("PROJECT SECURITY PULSE")}</div><h1>{project.name} <span className={'badge gate-badge '+(gate?.status??'')}>{gate?gates[gate.status]:msg("NOT EVALUATED")}</span></h1><p>{gate?msg("Gate последнего запуска · {0}", gate.policy_version):recent?msg("Для последнего запуска gate ещё не вычислен."):msg("Запустите первый анализ, чтобы оценить безопасность проекта.")}</p><div className="overview-project-meta">{project.technology_stack&&<span>{project.technology_stack}</span>}{project.team_name&&<span>{project.team_name}</span>}</div><small>{recent?`${recent.source.kind==='gitlab'?'GitLab '+recent.source.ref+' · '+recent.source.commit_sha?.slice(0,8):(msg("ZIP snapshot") + " ")+recent.snapshot_id.slice(0,8)} · ${timestamp(recent.created_at)}`:msg("SAST / SCA / Secrets · исходники остаются локально")}</small></div><div className="banner-actions"><a className="button secondary" href="#merge-control">{msg("Контроль слияний")}</a>{recent&&<Link className="button secondary" to={'/scan-runs/'+recent.id}>{msg("Открыть запуск")}</Link>}<Link className="button" to={'/projects/'+project.id+'/scanning'}><Icon name="play" size={15}/> {msg("Новое сканирование")}</Link></div></div>
 <RepositoryLanguages project={project}/>
 <CodeSecurity projectId={project.id} rows={data.sast_summary} runId={recent?.id}/>
 <div className="pulse-heading"><p><strong>{data.active_findings}</strong> {msg("активных из")} {data.total_findings} {msg("находок")}</p><p className="muted"><span className="trend-new">+{data.weekly.new} {msg("обнаружено")}</span> · <span className="trend-resolved">{data.weekly.resolved} {msg("закрыто вручную")}</span> {msg("за 7 дней")}</p></div>
 <ProjectSeverityCards projectId={project.id} counts={data.severity_counts} active={data.active_findings}/>
 <div className="analytics-grid"><section className="card trend-card"><div className="section-title"><div><h2>{msg("Динамика уязвимостей")}</h2><p className="muted">{msg("30 дней · UTC · новые находки и ручные закрытия")}</p></div><span className="period-label">{msg("30D")}</span></div><div className="chart-legend"><span><i className="new-dot"/> {msg("Обнаружено")}</span><span><i className="resolved-dot"/> {msg("Закрыто вручную")}</span></div><svg viewBox="0 0 620 200" role="img" aria-label={msg("Динамика новых находок и ручных закрытий за 30 дней")} className="trend-chart">{[0,1,2,3].map(i=><g key={i}><line x1="26" x2="616" y1={20+i*45} y2={20+i*45} stroke="#253044" strokeDasharray="3 4"/><text x="0" y={24+i*45} fill="#8d9ab2" fontSize="10">{Math.round(max*(3-i)/3)}</text></g>)}{data.trend.map((d,i)=><g key={d.date}><title>{d.date}{msg(": новых")} {d.new}{msg(", закрыто вручную")} {d.resolved}</title><rect x={30+i*19.4} y={155-d.new/max*135} width="6" height={d.new/max*135} fill="#fb7185" rx="2"/><rect x={37+i*19.4} y={155-d.resolved/max*135} width="6" height={d.resolved/max*135} fill="#34d399" rx="2"/>{i%7===0&&<text x={30+i*19.4} y="183" fill="#8d9ab2" fontSize="10">{axisDate.format(new Date(d.date))}</text>}</g>)}</svg><details><summary>{msg("Данные графика")}</summary><div className="table"><table><thead><tr><th>{msg("Дата UTC")}</th><th>{msg("Новые")}</th><th>{msg("Закрыто вручную")}</th></tr></thead><tbody>{data.trend.map(d=><tr key={d.date}><td>{d.date}</td><td>{d.new}</td><td>{d.resolved}</td></tr>)}</tbody></table></div></details></section>
 <section className="card categories"><h2>{msg("Категории активных находок")}</h2><p className="muted">{msg("По источнику анализа")}</p><div className="donut" style={{background:total?`conic-gradient(${segments})`:'#253044'}} role="img" aria-label={(msg("Распределение:") + " ")+data.categories.map(c=>c.name+' '+c.count).join(', ')}><div><strong>{data.active_findings}</strong><small>{msg("активных")}</small></div></div><ul className="category-legend">{data.categories.map((c,i)=><li key={c.name}><i style={{background:colors[i]}}/><span>{c.name}</span><strong>{c.count}</strong></li>)}</ul><p className="muted footnote">{msg("Распределение по фактическому источнику находки; без оценки достижимости.")}</p></section></div><Pipeline data={data} project={project}/><p className="muted footnote">{msg("Ручное закрытие — решение аналитика. Оно не подтверждает исправление при повторном анализе ZIP и не исключает находку из gate.")}</p></>;
}
