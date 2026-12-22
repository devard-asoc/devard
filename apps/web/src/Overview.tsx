import {Link} from 'react-router-dom';
import {useMutation,useQueryClient} from '@tanstack/react-query';
import type {Overview as OverviewData,Project} from '../../../packages/contracts/client';
import {api,statuses,terminal} from './api';
import {timestamp,duration} from './RunPage';
import {Icon} from './Icons';
import {RunSeveritySummary} from './RunResults';
import {RepositoryLanguages} from './RepositoryLanguages';
const colors=['#818cf8','#fbbf24','#2dd4bf'];
const gates:Record<string,string>={pass:'PASSED',fail:'FAILED',error:'ERROR',pending:'PENDING',expired:'EXPIRED'};
export function Pipeline({data,project}:{data:OverviewData;project:Project}){
 const cache=useQueryClient();const cancel=useMutation({mutationFn:(id:string)=>api('/scan-runs/'+id+'/cancel',{}),onSuccess:()=>Promise.all([cache.invalidateQueries({queryKey:['overview',project.id]}),cache.invalidateQueries({queryKey:['activity']})])});
 return <section className="card pipeline">
   <div className="section-title">
     <div>
       <h2><Icon name="activity" size={18}/> Состояние сканирований</h2>
       <p className="muted">Последние 10 запусков · прогресс по завершённым заданиям</p>
     </div>
     <Link to={'/projects/'+project.id+'/scanning'}>Настроить сканирование →</Link>
   </div>
   {cancel.error && <p role="alert" className="error">{cancel.error.message}</p>}
   {!data.runs.length ? <p className="empty">Сканирований ещё нет. Начните с загрузки ZIP.</p> :
     <div className="table"><table>
       <thead><tr><th>Запуск / источник</th><th>Статус и прогресс</th><th>Время</th><th>Находки запуска</th><th>Действие</th></tr></thead>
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
               <progress aria-label={'Завершённые задания '+r.id.slice(0,8)} value={jobs_finished} max={Math.max(1,jobs_total)}/>
               <small>{jobs_finished} / {jobs_total} заданий</small>
             </div>}
           </td>
           <td><small>{timestamp(r.finished_at??r.created_at)}</small><small>{duration(r)}</small></td>
           <td><RunSeveritySummary {...row}/></td>
           <td>{!terminal(r.status) && project.permissions.includes('scan:run:static')
             ? <button className="ghost danger" disabled={cancel.isPending} onClick={()=>cancel.mutate(r.id)}>Отменить</button>
             : <Link to={'/scan-runs/'+r.id}>Отчёт →</Link>}</td>
         </tr>;
       })}</tbody>
     </table></div>}
 </section>;
}
export function Overview({data,project}:{data:OverviewData;project:Project}){
 const gate=data.latest_gate;const recent=data.runs[0]?.run;
 const total=data.categories.reduce((a,c)=>a+c.count,0);let offset=0;
 const segments=data.categories.map((c,i)=>{const start=offset;offset+=total?c.count/total*100:0;return `${colors[i]} ${start}% ${offset}%`;}).join(',');
 const max=Math.max(1,...data.trend.flatMap(d=>[d.new,d.resolved]));
 return <><div className={'gate-banner gate-'+(gate?.status??'unknown')}><div className="gate-emblem"><Icon name="shield" size={30}/></div><div className="gate-copy"><div className="eyebrow">PROJECT SECURITY PULSE</div><h1>{project.name} <span className={'badge gate-badge '+(gate?.status??'')}>{gate?gates[gate.status]:'NOT EVALUATED'}</span></h1><p>{gate?`Gate последнего запуска · ${gate.policy_version}`:recent?'Для последнего запуска gate ещё не вычислен.':'Запустите первый анализ, чтобы оценить безопасность проекта.'}</p><div className="overview-project-meta">{project.technology_stack&&<span>{project.technology_stack}</span>}{project.team_name&&<span>{project.team_name}</span>}</div><small>{recent?`${recent.source.kind==='gitlab'?'GitLab '+recent.source.ref+' · '+recent.source.commit_sha?.slice(0,8):'ZIP snapshot '+recent.snapshot_id.slice(0,8)} · ${timestamp(recent.created_at)}`:'SAST / SCA / Secrets · исходники остаются локально'}</small></div><div className="banner-actions"><a className="button secondary" href="#merge-control">Контроль слияний</a>{recent&&<Link className="button secondary" to={'/scan-runs/'+recent.id}>Открыть запуск</Link>}<Link className="button" to={'/projects/'+project.id+'/scanning'}><Icon name="play" size={15}/> Новое сканирование</Link></div></div>
 <RepositoryLanguages project={project}/>
 <div className="pulse-heading"><p><strong>{data.active_findings}</strong> активных из {data.total_findings} находок</p><p className="muted"><span className="trend-new">+{data.weekly.new} обнаружено</span> · <span className="trend-resolved">{data.weekly.resolved} закрыто вручную</span> за 7 дней</p></div>
 <div className="kpi-grid">{['critical','high','medium','low'].map(s=><Link className={'card kpi kpi-'+s} key={s} to={'/projects/'+project.id+'/findings?active_only=true&severity='+s}><div><span>{s.toUpperCase()}</span><Icon name="arrow" size={17}/></div><strong>{data.severity_counts[s]??0}</strong><small>Активные находки</small><div className="kpi-track"><i style={{width:(data.active_findings?((data.severity_counts[s]??0)/data.active_findings*100):0)+'%'}}/></div></Link>)}</div>
 <div className="analytics-grid"><section className="card trend-card"><div className="section-title"><div><h2>Динамика уязвимостей</h2><p className="muted">30 дней · UTC · новые находки и ручные закрытия</p></div><span className="period-label">30D</span></div><div className="chart-legend"><span><i className="new-dot"/> Обнаружено</span><span><i className="resolved-dot"/> Закрыто вручную</span></div><svg viewBox="0 0 620 200" role="img" aria-label="Динамика новых находок и ручных закрытий за 30 дней" className="trend-chart">{[0,1,2,3].map(i=><g key={i}><line x1="26" x2="616" y1={20+i*45} y2={20+i*45} stroke="#253044" strokeDasharray="3 4"/><text x="0" y={24+i*45} fill="#8d9ab2" fontSize="10">{Math.round(max*(3-i)/3)}</text></g>)}{data.trend.map((d,i)=><g key={d.date}><title>{d.date}: новых {d.new}, закрыто вручную {d.resolved}</title><rect x={30+i*19.4} y={155-d.new/max*135} width="6" height={d.new/max*135} fill="#fb7185" rx="2"/><rect x={37+i*19.4} y={155-d.resolved/max*135} width="6" height={d.resolved/max*135} fill="#34d399" rx="2"/>{i%7===0&&<text x={30+i*19.4} y="183" fill="#8d9ab2" fontSize="10">{d.date.slice(8)+'.'+d.date.slice(5,7)}</text>}</g>)}</svg><details><summary>Данные графика</summary><div className="table"><table><thead><tr><th>Дата UTC</th><th>Новые</th><th>Закрыто вручную</th></tr></thead><tbody>{data.trend.map(d=><tr key={d.date}><td>{d.date}</td><td>{d.new}</td><td>{d.resolved}</td></tr>)}</tbody></table></div></details></section>
 <section className="card categories"><h2>Категории активных находок</h2><p className="muted">По источнику анализа</p><div className="donut" style={{background:total?`conic-gradient(${segments})`:'#253044'}} role="img" aria-label={'Распределение: '+data.categories.map(c=>c.name+' '+c.count).join(', ')}><div><strong>{data.active_findings}</strong><small>активных</small></div></div><ul className="category-legend">{data.categories.map((c,i)=><li key={c.name}><i style={{background:colors[i]}}/><span>{c.name}</span><strong>{c.count}</strong></li>)}</ul><p className="muted footnote">Распределение по фактическому источнику находки; без оценки достижимости.</p></section></div><Pipeline data={data} project={project}/><p className="muted footnote">Ручное закрытие — решение аналитика. Оно не подтверждает исправление при повторном анализе ZIP и не исключает находку из gate.</p></>;
}
