import {PersonalCodeQL} from './PersonalCodeQL';
import {useState} from 'react';
import {Link,useParams} from 'react-router-dom';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {api,statuses,coverageLabels,terminal,type Run,type Project,type JobList,type Finding} from './api';
import {SonarSummaryPanel} from './SonarSummaryPanel';
import {SourceCheckActions} from './SourceCheckActions';
import {GatePanel} from './GatePanel';
import {SBOMPanel} from './SBOMPanel';
import {useRunEvents} from './useRunEvents';
import {ScannerActivity} from './ScannerActivity';
import {RunApplicability,RunCoverage,RunFailures} from './RunCoverage';

export function timestamp(value:string|null){return value?new Date(value).toLocaleString('ru-RU'):'—';}
export function duration(run:Run){
 if(!run.started_at)return 'Ещё не началось';
 const seconds=Math.max(0,Math.floor(((run.finished_at?Date.parse(run.finished_at):Date.now())-Date.parse(run.started_at))/1000));
 return `${Math.floor(seconds/60)} мин ${seconds%60} с${run.finished_at?'':' · выполняется'}`;
}
const attemptLabels:Record<string,string>={...statuses,blocked:'Ожидает зависимости',skipped:'Пропущено',leased:'Получено исполнителем',collecting:'Сбор отчёта',succeeded:'Исполнено'};
const ciLabels:Record<string,string>={...attemptLabels,outside_private_scope:'Только для приватных репозиториев',not_configured:'Не подключён к CI',not_applicable:'Нет подходящих файлов',pending:'Ожидание',pass:'Пройдено',fail:'Не пройдено',error:'Ошибка'};
const diagnostics:Record<string,string>={report_validation_failed:'Отчёт не прошёл проверку формата, источника или контрольной суммы.',runner_error:'Исполнитель сообщил об ошибке сканирования.',lease_expired:'Исполнитель не продлил аренду задания. При наличии бюджета будет новая попытка.',hard_deadline:'Достигнут лимит времени. Автоматического повтора нет.'};
function ErrorBox({error}:{error:unknown}){return error?<p role="alert" className="error">{error instanceof Error?error.message:'Не удалось загрузить данные'}</p>:null;}
export function RunPage(){const {id}=useParams();return <RunContent key={id} id={id!}/>;}
function RunContent({id}:{id:string}){
 const cache=useQueryClient();const [cursor,setCursor]=useState('');
 const run=useQuery({queryKey:['run',id],queryFn:()=>api<Run>(`/scan-runs/${id}`),refetchInterval:q=>q.state.data&&terminal(q.state.data.status)&&q.state.data.ci?.status!=='pending'?false:2000});
 const r=run.data;
 const project=useQuery({queryKey:['project',r?.project_id],queryFn:()=>api<Project>(`/projects/${r!.project_id}`),enabled:!!r});
 const jobs=useQuery({queryKey:['jobs',id,r?.status],queryFn:()=>api<JobList>(`/scan-runs/${id}/jobs`),enabled:!!r,refetchInterval:r&&!terminal(r.status)?2000:false});
 const findings=useQuery({queryKey:['run-findings',id,r?.status,cursor],queryFn:()=>api<{results:Finding[];next_cursor:string|null}>(`/projects/${r!.project_id}/findings?run_id=${id}${cursor?`&cursor=${cursor}`:''}`),enabled:!!r});
 useRunEvents(r?.project_id,r?[r]:undefined);
 const cancel=useMutation({mutationFn:()=>api(`/scan-runs/${id}/cancel`,{}),onSuccess:()=>Promise.all([cache.invalidateQueries({queryKey:['run',id]}),cache.invalidateQueries({queryKey:['jobs',id,r?.status]}),cache.invalidateQueries({queryKey:['runs',r?.project_id]})])});
 return <main><Link to={r?`/projects/${r.project_id}`:'/'}>← {project.data?.name??'К проектам'}</Link><h1>Сканирование</h1><ErrorBox error={run.error}/>{run.isPending&&<p>Загрузка…</p>}{r&&<>
 <section className="card"><h2>{r.ci?'Статический анализ':'Состояние запуска'}</h2><p role="status"><span className={'badge '+r.status}>{statuses[r.status]??r.status}</span></p>
 {r.status==='preparing'&&<p className="notice">Запуск сохранён и ожидает разрешения оркестратора. Анализ ещё не начался. При длительном ожидании обратитесь к администратору.</p>}
 {r.status==='pending'&&<p className="notice">Для запуска требуется настроенный и проверенный профиль сканера. Обратитесь к администратору.</p>}
 {jobs.isSuccess&&<>
   {r.status==='partial'&&<RunCoverage jobs={jobs.data.results} fileCount={r.snapshot_file_count}/>}
   {(r.status==='failed'||r.status==='timed_out')&&<RunFailures jobs={jobs.data.results}/>}
   <RunApplicability run={r} jobs={jobs.data.results}/>
 </>}
 <dl><dt>ID запуска</dt><dd><code>{r.id}</code></dd><dt>Snapshot</dt><dd><code>{r.snapshot_id}</code></dd><dt>Создано</dt><dd>{timestamp(r.created_at)}</dd><dt>Начало анализа</dt><dd>{timestamp(r.started_at)}</dd><dt>Завершено</dt><dd>{timestamp(r.finished_at)}</dd><dt>Длительность анализа</dt><dd>{duration(r)}</dd><dt>Профиль</dt><dd><code>{r.scanner_profile.id}</code></dd><dt>Языки, которые поддерживает профиль</dt><dd>{r.scanner_profile.languages.join(', ')||'Не указаны в сохранённом профиле'}</dd><dt>Число правил</dt><dd>{r.scanner_profile.rule_count??'Не указано'}</dd><dt>Версия Semgrep</dt><dd>{r.scanner_profile.scanner_version??'—'}</dd><dt>Покрытие</dt><dd>{coverageLabels[r.coverage]??r.coverage}</dd></dl>
 {r.source.kind==='gitlab'&&<div className="source-identity"><h3>GitLab · зафиксированный источник</h3>{r.source.merge_request&&<p>Предварительный анализ MR !{r.source.merge_request.iid} · исходный проект #{r.source.merge_request.source_project_id}<br/>Исходный SHA <code>{r.source.merge_request.source_sha}</code><br/>Целевая ветка {r.source.merge_request.target_ref} · <code>{r.source.merge_request.target_sha}</code></p>}<p>{r.source.repository_path} · ветка {r.source.ref}</p><p><code>{r.source.commit_sha}</code></p><a href={r.source.web_url+'/-/commit/'+r.source.commit_sha} target="_blank" rel="noreferrer">Открыть этот commit в GitLab →</a><p className="muted footnote">Результат привязан к этому SHA и snapshot. Protected push и detached MR внутри проекта поддерживаются через OIDC trust. Для MR из форка и синтетических refs доступен предварительный импорт.</p></div>}
 <p className="muted">Покрытие относится к поддерживаемым файлам и выбранным правилам. Завершение анализа не означает отсутствие уязвимостей или прохождение security gate.</p>
 {project.data?.permissions.includes('scan:run:static')&&!terminal(r.status)&&<button className="ghost" disabled={cancel.isPending} onClick={()=>cancel.mutate()}>Отменить сканирование</button>}<ErrorBox error={cancel.error||project.error}/></section>
 {r.ci&&<section className="card"><h2>GitLab CI · pipeline #{r.ci.pipeline_id}</h2>
 <p>Security Gate <strong>{r.ci.status.toUpperCase()}</strong></p>
 <div className="scanner-tags">{r.ci.stages.map(stage=><span className="scanner-tag" key={stage.scanner+(stage.target??'')}><strong>{stage.scanner}</strong>{stage.target&&' · '+stage.target} · {stage.reason??ciLabels[stage.status]??stage.status}</span>)}</div></section>}
 <GatePanel runId={id}/>
 <PersonalCodeQL projectId={r.project_id} snapshotId={r.snapshot_id}/>
 {r.source.kind==='gitlab'&&project.data?.permissions.includes('scan:run:static')&&<SourceCheckActions run={r}/>}
 {r.source.kind==='gitlab'&&<SonarSummaryPanel runId={id}/>}
 <section><h2>Исполнение сканеров</h2><ErrorBox error={jobs.error}/>{jobs.isPending&&<p>Загрузка…</p>}{jobs.data?.results.map(job=><article className="card job-card" id={'scanner-job-' + job.id} key={job.id}><h3>{job.scanner}</h3><p className="muted">{job.scanner_profile.id} · версия {job.scanner_profile.scanner_version??'не указана'}</p><p>{attemptLabels[job.status]??job.status} · {job.required?'Обязательный':'Необязательный'} · Покрытие: {coverageLabels[job.coverage]??job.coverage}</p><p className="muted">{job.depends_on&&<>Зависит от задания <code>{jobs.data?.results.find(parent=>parent.id===job.depends_on)?.scanner??job.depends_on}</code>. </>}Попытки: {job.attempts.length} из {job.max_attempts}. Автоповтор возможен только при потере lease до дедлайна.</p>{job.scanner==='grype'&&<details><summary>База и входной SBOM</summary><dl><dt>Дата базы</dt><dd>{timestamp(job.scanner_profile.database_built_at)}</dd><dt>Версия базы</dt><dd>{job.scanner_profile.database_schema??'—'}</dd><dt>SHA256 базы</dt><dd><code>{job.scanner_profile.database_sha256??'—'}</code></dd><dt>SHA256 SBOM</dt><dd><code>{job.input_artifact_sha256??(job.diagnostic_code==='dependency_empty'?'Не передан из-за пустого перечня компонентов':'SBOM не получен')}</code></dd></dl></details>}{job.diagnostic_code&&<p className="notice">{job.diagnostic_code==='dependency_empty'?'SBOM не содержит распознанных компонентов. Проверка уязвимостей не выполнялась.':'Зависимость задания недоступна: '+job.diagnostic_code}</p>}{job.attempts.length?job.attempts.map(attempt=><div className="attempt-card" key={attempt.id}><h4>Попытка {attempt.attempt_number}</h4>
 <ScannerActivity scanner={job.scanner} attempt={attempt}/>
 <dl><dt>Попытка</dt><dd><code>{attempt.id}</code></dd><dt>Состояние попытки</dt><dd>{attemptLabels[attempt.status]??attempt.status}</dd><dt>Код завершения</dt><dd>{attempt.exit_code??'—'}</dd><dt>Предельное время</dt><dd>{timestamp(attempt.hard_deadline)}</dd></dl>{attempt.report_id&&<a href={'/api/v1/artifacts/'+attempt.report_id+'/download'} download>{job.scanner==='codeql'?'Скачать SARIF':'Скачать отчёт'}</a>}{attempt.diagnostic_code&&<p className="notice">{attempt.diagnostic_code.startsWith('codeql_uncovered:')?'Частичное покрытие CodeQL. Пропущены языки '+attempt.diagnostic_code.slice('codeql_uncovered:'.length):<>{diagnostics[attempt.diagnostic_code]??'Диагностика исполнителя'} <code>{attempt.diagnostic_code}</code></>}</p>}</div>):<p className="muted">{job.status==='skipped'?'Задание пропущено без запуска сканера.'
 :job.status==='blocked'?'Попыток выполнения нет. Ожидается результат предыдущего задания.'
 :job.status==='queued'?'Задание в очереди. Исполнитель пока не получил его.':'Попыток выполнения нет.'}</p>}</article>)}</section>
 {jobs.data?.results.some(job=>job.scanner==='syft'&&job.status==='succeeded')&&<SBOMPanel run={r} canDownload={!!project.data?.permissions.includes('artifact:raw:download')}/>}
 <section><h2>Находки этого запуска</h2><ErrorBox error={findings.error}/>{findings.isPending?<p>Загрузка…</p>:findings.data?.results.length===0?<p className="empty">Находок пока нет. Учитывайте состояние и покрытие анализа.</p>:<ul className="finding-links">{findings.data?.results.map(f=><li key={f.id}><Link to={'/findings/'+f.id}>{f.title}</Link> · {f.severity} · <code>{f.path}</code></li>)}</ul>}{findings.data?.next_cursor&&<button onClick={()=>setCursor(findings.data!.next_cursor!)}>Далее</button>}{cursor&&<button className="ghost" onClick={()=>setCursor('')}>К началу</button>}</section>
 </>}</main>;
}
