import {labelTable, localeTag, msg} from './i18n';
import {SemgrepPolicySummary} from './SemgrepPolicySummary';
import {PersonalCodeQL} from './PersonalCodeQL';
import {JobSeveritySummary,RunFindings} from './RunResults';
import {Link,useParams} from 'react-router-dom';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {api,statuses,coverageLabels,terminal,type Run,type Project,type JobList} from './api';
import {SonarSummaryPanel} from './SonarSummaryPanel';
import {SourceCheckActions} from './SourceCheckActions';
import {GatePanel} from './GatePanel';
import {SBOMPanel,useRunSBOM} from './SBOMPanel';
import {useRunEvents} from './useRunEvents';
import {ScannerActivity} from './ScannerActivity';
import {ScanJournal} from './ScanJournal';
import {diagnosticMessage,isInventory,jobDiagnosticMessage,RunApplicability,RunCoverage,RunExplanation,RunFailures,semgrepSummary,StaticPlan} from './RunCoverage';

export function timestamp(value:string|null){return value?new Date(value).toLocaleString(localeTag):'—';}
export function duration(run:Run){
 if(!run.started_at)return terminal(run.status)?msg("Время начала не записано"):msg("Ещё не началось");
 if(terminal(run.status)&&!run.finished_at)return msg("Время завершения не записано");
 const seconds=Math.max(0,Math.floor(((run.finished_at?Date.parse(run.finished_at):Date.now())-Date.parse(run.started_at))/1000));
 return msg("{0} мин {1} с{2}", Math.floor(seconds/60), seconds%60, run.finished_at?'':(" " + msg("· выполняется")));
}
const attemptLabels:Record<string,string>=labelTable(() => ({...statuses,blocked:msg("Ожидает зависимости"),skipped:msg("Пропущено"),leased:msg("Получено исполнителем"),collecting:msg("Сбор отчёта"),succeeded:msg("Исполнено")}));
const ciLabels:Record<string,string>=labelTable(() => ({...attemptLabels,outside_private_scope:msg("Только для приватных репозиториев"),not_configured:msg("Не подключён к CI"),not_applicable:msg("Нет подходящих файлов"),pending:msg("Ожидание"),pass:msg("Пройдено"),fail:msg("Не пройдено"),error:msg("Ошибка")}));
const diagnostics:Record<string,string>=labelTable(() => ({
 runner_error:msg("Исполнитель сообщил об ошибке выполнения. Точная причина не записана."),
 lease_expired:msg("Истёк срок закрепления задания за исполнителем."),
 hard_deadline:msg("Достигнут лимит времени. Автоматического повтора нет."),
}));
function ErrorBox({error}:{error:unknown}){return error?<p role="alert" className="error">{error instanceof Error?error.message:msg("Не удалось загрузить данные")}</p>:null;}
export function RunPage(){const {id}=useParams();return <RunContent key={id} id={id!}/>;}
function RunContent({id}:{id:string}){
 const cache=useQueryClient();
 const run=useQuery({queryKey:['run',id],queryFn:()=>api<Run>(`/scan-runs/${id}`),refetchInterval:q=>q.state.data&&terminal(q.state.data.status)&&q.state.data.ci?.status!=='pending'?false:2000});
 const r=run.data;
 const project=useQuery({queryKey:['project',r?.project_id],queryFn:()=>api<Project>(`/projects/${r!.project_id}`),enabled:!!r});
 const canReadLogs=!!project.data?.permissions.includes('logs:read');
 const jobs=useQuery({queryKey:['jobs',id,r?.status],queryFn:()=>api<JobList>(`/scan-runs/${id}/jobs`),enabled:!!r,refetchInterval:r&&!terminal(r.status)?2000:false});
 const hasSemgrep=jobs.isSuccess && jobs.data.results.some(job=>job.scanner==='semgrep');
 const hasInventory=jobs.isSuccess && jobs.data.results.some(job=>isInventory(job)&&job.status==='succeeded');
 const summary=useRunSBOM(id,hasInventory);
 useRunEvents(r?.project_id,r?[r]:undefined);
 const cancel=useMutation({mutationFn:()=>api(`/scan-runs/${id}/cancel`,{}),onSuccess:()=>Promise.all([cache.invalidateQueries({queryKey:['run',id]}),cache.invalidateQueries({queryKey:['jobs',id,r?.status]}),cache.invalidateQueries({queryKey:['runs',r?.project_id]})])});
 return <main><Link to={r?`/projects/${r.project_id}`:'/'}>← {project.data?.name??msg("К проектам")}</Link><h1>{msg("Сканирование")}</h1><ErrorBox error={run.error}/>{run.isPending&&<p>{msg("Загрузка…")}</p>}{r&&<>
 <section className="card"><h2>{r.ci?msg("Статический анализ"):msg("Состояние запуска")}</h2><p role="status"><span className={'badge '+r.status}>{statuses[r.status]??r.status}</span></p>
 {r.status==='preparing'&&<p className="notice">{msg("Запуск сохранён и ожидает разрешения оркестратора. Анализ ещё не начался. При длительном ожидании обратитесь к администратору.")}</p>}
 {r.status==='pending'&&<p className="notice">{msg("Для запуска требуется настроенный и проверенный профиль сканера. Обратитесь к администратору.")}</p>}
 <StaticPlan plan={r.static_plan}/>
 <RunExplanation run={r} jobs={jobs.isSuccess ? jobs.data.results : []}/>
 {jobs.isSuccess&&<>
   {r.status==='partial'&&<RunCoverage jobs={jobs.data.results} fileCount={r.snapshot_file_count} sbom={hasInventory && summary.isSuccess && summary.data.run_id===r.id ? summary.data : undefined}/>}
   {(r.status==='failed'||r.status==='timed_out')&&<RunFailures jobs={jobs.data.results}/>}
   <RunApplicability run={r} jobs={jobs.data.results}/>
 </>}
 <dl><dt>{msg("ID запуска")}</dt><dd><code>{r.id}</code></dd><dt>{msg("Snapshot")}</dt><dd><code>{r.snapshot_id}</code></dd><dt>{msg("Создано")}</dt><dd>{timestamp(r.created_at)}</dd><dt>{msg("Начало анализа")}</dt><dd>{timestamp(r.started_at)}</dd><dt>{msg("Завершено")}</dt><dd>{timestamp(r.finished_at)}</dd><dt>{msg("Длительность анализа")}</dt><dd>{duration(r)}</dd><dt>{msg("Профиль")}</dt><dd><code>{r.scanner_profile.id}</code></dd>
 {hasSemgrep&&<><dt>{msg("Языки, которые поддерживает профиль")}</dt><dd>{r.scanner_profile.languages.join(', ')||msg("Не указаны в сохранённом профиле")}</dd><dt>{msg("Правил в профиле Semgrep")}</dt><dd>{r.scanner_profile.rule_count??msg("Не указано")}</dd><dt>{msg("Версия Semgrep")}</dt><dd>{r.scanner_profile.scanner_version??'—'}</dd></>}
 <dt>{msg("Покрытие")}</dt><dd>{coverageLabels[r.coverage]??r.coverage}</dd></dl>
 {hasSemgrep&&<SemgrepPolicySummary profile={r.scanner_profile}/>}
 {r.source.kind==='gitlab'&&<div className="source-identity"><h3>{msg("GitLab · зафиксированный источник")}</h3>{r.source.merge_request&&<p>{msg("Предварительный анализ MR !")}{r.source.merge_request.iid} {msg("· исходный проект #")}{r.source.merge_request.source_project_id}<br/>{msg("Исходный SHA")} <code>{r.source.merge_request.source_sha}</code><br/>{msg("Целевая ветка")} {r.source.merge_request.target_ref} · <code>{r.source.merge_request.target_sha}</code></p>}<p>{r.source.repository_path} {msg("· ветка")} {r.source.ref}</p><p><code>{r.source.commit_sha}</code></p><a href={r.source.web_url+'/-/commit/'+r.source.commit_sha} target="_blank" rel="noreferrer">{msg("Открыть этот commit в GitLab →")}</a><p className="muted footnote">{msg("Результат привязан к этому SHA и snapshot. Protected push и detached MR внутри проекта поддерживаются через OIDC trust. Для MR из форка и синтетических refs доступен предварительный импорт.")}</p></div>}
 <p className="muted">{msg("Полное покрытие относится к поддерживаемым файлам и выбранным правилам. Даже при полном покрытии возможны пропущенные уязвимости. Решение Security Gate рассчитывается отдельно.")}</p>
 {project.data?.permissions.includes('scan:run:static')&&!terminal(r.status)&&<button className="ghost" disabled={cancel.isPending} onClick={()=>cancel.mutate()}>{msg("Отменить сканирование")}</button>}<ErrorBox error={cancel.error||project.error}/></section>
 {canReadLogs&&<ScanJournal endpoint={`/scan-runs/${id}/journal`} active={!terminal(r.status) || r.ci?.status==='pending'}/>}
 {r.ci&&<section className="card"><h2>{msg("GitLab CI · pipeline #")}{r.ci.pipeline_id}</h2>
 <p>{msg("Security Gate")} <strong>{r.ci.status.toUpperCase()}</strong></p>
 <div className="scanner-tags">{r.ci.stages.map(stage=><span className="scanner-tag" key={stage.scanner+(stage.target??'')}><strong>{stage.scanner}</strong>{stage.target&&' · '+stage.target} · {stage.reason??ciLabels[stage.status]??stage.status}</span>)}</div></section>}
 <GatePanel runId={id}/>
 <PersonalCodeQL projectId={r.project_id} snapshotId={r.snapshot_id} canReadLogs={canReadLogs}/>
 {r.source.kind==='gitlab'&&project.data?.permissions.includes('scan:run:static')&&<SourceCheckActions run={r}/>}
 {r.source.kind==='gitlab'&&<SonarSummaryPanel runId={id} canReadLogs={canReadLogs}/>}
 <section><h2>{msg("Исполнение сканеров")}</h2><ErrorBox error={jobs.error}/>{jobs.isPending&&<p>{msg("Загрузка…")}</p>}{jobs.isSuccess&&jobs.data.results.map(job=><article className="card job-card" id={'scanner-job-' + job.id} key={job.id}><h3>{job.scanner}</h3><p className="muted">{job.scanner_profile.id} {msg("· версия")} {job.scanner_profile.scanner_version??msg("не указана")}</p><p>{attemptLabels[job.status]??job.status} · {job.required?msg("Обязательный"):msg("Необязательный")} {msg("· Покрытие:")} {coverageLabels[job.coverage]??job.coverage}</p>
 <JobSeveritySummary job={job} run={r}/>
 <p className="muted">{job.depends_on&&<>{msg("Зависит от задания")} <code>{jobs.data?.results.find(parent=>parent.id===job.depends_on)?.scanner??job.depends_on}</code>. </>}{msg("Попытки:")} {job.attempts.length} {msg("из")} {job.max_attempts}{msg(". Автоповтор возможен только при потере lease до дедлайна.")}</p>{job.scanner==='grype'&&<details><summary>{msg("База и входной SBOM")}</summary><dl><dt>{msg("Дата базы")}</dt><dd>{timestamp(job.scanner_profile.database_built_at)}</dd><dt>{msg("Версия базы")}</dt><dd>{job.scanner_profile.database_schema??'—'}</dd><dt>{msg("SHA256 базы")}</dt><dd><code>{job.scanner_profile.database_sha256??'—'}</code></dd><dt>{msg("SHA256 SBOM")}</dt><dd><code>{job.input_artifact_sha256??(job.diagnostic_code==='dependency_empty'?msg("Не передан из-за пустого перечня компонентов"):msg("SBOM не получен"))}</code></dd></dl></details>}
 {job.diagnostic_code&&<p className="notice">{jobDiagnosticMessage(job.diagnostic_code)??msg("Причина не указана.")}</p>}
 {job.attempts.length?job.attempts.map(attempt=><div className="attempt-card" key={attempt.id}><h4>{msg("Попытка")} {attempt.attempt_number}</h4>
 <ScannerActivity scanner={job.scanner} attempt={attempt}/>
 {job.scanner==='semgrep'&&attempt.status==='succeeded'&&attempt.semgrep_coverage&&<p className="muted">{semgrepSummary(attempt.semgrep_coverage)}</p>}
 <dl><dt>{msg("Попытка")}</dt><dd><code>{attempt.id}</code></dd><dt>{msg("Состояние попытки")}</dt><dd>{attemptLabels[attempt.status]??attempt.status}</dd><dt>{msg("Код завершения")}</dt><dd>{attempt.exit_code??'—'}</dd><dt>{msg("Предельное время")}</dt><dd>{timestamp(attempt.hard_deadline)}</dd></dl>{attempt.report_id&&<a href={'/api/v1/artifacts/'+attempt.report_id+'/download'} download>{job.scanner==='codeql'?msg("Скачать SARIF"):msg("Скачать отчёт")}</a>}{attempt.diagnostic_code&&<p className="notice">{attempt.diagnostic_code.startsWith('codeql_uncovered:')?(msg("Частичное покрытие CodeQL. Пропущены языки") + " ")+attempt.diagnostic_code.slice('codeql_uncovered:'.length):<>{diagnosticMessage(job,attempt)??diagnostics[attempt.diagnostic_code]??msg("Диагностика исполнителя")} <code>{attempt.diagnostic_code}</code></>}</p>}</div>):<p className="muted">{job.status==='skipped'?msg("Задание пропущено без запуска сканера.")
 :job.status==='blocked'?msg("Попыток выполнения нет. Ожидается результат предыдущего задания.")
 :job.status==='queued'?msg("Задание в очереди. Исполнитель пока не получил его."):msg("Попыток выполнения нет.")}</p>}</article>)}</section>
 {hasInventory&&<SBOMPanel summary={summary} run={r} canDownload={!!project.data?.permissions.includes('artifact:raw:download')}/>}
 <RunFindings run={r} jobs={jobs}/>
 </>}</main>;
}
