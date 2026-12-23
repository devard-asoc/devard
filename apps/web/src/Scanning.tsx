import {labelTable, msg} from './i18n';
import {RuleFilters} from './ScannerPolicies';
import {SemgrepPolicySummary} from './SemgrepPolicySummary';
import {BuildProfiles} from './BuildProfiles';
import {RegistryInventory} from './RegistryInventory';
import {ExternalInventory} from './ExternalInventory';
import {PersonalCodeQL} from './PersonalCodeQL';
import {useEffect,useRef,useState} from 'react';
import {useSearchParams} from 'react-router-dom';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {api,startRun,type Project} from './api';
import type {RepositorySettings, ScanCapabilities} from '../../../packages/contracts/client';
import {Icon} from './Icons';
import {DastScanning} from './DastScanning';
import {StaticScannerAvailability} from './StaticScannerAvailability';
import {GitLabSource} from './GitLabSource';
import {StaticContact, StaticPaths, ZipProfile} from './StaticAnalysisPaths';
import {codeqlPolicy, ScannerReadiness} from './ScannerReadiness';

const engines:Record<string,{name:string;type:string;desc:string;icon:string}>=labelTable(() => ({osv:{name:'OSV-Scanner',type:'SCA',desc:msg("Вложенные манифесты и lock-файлы · 9 офлайн-баз экосистем"),icon:'box'},checkov:{name:'Checkov',type:'IaC',desc:msg("Конфигурации инфраструктуры и CI · Terraform и Kubernetes"),icon:'code'},trivy:{name:'Trivy',type:'SCA',desc:msg("Компоненты ОС и библиотеки в CycloneDX · расширенное сопоставление"),icon:'shield'},semgrep:{name:'Semgrep OSS',type:'SAST',desc:msg("Исходники и IaC · признаки бэкдоров и логические ошибки"),icon:'code'},gitleaks:{name:'Gitleaks',type:msg("Secrets"),desc:msg("Секреты в файлах, вложенных архивах и закодированных строках снимка"),icon:'key'},syft:{name:'Syft',type:'SBOM',desc:msg("Манифесты, бинарные пакеты и вложенные архивы · CycloneDX"),icon:'box'},grype:{name:'Grype',type:'SCA',desc:msg("Уязвимости из SBOM Syft · сопоставление по пакетам и CPE"),icon:'shield'}}));

type Source = 'zip' | 'gitlab' | 'sbom';

export function Scanning({project}: {project: Project}) {
  return <ProjectScanning key={project.id} project={project}/>;
}

function ProjectScanning({project}: {project: Project}) {
  const [params, setParams] = useSearchParams();
  const dynamic = params.has('environment') || params.get('mode') === 'dynamic';
  const ci = !dynamic && params.get('mode') === 'ci';
  const requested = params.get('source');
  const explicit = requested === 'zip' || requested === 'gitlab' || requested === 'sbom' ? requested : null;
  const [initial, setInitial] = useState<Source | null>(null);
  const writable = project.permissions.includes('scan:run:static');
  const cache = useQueryClient();
  const repo = useQuery({
    queryKey: ['repository', project.id],
    queryFn: () => api<RepositorySettings>('/projects/' + project.id + '/repository'),
    enabled: !dynamic && !ci && writable && !explicit && !initial,
    retry: false,
    staleTime: 30000,
  });
  useEffect(() => {
    if (!initial && !explicit && !dynamic && !ci && writable && repo.isSuccess) {
      setInitial(repo.data.connection?.ready ? 'gitlab' : 'zip');
    }
  }, [initial, explicit, dynamic, ci, writable, repo.data, repo.isSuccess]);
  const source = explicit ?? initial ?? (writable ? null : 'zip');
  const zip = source === 'zip' && !ci && !dynamic;
  const capabilities = useQuery({
    queryKey: ['capabilities', project.id],
    queryFn: () => api<ScanCapabilities>(`/projects/${project.id}/scan-capabilities`),
    enabled: !dynamic && (ci || source !== 'sbom'),
    refetchInterval: 60_000,
  });
  const input = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [key, setKey] = useState(() => crypto.randomUUID());
  const [preliminary, setPreliminary] = useState(false);
  const [selected, setSelected] = useState<string[] | null>(null);
  const [excluded, setExcluded] = useState('');
  const [rules, setRules] = useState<string[] | null>(null);
  const [ruleSearch, setRuleSearch] = useState('');
  const profiles = capabilities.data?.static_scanners ?? [];
  const blocked = profiles.some(s => s.blocks_standard_run);
  const ready = profiles.filter(s => s.ready).map(s => s.scanner);
  const available = ready.filter(s => ready.includes('syft') || !['trivy', 'grype'].includes(s));
  const chosen = selected ?? available;
  const availableRules = profiles.find(s => s.scanner === 'semgrep')?.profile?.semgrep_rules ?? [];
  const enabledRules = rules ?? availableRules;
  const invalidRules = chosen.includes('semgrep') && rules !== null && !rules.length;
  const invalidTools = !chosen.length || chosen.some(s => !available.includes(s));

  const upload = useMutation({
    mutationFn: () => {
      if (!file) throw new Error(msg("Выберите ZIP"));
      const form = new FormData();
      form.set('archive', file);
      return api<{id: string; file_count: number}>(`/projects/${project.id}/snapshots`, form);
    },
    onSuccess: () => {
      void cache.invalidateQueries({queryKey: ['project', project.id]});
      void cache.invalidateQueries({queryKey: ['portfolio']});
    },
  });
  // Only the currently observed upload may supply a snapshot, even after browser Back.
  const snapshot = upload.data?.id ?? null;
  const start = useMutation({
    mutationFn: () => preliminary
      ? api<Awaited<ReturnType<typeof startRun>>>(`/projects/${project.id}/scan-runs`, {
          snapshot_id: snapshot!,
          selected_scanners: chosen,
          ...(chosen.includes('semgrep') && rules !== null ? {semgrep_rules: rules} : {}),
          excluded_paths: (chosen.includes('semgrep') ? excluded : '').split('\n').map(p => p.trim()).filter(Boolean),
        }, 'POST', {'Idempotency-Key': key})
      : startRun(project.id, snapshot!, key),
    onSuccess: () => {
      void cache.invalidateQueries({queryKey: ['overview', project.id]});
      void cache.invalidateQueries({queryKey: ['activity']});
    },
  });
  function clearUpload() {
    upload.reset();
    setFile(null);
    if (input.current) input.current.value = '';
  }
  const busy = upload.isPending || start.isPending;
  function changeOptions() {
    setKey(crypto.randomUUID());
    start.reset();
  }
  function applyPreset(tools: string[] | null) {
    setPreliminary(tools !== null);
    setSelected(tools);
    setRules(null);
    setRuleSearch('');
    setExcluded('');
    changeOptions();
  }
  useEffect(() => {
    if (!zip) {
      clearUpload();
      setPreliminary(false);
      setSelected(null);
      setRules(null);
      setRuleSearch('');
      setExcluded('');
      start.reset();
    }
  }, [zip]);
  function navigate(mode: 'manual' | 'ci' | 'dynamic', nextSource?: Source) {
    const next = new URLSearchParams(params);
    next.delete('environment');
    if (mode === 'manual') next.delete('mode');
    else next.set('mode', mode);
    if (nextSource) next.set('source', nextSource);
    setParams(next);
  }

  return <>
    <div className="page-heading"><div>
      <div className="eyebrow">{msg("SCANNING / ORCHESTRATION")}</div>
      <h1>{msg("Оркестрация сканирования")}</h1>
      <p className="muted">{dynamic ? msg("Проверка утверждённых приложений и API.") : msg("Выберите способ запуска статического анализа.")}</p>
    </div></div>
    <div className="mode-tabs" role="tablist" aria-label={msg("Тип анализа")}>
      <button role="tab" aria-selected={!dynamic} onClick={() => {if (dynamic) navigate('manual');}}>
        <Icon name="code" size={18}/> {msg("Static Analysis")} <small>{msg("SAST / SCA / Secrets")}</small>
      </button>
      <button role="tab" aria-selected={dynamic} disabled={busy} onClick={() => {if (!dynamic) navigate('dynamic');}}>
        <Icon name="scan" size={18}/> {msg("Dynamic Analysis")} <small>{msg("Baseline / Active / API")}</small>
      </button>
    </div>
    {dynamic ? <DastScanning project={project}/> : <div role="tabpanel" aria-label={msg("Static Analysis")}>
      <StaticPaths value={ci ? 'ci' : 'manual'} disabled={busy}
        onChange={path => {if ((path === 'ci') !== ci) navigate(path);}}/>
      {!ci && <div className="source-tabs" role="group" aria-label={msg("Источник для ручной проверки")}>
        {(['zip', 'gitlab', 'sbom'] as const).map(name =>
          <button key={name} type="button" aria-pressed={source === name} disabled={busy}
            className={source === name ? 'selected' : 'ghost'} onClick={() => navigate('manual', name)}>
            {{zip: msg("ZIP-архив"), gitlab: 'GitLab', sbom: msg("SBOM / Images")}[name]}
          </button>)}
      </div>}
      {!ci && source !== 'sbom' && writable && <StaticContact projectId={project.id}/>}
      {(ci || zip || source === 'gitlab') && <ScannerReadiness profiles={profiles}
        checking={capabilities.isFetching} refresh={() => void capabilities.refetch()}/>}
      {ci ? <GitLabSource key="ci" project={project} ci/>
        : !source ? repo.isError
          ? <p role="alert" className="notice">{msg("Не удалось проверить подключение. Выберите источник вручную или")}{' '}
              <button type="button" className="ghost" onClick={() => void repo.refetch()}>{msg("Повторить")}</button></p>
          : <p role="status">{msg("Проверяем подключение проекта…")}</p>
        : source === 'sbom' ? <><ExternalInventory project={project}/><RegistryInventory project={project}/></>
        : source === 'gitlab' ? <GitLabSource key="manual" project={project} blocked={blocked}/>
        : <section className="card upload">
          <div className="step-heading"><span>01</span><h2>{msg("Источник кода")}</h2><span className="badge">{msg("ZIP snapshot")}</span></div>
          <p className="muted">{msg("ZIP до 250 MiB, после распаковки до 1 GiB, сжатие каждого файла до 100:1.")}</p>
          {writable ? <>
            <ZipProfile chosen={chosen} ready={available} custom={preliminary} modified={rules !== null || !!excluded.trim()}
              disabled={busy} onChange={applyPreset}/>
            <form onSubmit={e => {
              e.preventDefault();
              if (file && !busy) upload.mutate(undefined, {onSuccess: changeOptions});
            }}>
              <label>{msg("Архив исходников")}
                <input ref={input} aria-label={msg("Архив исходников")} type="file" accept=".zip,application/zip" disabled={busy}
                  onChange={e => {setFile(e.target.files?.[0] ?? null); upload.reset(); start.reset();}}/>
              </label>
              <button disabled={!file || busy}>{upload.isPending ? msg("Проверяем архив…") : msg("Загрузить ZIP")}</button>
            </form>
            {snapshot && <div className="ready">
              <span>{msg("Архив проверен ·")} {upload.data?.file_count} {msg("файлов")}</span>
              <button disabled={busy || (preliminary ? invalidTools || invalidRules : blocked)}
                onClick={() => start.mutate(undefined, {onSuccess: clearUpload})}>
                {start.isPending ? msg("Создание…") : msg("Запустить анализ")}
              </button>
            </div>}
            {start.data && <p className="success">{msg("Запуск создан.")} <a href={'/scan-runs/' + start.data.id}>{msg("Открыть запуск →")}</a></p>}
          </> : <p className="notice">{msg("У вас доступ на просмотр. Для запуска требуется право scan:run:static.")}</p>}
          {(upload.error || start.error) && <p role="alert" className="error">{(upload.error || start.error)?.message}</p>}
        </section>}
      {(ci || source === 'gitlab' || zip) && <>
        <section className="card">
          <div className="step-heading"><span>02</span><h2>{msg("Движки и наборы правил")}</h2>
            <span className="badge">{zip && preliminary ? msg("Предварительный анализ") : msg("Утверждённый профиль")}</span>
          </div>
          <p className="muted">{msg("Здесь показана доступность профилей. Состав проверок зависит от источника, правил проекта и найденных файлов.")}</p>
          {zip && writable && <>
            <label><input type="checkbox" checked={preliminary} disabled={busy}
              onChange={e => applyPreset(e.target.checked ? available : null)}/> {msg("Предварительный анализ ZIP")}</label>
            {preliminary && <p className="notice" role="status">{msg("Предварительный запуск не даёт PASSED и не разрешает merge. Исключения применяются только к Semgrep.")}</p>}
          </>}
          {capabilities.error && <p role="alert" className="error">{capabilities.error.message}</p>}
          <div className="engine-grid">
            {profiles.map(s => {
              const engine = engines[s.scanner] ?? {name: s.scanner, type: 'Static', icon: 'code', desc: ''};
              return <article key={s.scanner} className={'engine-card ' + (s.ready ? 'enabled' : 'unavailable')}>
                <div className="engine-title"><Icon name={engine.icon}/><h3>{engine.name}</h3><span className="badge">{engine.type}</span>
                  <input type="checkbox" aria-label={engine.name + (" " + msg("в утверждённом профиле"))}
                    checked={zip && preliminary ? chosen.includes(s.scanner) : s.ready}
                    disabled={!zip || !preliminary || !writable || busy || !available.includes(s.scanner)}
                    onChange={e => {
                      setSelected(e.target.checked ? [...chosen, s.scanner] : chosen.filter(name => name !== s.scanner));
                      changeOptions();
                    }}/>
                </div>
                <p>{engine.desc}</p>
                <div className="engine-profile">
                  <small>{s.ready ? msg("Профиль доступен") : msg("Недоступен")}</small>
                  <code>{s.profile?.id ?? s.unavailable_reason ?? msg("Требуется настройка сервера")}</code>
                  <small>{s.profile?.scanner_version && 'v' + s.profile.scanner_version}
                    {s.profile?.rule_count != null && ' · ' + s.profile.rule_count + (" " + msg("правил"))}</small>
                </div>
                {s.scanner === 'semgrep' && <SemgrepPolicySummary profile={s.profile} approved/>}
                {zip && preliminary && s.scanner === 'semgrep' && <fieldset className="semgrep-rules" disabled={busy || !writable || !chosen.includes('semgrep')}>
                  <legend>{msg("Правила Semgrep")}</legend>
                  <label>{msg("Поиск правил")}<input type="search" value={ruleSearch} onChange={e => setRuleSearch(e.target.value)} placeholder={msg("Название правила или язык")}/></label>
                  <RuleFilters rules={availableRules} search={ruleSearch} filter={setRuleSearch}/>
                  <small>{msg("Выбрано")} {enabledRules.length} {msg("из")} {availableRules.length}</small>
                  <div style={{maxHeight: 240, overflowY: 'auto', overflowWrap: 'anywhere'}}>
                    {availableRules.filter(rule => rule.toLowerCase().includes(ruleSearch.trim().toLowerCase())).map(rule =>
                      <label key={rule}><input type="checkbox" checked={enabledRules.includes(rule)}
                        onChange={e => {
                          setRules(e.target.checked ? [...enabledRules, rule] : enabledRules.filter(r => r !== rule));
                          changeOptions();
                        }}/><code>{rule}</code></label>)}
                  </div>
                  {invalidRules && <small>{msg("Выберите хотя бы одно правило")}</small>}
                </fieldset>}
              </article>;
            })}
            {!profiles.some(s => s.scanner === 'codeql') && <article className="engine-card">
              <div className="engine-title"><Icon name="code"/><h3>CodeQL</h3><span className="badge">SAST</span></div>
              <p>{codeqlPolicy(capabilities.data?.codeql_scope)} {msg("Статус указан в карточке запуска.")}</p>
              <div className="engine-profile">
                <small>{ci ? msg("Этап GitLab CI") : msg("Выбор вручную в этом списке не предусмотрен")}</small>
              </div>
            </article>}
          </div>
          {!ci && <PersonalCodeQL projectId={project.id} canReadLogs={project.permissions.includes('logs:read')} snapshotId={zip ? snapshot : null}/>}
          <StaticScannerAvailability/>
          <BuildProfiles projectId={project.id}/>
        </section>
        <section className="card">
          <div className="step-heading"><span>03</span><h2>{msg("Политика запуска")}</h2></div>
          <div className="policy-grid">
            <div><strong>{msg("Изоляция")}</strong><p className="muted">{msg("Ресурсы и сетевой доступ ограничены профилем. Сборочные анализаторы могут выполнять компиляцию и build-скрипты в изолированном окружении.")}</p></div>
            <div><strong>{msg("Security Gate")}</strong><p className="muted">{msg("Для PASS требуется полное покрытие обязательными проверками. Предварительные результаты не дают разрешения на слияние.")}</p></div>
          </div>
          {zip && preliminary && <label>{msg("Исключения Semgrep · по одному относительному шаблону на строку")}
            <textarea value={excluded} disabled={busy || !writable || !chosen.includes('semgrep')} maxLength={4020}
              onChange={e => {setExcluded(e.target.value); changeOptions();}} placeholder={'tests/*\nvendor/*'}/>
            <small>{msg("До 20 шаблонов, до 200 символов каждый. Syft автоматически добавляется для Grype / Trivy.")}</small>
          </label>}
        </section>
      </>}
    </div>}
  </>;
}
