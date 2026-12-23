import {labelTable, localeTag, msg} from './i18n';
import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import type { ReleaseDecision } from '../../../packages/contracts/client';
import { api } from './api';
import { GitLabPublications } from './GitLabPublications';

const labels: Record<string, string> = labelTable(() => ({
  scanner_profile_changed: msg("Изменился обязательный профиль. Запустите новый pipeline тега."),
  waiver_changed: msg("Исключение истекло или отозвано."),
  release_evidence_pass: msg("Проверка защищённого тега пройдена."),
  ref_not_allowed: msg("Тег отсутствует в списке разрешённых refs подключения."),
  tag_not_protected: msg("Проверьте тег и его защиту в GitLab."),
  ci_trust_missing: msg("Сначала настройте доверенный GitLab CI."),
  ci_trust_changed: msg("Изменилась привязка CI. Запустите новый pipeline."),
  pipeline_missing: msg("Для тега ещё нет подтверждённого pipeline."),
  pipeline_not_success: msg("Дождитесь успешного завершения последнего pipeline тега."),
  gate_missing: msg("Для текущей попытки appsec_gate отсутствует решение Security Gate."),
  gate_expired: msg("Срок действия Gate истёк. Запустите pipeline тега заново."),
  security_hold: msg("Действует блокировка Security Hold."),
  security_context_changed: msg("После изменения политики или Hold нужен новый CI-запуск."),
  gate_not_pass: msg("Security Gate не пройден."),
  job_not_success: msg("Обязательная задача appsec_gate не подтвердила успех."),
  job_ambiguous: msg("В pipeline обнаружено несколько текущих задач appsec_gate."),
  ci_tag_context_mismatch: msg("Изменился тег, его SHA или контекст pipeline."),
  expected_sha_changed: msg("Тег указывает на другой коммит."),
  expected_pipeline_changed: msg("Последний pipeline отличается от указанного."),
  remote_access_denied: msg("GitLab отклонил запрос к тегу."),
  remote_unavailable: msg("GitLab недоступен."),
}));

export function GitLabRelease({ projectId }: { projectId: string }) {
  const [tag, setTag] = useState('');
  const [sha, setSha] = useState('');
  const [pipeline, setPipeline] = useState('');
  const params = new URLSearchParams({ tag });
  if (sha) params.set('expected_sha', sha);
  if (pipeline) params.set('expected_pipeline_id', pipeline);
  const path = '/projects/' + projectId + '/release-decision?' + params;
  const check = useMutation({ mutationFn: (url: string) => api<ReleaseDecision>(url) });
  const result = check.variables === path ? check.data : undefined;

  return <section className="card">
    <h2>{msg("Проверка релизного тега")}</h2>
    <p className="muted">{msg("Проверьте Security Gate последнего pipeline защищённого тега. Для сверки с релизной сборкой укажите её SHA или номер pipeline.")}</p>
    <form className="admin-grid" onSubmit={event => { event.preventDefault(); check.mutate(path); }}>
      <label>{msg("Защищённый тег")}<input required maxLength={200} value={tag} onChange={e => setTag(e.target.value)} placeholder="v1.0.0" /></label>
      <label>{msg("Ожидаемый SHA")}<input pattern="[a-f0-9]{40}" maxLength={40} value={sha} onChange={e => setSha(e.target.value)} placeholder={msg("40 символов, необязательно")} /></label>
      <label>{msg("Ожидаемый pipeline ID")}<input inputMode="numeric" pattern="[1-9][0-9]{0,18}" maxLength={19} value={pipeline} onChange={e => setPipeline(e.target.value)} placeholder={msg("Необязательно")} /></label>
      <button disabled={check.isPending}>{check.isPending ? msg("Проверяем…") : msg("Проверить тег")}</button>
    </form>
    {check.variables === path && check.error && <p className="error" role="alert">{check.error.message}</p>}
    {result && <div className={result.allowed ? 'success' : 'notice'} role="status">
      <strong>{labels[result.code] ?? result.code}</strong>
      <p>{msg("Тег")} <code>{result.tag}</code></p>
      {result.sha && <p>SHA <code>{result.sha}</code></p>}
      {result.pipeline_id && <p>{msg("Pipeline #")}{result.pipeline_id}</p>}
      {result.expires_at && <p>{msg("Действует до")} {new Date(result.expires_at).toLocaleString(localeTag)}</p>}
    </div>}
    <GitLabPublications key={projectId} projectId={projectId} decision={result} />
  </section>;
}
