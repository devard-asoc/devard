import {labelTable, localeTag, msg} from './i18n';
import type {ScanCapabilities, ScannerCapability} from '../../../packages/contracts/client';

const engines: Record<string, string> = {
  grype: 'Grype', trivy: 'Trivy', osv: 'OSV-Scanner', semgrep: 'Semgrep',
  syft: 'Syft', checkov: 'Checkov', gitleaks: 'Gitleaks',
};
const scopes = labelTable(() => ({
  automatic: msg("Входит в стандартный профиль GitLab и ZIP при наличии поддерживаемого кода."),
  ci: msg("Включён политикой для GitLab CI и импорта исторического коммита."),
  private_ci: msg("Для GitLab CI и исторического коммита требуется подтверждённый приватный репозиторий."),
  disabled: msg("Автоматический запуск CodeQL для этого проекта отключён."),
}));

export function codeqlPolicy(scope: ScanCapabilities['codeql_scope']) {
  return scope ? scopes[scope] : msg("Участие CodeQL зависит от политики проекта и файлов в снимке.");
}

function expiry(item: ScannerCapability) {
  return Date.parse(item.database_expires_at ?? '');
}

export function ScannerReadiness({profiles, checking, refresh}: {
  profiles: ScannerCapability[];
  checking: boolean;
  refresh: () => void;
}) {
  const blocked = profiles.some(s => s.blocks_standard_run);
  const attention = profiles.filter(s => s.blocks_standard_run || s.unavailable_code ||
    (s.ready && expiry(s) <= Date.now() + 24 * 3600 * 1000));
  if (!attention.length) return null;
  return <section className="scanner-readiness" role={blocked ? 'alert' : 'status'}>
    <div>
      <strong>{blocked ? msg("Стандартный запуск заблокирован") : msg("Требуется внимание к профилям")}</strong>
      <ul>{attention.map(item => {
        const date = expiry(item);
        const expired = item.unavailable_code === item.scanner + '_database_expired';
        const conditional = ['osv', 'checkov'].includes(item.scanner);
        return <li key={item.scanner}>
          <b>{engines[item.scanner] ?? item.scanner}</b> · {expired
            ? msg("срок действия базы истёк")
            : item.ready ? msg("срок действия базы истекает") : item.unavailable_reason ?? msg("профиль недоступен")}
          {Number.isFinite(date) && <> <time dateTime={item.database_expires_at ?? undefined}>
            {new Date(date).toLocaleString(localeTag, {dateStyle: 'short', timeStyle: 'short'})}
          </time></>}
          {conditional && (" " + msg("· применяется при наличии подходящих файлов"))}
        </li>;
      })}</ul>
      {attention.some(s => Number.isFinite(expiry(s))) &&
        <small>{msg("Администратору нужно обновить базы в профилях сервера и исполнителя. Срок действия — 72 часа.")}</small>}
    </div>
    <button type="button" className="secondary" disabled={checking} onClick={refresh}>
      {checking ? msg("Проверяем…") : msg("Проверить профили")}
    </button>
  </section>;
}
