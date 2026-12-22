import type {ScanCapabilities, ScannerCapability} from '../../../packages/contracts/client';

const engines: Record<string, string> = {
  grype: 'Grype', trivy: 'Trivy', osv: 'OSV-Scanner', semgrep: 'Semgrep',
  syft: 'Syft', checkov: 'Checkov', gitleaks: 'Gitleaks',
};
const scopes = {
  automatic: 'Входит в стандартный профиль GitLab и ZIP при наличии поддерживаемого кода.',
  ci: 'Включён политикой для GitLab CI и импорта исторического коммита.',
  private_ci: 'Для GitLab CI и исторического коммита требуется подтверждённый приватный репозиторий.',
  disabled: 'Автоматический запуск CodeQL для этого проекта отключён.',
};

export function codeqlPolicy(scope: ScanCapabilities['codeql_scope']) {
  return scope ? scopes[scope] : 'Участие CodeQL зависит от политики проекта и файлов в снимке.';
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
      <strong>{blocked ? 'Стандартный запуск заблокирован' : 'Требуется внимание к профилям'}</strong>
      <ul>{attention.map(item => {
        const date = expiry(item);
        const expired = item.unavailable_code === item.scanner + '_database_expired';
        const conditional = ['osv', 'checkov'].includes(item.scanner);
        return <li key={item.scanner}>
          <b>{engines[item.scanner] ?? item.scanner}</b> · {expired
            ? 'срок действия базы истёк'
            : item.ready ? 'срок действия базы истекает' : item.unavailable_reason ?? 'профиль недоступен'}
          {Number.isFinite(date) && <> <time dateTime={item.database_expires_at ?? undefined}>
            {new Date(date).toLocaleString('ru-RU', {dateStyle: 'short', timeStyle: 'short'})}
          </time></>}
          {conditional && ' · применяется при наличии подходящих файлов'}
        </li>;
      })}</ul>
      {attention.some(s => Number.isFinite(expiry(s))) &&
        <small>Администратору нужно обновить базы в профилях сервера и исполнителя. Срок действия — 72 часа.</small>}
    </div>
    <button type="button" className="secondary" disabled={checking} onClick={refresh}>
      {checking ? 'Проверяем…' : 'Проверить профили'}
    </button>
  </section>;
}
