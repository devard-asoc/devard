import {labelTable, msg} from './i18n';
export type {Project, Run, Finding, Detail, JobList} from "../../../packages/contracts/client";
import type {Run} from "../../../packages/contracts/client";
let csrf = '';
type ErrorDetail = {prefix: string; source: string};

export class ApiError extends Error {
  constructor(message: string | ErrorDetail[], public status: number, public code?: string) {
    super();
    this.name = 'ApiError';
    // A query can keep the same error while the user switches language.
    Object.defineProperty(this, 'message', {configurable: true, get: () =>
      typeof message === 'string' ? msg(message)
        : message.map(({prefix, source}) => prefix + msg(source)).join(' · '),
    });
  }
}
function messages(value: unknown, prefix = ''): ErrorDetail[] {
  if (typeof value === 'string') return value ? [{prefix, source: value}] : [];
  if (Array.isArray(value)) return value.flatMap(item => messages(item, prefix));
  if (value && typeof value === 'object') return Object.entries(value).flatMap(([key, item]) =>
    messages(item, ['detail','non_field_errors'].includes(key) ? prefix : `${prefix}${key}: `));
  return [];
}
const fallback: Record<number, string> = {
  401: 'Сессия истекла. Войдите снова.',
  403: 'Действие недоступно. Проверьте права доступа и обновите страницу.',
  404: 'Объект не найден или доступ отозван.',
  409: 'Запрос конфликтует с текущим состоянием. Обновите данные.',
  413: 'Размер загрузки превышает допустимый лимит.',
};
async function readResponse<T>(response: Response): Promise<T> {
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    if (body?.code === 'authentication_required') window.dispatchEvent(new Event('appsec:authentication-required'));
    const details = response.status < 500
      ? messages(typeof body?.detail === 'string' ? body.detail : body).slice(0, 8) : [];
    const message = details.length ? details : fallback[response.status] ?? 'Сервис недоступен. Повторите запрос позже.';
    throw new ApiError(message, response.status, typeof body?.code === 'string' ? body.code : undefined);
  }
  return response.status===204?undefined as T:response.json();
}
export async function api<T>(path:string, data?:unknown, method?:string, extraHeaders?:Record<string,string>):Promise<T> {
  const multipart = data instanceof FormData;
  const response = await fetch('/api/v1'+path,{credentials:'same-origin',method:method ?? (data===undefined?'GET':'POST'),
    headers:{...extraHeaders,...(data===undefined||multipart?{}:{'Content-Type':'application/json'}),...(data===undefined?{}:{'X-CSRFToken':csrf})},
    body:data===undefined?undefined:multipart?data:JSON.stringify(data)});
  return readResponse<T>(response);
}
export async function session() {const s=await api<{authenticated:boolean;csrf_token:string;auth_mode:string;oidc_enabled:boolean}>('/session');csrf=s.csrf_token;return s;}
export async function signIn(username:string,password:string) {const s=await api<{csrf_token:string}>('/session/login',{username,password});csrf=s.csrf_token;}
export async function startRun(project:string,snapshot:string,key:string) {
 const response=await fetch(`/api/v1/projects/${project}/scan-runs`,{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-CSRFToken':csrf,'Idempotency-Key':key},body:JSON.stringify({snapshot_id:snapshot})});
 return readResponse<Run>(response);
}
export const terminal = (status:string) => ['completed','partial','failed','cancelled','timed_out'].includes(status);
export const statuses:Record<string,string>=labelTable(() => ({pending:msg("Ожидает настройки сканера"),preparing:msg("Подготовка запуска"),queued:msg("В очереди"),running:msg("Сканируется"),processing:msg("Обработка"),cancelling:msg("Отмена"),completed:msg("Завершено"),partial:msg("Неполное покрытие"),failed:msg("Ошибка"),cancelled:msg("Отменено"),timed_out:msg("Время истекло")}));
export const coverageLabels:Record<string,string>=labelTable(() => ({complete:msg("Полное"),partial:msg("Неполное"),unsupported:msg("Нет подходящих данных"),error:msg("Ошибка анализа"),unknown:msg("Не подтверждено")}));
