import {afterEach,describe,it,expect,vi} from 'vitest';
import {api,startRun,terminal,statuses,ApiError} from './api';
import {duration} from './RunPage';
import type {Run} from './api';
afterEach(()=>vi.unstubAllGlobals());
describe('polling lifecycle',()=>{
 it('keeps polling every nonterminal contract state',()=>{
  for(const state of ['pending','preparing','queued','running','processing','cancelling'])expect(terminal(state)).toBe(false);
  for(const state of ['completed','partial','failed','cancelled','timed_out'])expect(terminal(state)).toBe(true);
  expect(statuses.preparing).toBe('Подготовка запуска');
 });
 it('computes analysis duration only after start',()=>{
  expect(duration({started_at:null} as Run)).toBe('Ещё не началось');
  expect(duration({started_at:'2026-11-16T10:00:00Z',finished_at:'2026-11-16T10:01:12Z'} as Run)).toBe('1 мин 12 с');
 });
});
describe('API errors',()=>{
 it('retains nested field validation details',async()=>{
  vi.stubGlobal('fetch',vi.fn().mockResolvedValue(new Response(JSON.stringify({name:['Обязательное поле.'],group_id:['Группа недоступна.']}),{status:400})));
  await expect(api('/projects',{})).rejects.toThrow('name: Обязательное поле. · group_id: Группа недоступна.');
 });
 it('preserves conflict details and status when creating a run',async()=>{
  vi.stubGlobal('fetch',vi.fn().mockResolvedValue(new Response(JSON.stringify({detail:'Idempotency key is already bound to another request'}),{status:409})));
  await expect(startRun('project','snapshot','key')).rejects.toMatchObject({status:409,message:'Idempotency key is already bound to another request'});
 });
 it('handles non-JSON size rejection',async()=>{
  vi.stubGlobal('fetch',vi.fn().mockResolvedValue(new Response('too large',{status:413})));
  await expect(api('/projects',{})).rejects.toEqual(new ApiError('Размер загрузки превышает допустимый лимит.',413));
 });
 it('does not display internal server diagnostics',async()=>{
  vi.stubGlobal('fetch',vi.fn().mockResolvedValue(new Response(JSON.stringify({detail:'internal database trace'}),{status:500})));
  await expect(api('/projects')).rejects.toThrow('Сервис недоступен. Повторите запрос позже.');
 });
});
