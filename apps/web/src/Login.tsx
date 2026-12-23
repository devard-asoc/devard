import {msg} from './i18n';
import {useState} from 'react';
import {useMutation,useQueryClient} from '@tanstack/react-query';
import {ApiError,signIn} from './api';
import './login.css';

export function Login({mode,oidc,expired=false}:{mode:string;oidc:boolean;expired?:boolean}){
 const [username,setUser]=useState('');const [password,setPassword]=useState('');const [visible,setVisible]=useState(false);const cache=useQueryClient();
 const login=useMutation({mutationFn:()=>signIn(username,password),onSuccess:()=>{setPassword('');return cache.invalidateQueries({queryKey:['session']});}});
 const error=login.error instanceof ApiError&&login.error.status===403?msg("Не удалось войти. Проверьте логин и пароль."):login.error?.message;
 return <main className="auth-page" id="login-main">
 <section className="auth-intro" aria-labelledby="auth-intro-title"><div className="eyebrow">{msg("APPLICATION SECURITY ORCHESTRATION")}</div><h1 id="auth-intro-title">{msg("Безопасность приложений.")}<br/><span>{msg("В одном пространстве.")}</span></h1><p>{msg("От первого сканирования до решения о выпуске. Код, зависимости и приложения — под контролем вашей команды.")}</p>
 <div className="auth-flow" aria-label={msg("Рабочий процесс Devard")}><div><span className="auth-flow-index">01</span><strong>{msg("Проекты")}</strong><small>{msg("Код и окружения")}</small></div><span className="auth-flow-arrow" aria-hidden="true">→</span><div><span className="auth-flow-index">02</span><strong>{msg("Анализ")}</strong><small>{msg("Единый реестр находок")}</small></div><span className="auth-flow-arrow" aria-hidden="true">→</span><div><span className="auth-flow-index">03</span><strong>{msg("Security Gate")}</strong><small>{msg("Контроль поставки")}</small></div></div>
 <div className="auth-scanners" aria-label={msg("Типы анализа")}><span>SAST</span><span>SCA</span><span>{msg("Secrets")}</span><span>DAST</span></div>
 </section>
 <section className="auth-card" aria-labelledby="auth-title"><div className="auth-card-heading"><span className="auth-lock" aria-hidden="true"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7"><rect x="5" y="10" width="14" height="11" rx="3"/><path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v3"/></svg></span><div><h2 id="auth-title">{msg("Вход в Devard")}</h2><p>{msg("Ваше рабочее пространство AppSec")}</p></div></div>
 {expired&&<p role="alert" className="notice">{msg("Сессия истекла. Войдите снова, чтобы продолжить.")}</p>}
 {mode==='local'&&<form onSubmit={e=>{e.preventDefault();if(!login.isPending)login.mutate();}} aria-busy={login.isPending}>
 <label htmlFor="devard-username">{msg("Логин")}</label><input id="devard-username" name="username" autoComplete="username" autoCapitalize="none" spellCheck={false} required maxLength={150} value={username} onChange={e=>setUser(e.target.value)} placeholder={msg("Ваш логин")} aria-describedby={error?'auth-error':undefined}/>
 <label htmlFor="devard-password">{msg("Пароль")}</label><div className="auth-password"><input id="devard-password" name="password" type={visible?'text':'password'} autoComplete="current-password" required maxLength={4096} value={password} onChange={e=>setPassword(e.target.value)} aria-describedby={error?'auth-error':undefined}/><button className="auth-reveal" type="button" aria-label={visible?msg("Скрыть пароль"):msg("Показать пароль")} aria-pressed={visible} onClick={()=>setVisible(v=>!v)}><svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" aria-hidden="true"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/>{visible&&<path d="m3 3 18 18"/>}</svg></button></div>
 {error&&<p className="error" id="auth-error" role="alert">{error}</p>}
 <button className="auth-submit" disabled={login.isPending} type="submit">{login.isPending?msg("Вход…"):msg("Войти в Devard")}<span aria-hidden="true">→</span></button></form>}
 {oidc&&<>{mode==='local'&&<div className="auth-divider"><span>{msg("или")}</span></div>}<a className="auth-sso" href="/api/v1/auth/oidc/login">{msg("Войти через единый вход")} <span aria-hidden="true">↗</span></a><p className="auth-sso-note">{msg("Через корпоративного провайдера SSO")}</p></>}
 <p className="auth-access-note">{msg("Доступ к пространству предоставляет администратор.")}</p>
 </section><footer className="auth-footer"><span>Devard ASOC</span><span>{msg("Проекты · Анализ · Управление рисками")}</span></footer>
 </main>;
}
