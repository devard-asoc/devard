import {msg} from './i18n';
import {useState} from 'react';
import {useMutation} from '@tanstack/react-query';
import {api} from './api';

export function ChangePassword(){
 const [current,setCurrent]=useState('');const [password,setPassword]=useState('');const [confirmation,setConfirmation]=useState('');const [saved,setSaved]=useState(false);
 const change=useMutation({mutationFn:()=>api('/me/password',{current_password:current,new_password:password}),onSuccess:()=>{setCurrent('');setPassword('');setConfirmation('');setSaved(true);}});
 return <section className="card"><h2>{msg("Изменить пароль")}</h2><p className="muted">{msg("Минимум 16 символов. После изменения другие сессии потребуют повторного входа.")}</p><form onSubmit={e=>{e.preventDefault();setSaved(false);if(password===confirmation)change.mutate();}}>
 <label>{msg("Текущий пароль")}<input type="password" autoComplete="current-password" required maxLength={256} value={current} onChange={e=>{setSaved(false);setCurrent(e.target.value);}}/></label>
 <label>{msg("Новый пароль")}<input type="password" autoComplete="new-password" required minLength={16} maxLength={256} value={password} onChange={e=>{setSaved(false);setPassword(e.target.value);}}/></label>
 <label>{msg("Повторите новый пароль")}<input type="password" autoComplete="new-password" required maxLength={256} value={confirmation} onChange={e=>setConfirmation(e.target.value)}/></label>
 {confirmation&&password!==confirmation&&<p role="alert" className="error">{msg("Пароли не совпадают")}</p>}
 {change.error&&<p role="alert" className="error">{change.error.message}</p>}
 <button disabled={change.isPending||password!==confirmation}>{change.isPending?msg("Сохранение…"):msg("Изменить пароль")}</button>
 {saved&&<p role="status" className="success">{msg("Пароль изменён. Текущая сессия сохранена.")}</p>}
 </form></section>;
}
