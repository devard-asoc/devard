import {defaultLanguage, msg, savedLanguage, selectLanguage, useLanguage} from './i18n';
import {LanguageMenu} from './LanguageMenu';
import React, {useEffect,useState} from 'react';
import {createRoot} from 'react-dom/client';
import {BrowserRouter,Link,Route,Routes,useParams} from 'react-router-dom';
import {QueryClient,QueryClientProvider,useQuery,useQueryClient} from '@tanstack/react-query';
import {session} from './api';
import {Login} from './Login';
import {Projects} from './Projects';
import {FindingContent} from './FindingContent';
import {Workspace} from './Workspace';
import {Shell} from './Shell';
import {ProfilePage} from './ProfilePage';
import {SystemAdmin} from './SystemAdmin';
import {GroupsPage} from './GroupsPage';
import {RunPage} from './RunPage';
import './style.css';
import './header.css';
const client=new QueryClient({defaultOptions:{queries:{retry:1,refetchOnWindowFocus:false}}});
function ErrorBox({error}:{error:unknown}){return error?<p className="error" role="alert">{error instanceof Error?error.message:msg("Не удалось загрузить данные")}</p>:null;}
function App(){
 useLanguage();
 const cache=useQueryClient();
 const [expired,setExpired]=useState(false);
 const auth=useQuery({queryKey:['session'],queryFn:session,refetchInterval:60000,refetchOnWindowFocus:true});
 useEffect(()=>{
  const onExpired=()=>{
   setExpired(true);
   cache.setQueryData<Awaited<ReturnType<typeof session>>>(['session'],previous=>previous?{...previous,authenticated:false}:previous);
   void cache.cancelQueries({predicate:query=>query.queryKey[0]!=='session'}).then(()=>cache.removeQueries({predicate:query=>query.queryKey[0]!=='session'}));
   void cache.invalidateQueries({queryKey:['session']});
  };
  window.addEventListener('appsec:authentication-required',onExpired);
  return ()=>window.removeEventListener('appsec:authentication-required',onExpired);
 },[cache]);
 useEffect(()=>{if(auth.data?.authenticated)setExpired(false);},[auth.data?.authenticated]);
 if(auth.isPending)return <main>{msg("Подключение…")}</main>;
 if(auth.isError)return <main><LanguageMenu/><ErrorBox error={auth.error}/><button onClick={()=>auth.refetch()}>{msg("Повторить")}</button></main>;
 return <>{!auth.data.authenticated&&<header className="login-header"><Link className="brand" to="/" aria-label="Devard ASOC"><span className="devard-mark" aria-hidden="true"><img src="/brand/devard-logo.svg" alt=""/></span><span className="brand-word">Devard <small>ASOC</small></span></Link><LanguageMenu/></header>}{auth.data.authenticated?<Shell><Routes><Route path="/admin" element={<SystemAdmin/>}/><Route path="/profile" element={<ProfilePage/>}/><Route path="/" element={<Projects/>}/><Route path="/projects/:id" element={<Workspace/>}/><Route path="/projects/:id/:tab" element={<Workspace/>}/><Route path="/groups" element={<GroupsPage/>}/><Route path="/scan-runs/:id" element={<RunPage/>}/><Route path="/findings/:id" element={<FindingPage/>}/><Route path="*" element={<main><h1>{msg("Страница не найдена")}</h1><Link to="/">{msg("К проектам")}</Link></main>}/></Routes></Shell>:<Login mode={auth.data.auth_mode} oidc={auth.data.oidc_enabled} expired={expired}/>}</>;
}
function FindingPage(){const {id}=useParams();return <main><Link className="back" to="/">{msg("← Проекты")}</Link><FindingContent id={id!}/></main>;}
void selectLanguage(savedLanguage(), false)
  .catch(() => selectLanguage(defaultLanguage, false))
  .then(() => {
    createRoot(document.getElementById('root')!).render(<React.StrictMode><QueryClientProvider client={client}><BrowserRouter><App/></BrowserRouter></QueryClientProvider></React.StrictMode>);
  });
