import {localeTag, msg} from './i18n';
import {useState} from 'react';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {api} from './api';
type Comment={id:string;author:string;body:string;created_at:string};
export function FindingComments({findingId}:{findingId:string}){
 const [body,setBody]=useState('');const [offset,setOffset]=useState(0);const cache=useQueryClient();
 const key=['finding-comments',findingId];
 const query=useQuery({queryKey:[...key,offset],queryFn:()=>api<{items:Comment[];total:number;can_comment:boolean}>(`/findings/${findingId}/comments?offset=${offset}`)});
 const save=useMutation({mutationFn:()=>api(`/findings/${findingId}/comments`,{body}),onSuccess:async()=>{setBody('');setOffset(0);await cache.invalidateQueries({queryKey:key});}});
 return <section className="card"><h2>{msg("Обсуждение находки")}</h2><p className="muted">{msg("Комментарии доступны участникам проекта. Они не меняют триаж или Security Gate. Не добавляйте пароли и токены.")}</p>{query.data?.can_comment&&<form onSubmit={e=>{e.preventDefault();save.mutate();}}><label>{msg("Комментарий")}<textarea required maxLength={10000} value={body} onChange={e=>setBody(e.target.value)}/></label><button disabled={save.isPending||!body.trim()}>{msg("Добавить комментарий")}</button></form>}{(query.error||save.error)&&<p role="alert">{(query.error||save.error)?.message}</p>}{query.isPending?<p>{msg("Загрузка…")}</p>:query.data?.items.length===0?<p>{msg("Комментариев пока нет.")}</p>:query.data?.items.map(c=><article key={c.id}><strong>{c.author}</strong> · <time dateTime={c.created_at}>{new Date(c.created_at).toLocaleString(localeTag)}</time><p style={{whiteSpace:'pre-wrap',overflowWrap:'anywhere'}}>{c.body}</p></article>)}{query.data&&query.data.total>50&&<p><button disabled={!offset} onClick={()=>setOffset(Math.max(0,offset-50))}>{msg("Новые")}</button> {offset+1}–{Math.min(offset+50,query.data.total)} {msg("из")} {query.data.total} <button disabled={offset+50>=query.data.total} onClick={()=>setOffset(offset+50)}>{msg("Предыдущие")}</button></p>}</section>;
}
