import {useEffect} from 'react';
import {useQueryClient} from '@tanstack/react-query';
import {terminal,type Run} from './api';

export function useRunEvents(projectId:string|undefined,runs:Run[]|undefined){
 const cache=useQueryClient();
 const ids=JSON.stringify((runs??[]).filter(r=>!terminal(r.status)&&r.status!=='pending').map(r=>r.id).sort());
 useEffect(()=>{
  if(typeof EventSource==='undefined')return;
  const seen=new Set<string>();
  const sources=(JSON.parse(ids) as string[]).map(id=>{
   const source=new EventSource(`/api/v1/scan-runs/${id}/events`,{withCredentials:true});
   source.onmessage=event=>{
    if(seen.has(event.lastEventId))return;
    seen.add(event.lastEventId);if(seen.size>1000)seen.delete(seen.values().next().value!);
    let message;
    try{message=JSON.parse(event.data);}catch{source.close();return;}
    // Replayed milestones need only one in-flight refresh for the open run.
    void cache.invalidateQueries({queryKey:['jobs',id]},{cancelRefetch:false});
    if(message?.type==='job.progress')return;
    void cache.invalidateQueries({queryKey:['run',id]},{cancelRefetch:false});
    void cache.invalidateQueries({queryKey:['runs',projectId]});
    void cache.invalidateQueries({queryKey:['overview',projectId]});
    void cache.invalidateQueries({queryKey:['activity']});
    void cache.invalidateQueries({queryKey:['findings',projectId]});
    if(terminal(message?.status))source.close();
   };
   source.addEventListener('access_revoked',()=>{
    source.close();
    cache.removeQueries({queryKey:['jobs',id]});
    cache.removeQueries({queryKey:['project',projectId]});
    void cache.invalidateQueries({queryKey:['projects']});
    window.location.assign('/');
   });
   // EventSource handles reconnect/Last-Event-ID; REST polling remains a fallback.
   return source;
  });
  return()=>sources.forEach(source=>source.close());
 },[cache,ids,projectId]);
}
