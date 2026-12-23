import {msg} from './i18n';
import {useState} from 'react';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {ScanJournal} from './ScanJournal';
import {api,type Project} from './api';
export function RegistryInventory({project}:{project:Project}) {
 const cache=useQueryClient();
 const [reference,setReference]=useState('');const [platform,setPlatform]=useState('linux/arm64');const [key,setKey]=useState(crypto.randomUUID());
 const images=useQuery({queryKey:['registry-imports',project.id],queryFn:()=>api<{registry_hosts:string[];results:{id:string;reference:string;status:string;run_id:string|null;diagnostic_code:string}[]}>(`/projects/${project.id}/registry-imports`),refetchInterval:5000});
 const start=useMutation({mutationFn:()=>api(`/projects/${project.id}/registry-imports`,{reference,platform},'POST',{'Idempotency-Key':key}),onSuccess:()=>cache.invalidateQueries({queryKey:['registry-imports',project.id]})});
 return <section className="card"><h2>{msg("Образ из registry")}</h2><p className="muted">{msg("Все слои образа → Syft SBOM → Grype / Trivy → Findings. Анализируется содержимое образа; приложение из него не запускается.")}</p><form onSubmit={e=>{e.preventDefault();start.mutate();}}><label>{msg("Образ с точным digest")}<input required placeholder="docker.io/library/alpine@sha256:…" value={reference} onChange={e=>{setReference(e.target.value);setKey(crypto.randomUUID());start.reset();}}/></label><label>{msg("Платформа")}<select value={platform} onChange={e=>{setPlatform(e.target.value);setKey(crypto.randomUUID());}}><option>linux/arm64</option><option>linux/amd64</option></select></label><small>{msg("Registry:")} {images.data?.registry_hosts.join(', ')}</small><button disabled={start.isPending||!reference||!project.permissions.includes('scan:run:static')}>{msg("Проверить образ")}</button></form>{(images.error||start.error)&&<p role="alert" className="error">{(images.error||start.error)?.message}</p>}<ul>{images.data?.results.map(row=><li key={row.id}><code>{row.reference}</code><p>{row.status}{row.diagnostic_code&&' · '+row.diagnostic_code} {row.run_id&&<a href={'/scan-runs/'+row.run_id}>{msg("Открыть SCA →")}</a>}</p>
   {project.permissions.includes('logs:read') && <ScanJournal endpoint={'/projects/'+project.id+'/registry-imports/'+row.id+'/journal'} active={['queued','running'].includes(row.status)} compact/>}
 </li>)}</ul></section>;
}
