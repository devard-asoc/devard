import {msg} from './i18n';
import {useState} from 'react';
import {useMutation,useQueryClient} from '@tanstack/react-query';
import {api,type Project} from './api';

export function ExternalInventory({project}:{project:Project}) {
 const [file,setFile]=useState<File|null>(null);
 const [key,setKey]=useState(crypto.randomUUID());
 const cache=useQueryClient();
 const imported=useMutation({mutationFn:()=>{
  if(!file)throw new Error(msg("Выберите SBOM"));
  const data=new FormData();data.set('sbom',file);
  return api<{id:string;status:string}>(`/projects/${project.id}/sbom-imports`,data,'POST',{'Idempotency-Key':key});
 },onSuccess:()=>{void cache.invalidateQueries({queryKey:['activity']});void cache.invalidateQueries({queryKey:['overview',project.id]});}});
 return <section className="card"><h2>{msg("Внешний SBOM")}</h2><p className="muted">{msg("CycloneDX 1.4–1.7 или SPDX 2.2/2.3 JSON · до 20 MiB. Grype и подключённый Trivy проверят компоненты в общей очереди. Результаты попадут в Findings.")}</p><p className="notice">{msg("Gate этого запуска оценивает импортированный состав зависимостей. Полнота исходного SBOM зависит от его производителя; SAST и Secrets оцениваются в запуске исходников.")}</p><form onSubmit={e=>{e.preventDefault();imported.mutate();}}><label>SBOM JSON<input type="file" accept=".json,application/json" disabled={!project.permissions.includes('scan:run:static')} onChange={e=>{setFile(e.target.files?.[0]??null);setKey(crypto.randomUUID());imported.reset();}}/></label><button disabled={!file||imported.isPending}>{imported.isPending?msg("Импортируем…"):msg("Импортировать и проверить")}</button></form>{imported.error&&<p role="alert" className="error">{imported.error.message}</p>}{imported.data&&<p className="success">{msg("Инвентарь принят.")} <a href={'/scan-runs/'+imported.data.id}>{msg("Открыть запуск →")}</a></p>}</section>;
}
