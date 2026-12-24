import {msg} from './i18n';
import {gitlabSourceLink, type SourceJump} from './findingSourceLink';
import {useLayoutEffect, useRef, useState} from 'react';
import {FindingLineHistory} from './FindingLineHistory';
import type {Occurrence} from '../../../packages/contracts/client';

// Keep stored evidence intact. Make direction controls explicit in the viewer.
const directionControl = /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/u;
function visibleText(value:string) {
 return value.replace(new RegExp(directionControl, 'gu'), c => '⟦U+'+c.charCodeAt(0).toString(16).toUpperCase().padStart(4,'0')+'⟧');
}

function Highlight({line}:{line:string}) {
 const tokens=visibleText(line).split(/("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\/.*$|#.*$|\b(?:FROM|WORKDIR|USER|RUN|CMD|HEALTHCHECK|COPY|ENV|import|from|def|class|return|if|else|const|let|function|export|public|private|void|new|true|false|null|None|async|await|SELECT|WHERE)\b|\b\d+\b)/g);
 return <>{tokens.map((token,index)=><span key={index} className={/^["']/.test(token)?'syntax-string':/^(\/\/|#)/.test(token)?'syntax-comment':/^\d+$/.test(token)?'syntax-number':index%2?'syntax-keyword':undefined}>{token}</span>)}</>;
}
export function SourceCode({path,occurrence,findingId,anchor,jump,flagged=false}:{
 anchor?:string; jump?:SourceJump|null; flagged?:boolean;path:string;occurrence:Occurrence;findingId?:string}) {
 const [open,setOpen]=useState(true);const [copy,setCopy]=useState('');
 const source=occurrence.source_context;
 const start=occurrence.location.start_line;
 const end=occurrence.location.end_line??start;
 const lines=source?.lines??(occurrence.snippet??'').split('\n');
 const displayPath=visibleText(path);
 const hasControls=path!==displayPath || lines.some(line=>directionControl.test(line));
 const first=source?.start_line??start;
 const before=source&&start!=null?Math.max(0,start-source.start_line):0;
 const after=source&&end!=null?Math.max(0,source.start_line+source.lines.length-1-end):0;
 const link=gitlabSourceLink(occurrence,path);
 const section=useRef<HTMLElement>(null);
 useLayoutEffect(()=>{
  if(!jump || anchor!==jump.anchor) return;
  setOpen(true);
  const frame=requestAnimationFrame(()=>{
   const target=section.current?.querySelector<HTMLElement>('.source-line.vulnerable') ?? section.current;
   target?.focus({preventScroll:true});
   target?.scrollIntoView({block:'center',inline:'nearest'});
  });
  return ()=>cancelAnimationFrame(frame);
 },[anchor,jump]);
 async function copyPath(){try{await navigator.clipboard.writeText(path);setCopy("Путь скопирован");}catch{setCopy("Не удалось скопировать путь");}}
 return <section ref={section} id={anchor} tabIndex={-1} className="source-file" data-snapshot-id={occurrence.snapshot_id} aria-label={(msg("Исходный код") + " ")+displayPath}>
  <header className="source-file-header"><button type="button" className="ghost source-toggle" aria-expanded={open} aria-label={open?msg("Свернуть код"):msg("Развернуть код")} onClick={()=>setOpen(!open)}>{open?'▾':'▸'}</button><strong title={displayPath}>{displayPath}</strong><button type="button" className="ghost" onClick={()=>void copyPath()} aria-label={msg("Скопировать путь")}>{msg("Копировать путь")}</button>{link&&<a href={link} target="_blank" rel="noreferrer">{msg("Открыть в GitLab ↗")}</a>}</header>
  <div className="source-caption"><span>{occurrence.provenance.scanner}{start!=null?(" " + msg("· строка") + " ")+start+(end!==start?'–'+end:''):''}</span><span>{source?source.total_lines+(" " + msg("строк в файле ·") + " ")+before+(" " + msg("до /") + " ")+after+(" " + msg("после")):msg("Сохранённый фрагмент")}</span>{start!=null&&<span className="source-legend">{flagged?msg("Участок для проверки выделен красным"):msg("! Уязвимый участок выделен красным")}</span>}<span role="status">{msg(copy)}</span></div>
  {findingId&&start!=null&&<FindingLineHistory id={findingId} snapshot={occurrence.snapshot_id} path={path} line={start}/>}
  {open&&hasControls&&<p className="source-context-notice">{msg("В тексте есть невидимые символы направления письма. Они показаны в виде ⟦U+…⟧.")}</p>}
  {open&&source&&start==null&&<p className="source-context-notice">{msg("Сканер связал находку с файлом без точного номера строки. Показано начало файла.")}</p>}
  {open&&source&&start!=null&&before===0&&after===0&&<p className="source-context-notice">{msg("В проверенном файле")} {source.total_lines} {msg("строк. Весь доступный фрагмент входит в диапазон срабатывания сканера.")}</p>}
  {open&&!source&&occurrence.provenance.scanner!=='gitleaks'&&<p className="source-context-notice">{msg("Окружающие строки недоступны в этом результате. Показан сохранённый сканером фрагмент.")}</p>}
  {open&&<div className="source-scroll" tabIndex={0} aria-label={msg("Код с номерами строк")}><table className="source-lines"><caption className="sr-only">{displayPath}, {flagged?msg("участок для проверки"):msg("уязвимый участок")} {start??msg("без номера строки")}</caption><tbody>{lines.map((line,index)=>{const number=first==null?null:first+index;const marked=number!=null&&start!=null&&number>=start&&number<=(end??start);return <tr key={index} tabIndex={marked?-1:undefined} className={marked?'source-line vulnerable':'source-line'}><td className="source-gutter">{number??'·'}</td><td className="source-marker" aria-label={marked?(flagged?msg("Строка для проверки"):msg("Уязвимая строка")):undefined}>{marked?'!':''}</td><td><pre data-testid="snippet"><code><Highlight line={line}/>{line===''?' ':''}</code></pre></td></tr>;})}</tbody></table></div>}
  {open&&source&&source.start_line+source.lines.length-1===source.total_lines&&<div className="source-boundary">{msg("Конец файла")}{end!=null&&end>=source.total_lines?(flagged?(" " + msg("· После отмеченного участка строк нет")):(" " + msg("· После уязвимого участка строк нет"))):''}</div>}
 </section>;
}
