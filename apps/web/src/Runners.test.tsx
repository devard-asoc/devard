import {QueryClient, QueryClientProvider} from '@tanstack/react-query';
import {renderToStaticMarkup} from 'react-dom/server';
import {expect, it} from 'vitest';
import {Runners} from './Runners';

function registry(admission:string, canDecide:boolean, canManage:boolean) {
  const project = {id:'p', name:'Fixture', permissions:[], organization_id:'o', group_id:null,
    sources:[], technology_stack:'', team_name:''};
  const client = new QueryClient();
  client.setQueryData(['runners', project.id], {
    can_register:false, can_manage:canManage,
    results:[{id:'r', name:'DAST Runner', scanners:['zap'], created_by:'owner',
      admission, can_decide:canDecide, requires_security_approval:true, usable:false}],
  });
  return renderToStaticMarkup(
    <QueryClientProvider client={client}><Runners project={project}/></QueryClientProvider>
  );
}

it('shows that an unbound registration has no machine and no approval controls',()=>{
  const page = registry('unbound',false,true);
  expect(page).toContain('Машина не подключена');
  expect(page).not.toContain('Допустить к заданиям');
  expect(page).not.toContain('Отозвать исполнителя');
});

it('separates approval and credential management actions',()=>{
  const approver = registry('pending',true,false);
  expect(approver).toContain('Допустить к заданиям');
  expect(approver).toContain('Отклонить подключение');
  expect(approver).not.toContain('Отозвать исполнителя');
  const manager = registry('pending',false,true);
  expect(manager).toContain('Ожидает решения Security Approver');
  expect(manager).not.toContain('Допустить к заданиям');
  expect(manager).toContain('Отозвать исполнителя');
});
