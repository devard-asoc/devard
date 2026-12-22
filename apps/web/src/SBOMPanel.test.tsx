import {renderToStaticMarkup} from 'react-dom/server';
import {expect, it} from 'vitest';
import type {SBOMSummary} from '../../../packages/contracts/client';
import {InventorySummary, InventoryVersion} from './SBOMPanel';

const data: SBOMSummary = {
  id: 'summary', run_id: 'run', artifact_id: 'report', spec_version: '1.7', component_count: 7,
  coverage: 'partial', warnings: ['unresolved_components'], provenance: {scanner: 'syft'},
};

it('counts components once when both the version and the package identifier are absent', () => {
  const output = renderToStaticMarkup(<InventorySummary data={{
    ...data, unresolved_component_count: 5, unresolved_version_count: 5, missing_purl_count: 3,
  }}/>);
  expect(output).toContain('5 из 7');
  expect(output).toContain('Без точной версии — 5');
  expect(output).toContain('(PURL) — 3');
  expect(output).not.toContain('8 из');
  expect(output).not.toContain('У части компонентов');
});

it('distinguishes external evidence and older inventories without detailed counts', () => {
  const output = renderToStaticMarkup(<InventorySummary data={{
    ...data, provenance: {scanner: 'external-import', original_format: 'SPDX-2.3'},
  }}/>);
  expect(output).toContain('Импортированный SBOM · SPDX-2.3');
  expect(output).toContain('У части компонентов');
  expect(output).not.toContain('Syft');
});

it.each([
  ['range', '[1,2)', 'Ограничение версии'],
  ['placeholder', 'UNKNOWN', 'Не определена'],
  ['variable', '${revision}', 'Переменная без значения'],
  ['reported', '1.2.3', '1.2.3'],
] as const)('displays %s without inventing a package version', (version_status, version, label) => {
  const output = renderToStaticMarkup(<InventoryVersion component={{
    id: 'c', name: 'lib', ref: 'ref', purl: null, licenses: [], version_status, version,
  }}/>);
  expect(output).toContain(label);
  expect(output).toContain(version);
});

it('explains why conflicting package versions prevent complete coverage', () => {
  const output = renderToStaticMarkup(<InventorySummary data={{
    ...data, warnings: ['inconsistent_package_version'], unresolved_component_count: 0,
  }}/>);
  expect(output).toContain('расходится с версией в отчёте');
  expect(output).not.toContain('inconsistent_package_version');
});
