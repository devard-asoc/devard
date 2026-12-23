import {renderToStaticMarkup} from 'react-dom/server';
import {expect, it} from 'vitest';
import type {GateEvaluation} from '../../../packages/contracts/client';
import {SastGate} from './SastGate';

const complete = {status: 'succeeded', coverage: 'complete'};
const render = (inputs: GateEvaluation['inputs']) =>
  renderToStaticMarkup(<SastGate inputs={inputs} reasons={[]}/>);

it('distinguishes unavailable, unscheduled and missing CodeQL from a complete scan', () => {
  expect(render({codeql_plan: 'not_applicable'})).toContain('Неприменим');
  expect(render({codeql_plan: 'not_configured'})).toContain('Не настроен');
  expect(render({codeql_plan: 'scheduled'})).toContain('CodeQL</dt><dd>Нет обязательного задания');
  expect(render({codeql_plan: 'unspecified'})).not.toContain('Полное покрытие');
  expect(render({jobs: [{...complete, scanner: 'codeql'}]})).toContain('CodeQL</dt><dd>Полное покрытие');
});

it('shows restricted profiles even when jobs claim complete coverage', () => {
  const html = render({jobs: [
    {...complete, scanner: 'semgrep', limited_scope: true},
    {...complete, scanner: 'codeql', uncovered_languages: true},
  ]});
  expect(html).toContain('Часть языков пропущена');
  expect(html).toContain('Выбраны отдельные правила');
  expect(html).not.toContain('Полное покрытие');
});
