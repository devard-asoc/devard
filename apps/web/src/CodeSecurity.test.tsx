import {renderToStaticMarkup} from 'react-dom/server';
import {MemoryRouter} from 'react-router-dom';
import {expect, it} from 'vitest';
import {CodeSecurity, SastFilter, updateFilters} from './CodeSecurity';

it('keeps active project counts separate from the most recent coverage', () => {
  const html = renderToStaticMarkup(<MemoryRouter>
    <CodeSecurity projectId="project" runId="latest" rows={[
      {scanner:'semgrep', priority:2, medium_low:1, review:5, quality:0, latest_coverage:'limited'},
      {scanner:'codeql', priority:0, medium_low:3, review:0, quality:23, latest_coverage:'no_job'},
    ]}/>
  </MemoryRouter>);
  expect(html).toContain('Semgrep · High и Critical · 2');
  expect(html).toContain('CodeQL · Качество кода · 23');
  expect(html).toContain('Ограниченный профиль');
  expect(html).toContain('Не запускался');
  expect(html).not.toContain('Полное покрытие');
  expect(html).toContain('/scan-runs/latest');
  for (const scanner of ['semgrep', 'codeql']) {
    for (const key of ['priority', 'medium_low', 'review', 'quality']) {
      expect(html).toContain('source=sast&amp;scanner=' + scanner + '&amp;active_only=true&amp;sast_focus=' + key);
    }
  }
  expect(renderToStaticMarkup(<CodeSecurity projectId="old"/>)).toBe('');
});

it('preserves the run, currently selected SAST scanner and search but resets stale cursors', () => {
  const original = new URLSearchParams('cursor=p&run_id=r&q=test&scanner=codeql&severity=info');
  const result = updateFilters(original, 'sast_focus', 'priority');
  expect(Object.fromEntries(result)).toEqual({
    run_id:'r', q:'test', scanner:'codeql', source:'sast', sast_focus:'priority',
  });
  expect(original.has('cursor')).toBe(true);
  const different = updateFilters(result, 'scanner', 'trivy');
  expect(different.has('source')).toBe(false);
  expect(different.has('sast_focus')).toBe(false);
  expect(updateFilters(different, 'sast_focus', 'quality').has('scanner')).toBe(false);
  const changed = updateFilters(result, 'source', 'sca');
  expect(changed.has('scanner')).toBe(false);
  expect(changed.has('sast_focus')).toBe(false);
  expect(updateFilters(result, 'scanner', 'semgrep').get('sast_focus')).toBe('priority');
  expect(updateFilters(result, 'sast_focus', '').has('sast_focus')).toBe(false);
});

it('announces the selected group without using color alone', () => {
  const html = renderToStaticMarkup(<SastFilter value="review" onChange={() => {}}/>);
  expect(html).toContain('aria-pressed="true">На проверку');
  expect(html.match(/aria-pressed="true"/g)).toHaveLength(1);
});
