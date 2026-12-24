import {describe, expect, it} from 'vitest';
import type {Occurrence} from '../../../packages/contracts/client';
import {gitlabSourceLink, sourceAnchor, sourceRange} from './findingSourceLink';

const commit = 'ab12'.repeat(10);
const repo = 'https://gitlab.example.invalid:8443/team/sub-group/my.repo';
const occurrence: Occurrence = {
  id: 'match-1', snapshot_id: 'snapshot-1', snippet: 'placeholder',
  provenance: {source_kind: 'gitlab', scanner: 'checkov', gitlab_web_url: repo + '/', commit_sha: commit},
  location: {start_line: 4, end_line: 7},
};

describe('finding source links', () => {
  it('pins the imported commit, encodes individual path segments and selects the exact lines', () => {
    expect(gitlabSourceLink(occurrence, 'config files/例 #1?.yaml')).toBe(
      repo + '/-/blob/' + commit + '/config%20files/%E4%BE%8B%20%231%3F.yaml#L4-7');
    expect(sourceRange(4, 7)).toBe('4–7');
    expect(sourceAnchor('match/1#2')).toBe('finding-source-match%2F1%232');
  });

  it('uses only reliable line numbers and never invents a position for a file-only result', () => {
    for (const end of [null, 4, 2, 7.5]) {
      const location = {start_line: 4, end_line: end};
      expect(sourceRange(4, end)).toBe('4');
      expect(gitlabSourceLink({...occurrence, location}, 'cfg')).toBe(repo + '/-/blob/' + commit + '/cfg#L4');
    }
    for (const start of [null, 0, -1, 2.5, Number.MAX_SAFE_INTEGER + 1]) {
      const location = {start_line: start, end_line: 7};
      expect(sourceRange(start, 7)).toBe('');
      expect(gitlabSourceLink({...occurrence, location}, 'cfg')).toBe(repo + '/-/blob/' + commit + '/cfg');
    }
  });

  it('requires source access and accepts stored context without a snippet', () => {
    const restricted = {...occurrence, snippet: undefined};
    expect(gitlabSourceLink(restricted, 'cfg')).toBeNull();
    const source_context = {start_line: 4, lines: ['a', 'b', 'c', 'd'], total_lines: 7};
    expect(gitlabSourceLink({...restricted, source_context}, 'cfg')).toContain('/cfg#L4-7');
  });

  it.each(['gitleaks', 'grype', 'trivy'])('does not link to unmasked or non-file evidence for %s', scanner => {
    const provenance = {...occurrence.provenance, scanner};
    expect(gitlabSourceLink({...occurrence, provenance}, 'cfg')).toBeNull();
  });

  it('rejects other origins, moving refs, non-repository addresses and ambiguous paths', () => {
    const link = (override: Record<string, string>) =>
      gitlabSourceLink({...occurrence, provenance: {...occurrence.provenance, ...override}}, 'cfg');
    expect(link({source_kind: 'zip'})).toBeNull();
    for (const ref of ['main', 'a'.repeat(39), 'g'.repeat(40), commit + '/extra']) {
      expect(link({commit_sha: ref})).toBeNull();
    }
    for (const base of ['javascript:alert(1)', 'http://example.invalid/a/b', 'https://user@example.invalid/a/b',
      'https:example.invalid/a/b', 'https:/example.invalid/a/b',
      'https://example.invalid/a', repo + '?q=1', repo + '#ref', repo + '/../other']) {
      expect(link({gitlab_web_url: base})).toBeNull();
    }
    for (const path of ['', '/root', '../cfg', './cfg', 'dir//cfg', 'dir/../cfg', 'dir\\cfg', 'cfg\n']) {
      expect(gitlabSourceLink(occurrence, path)).toBeNull();
    }
  });
});
