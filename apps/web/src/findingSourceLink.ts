import type {Occurrence} from '../../../packages/contracts/client';

export type SourceJump = {anchor: string};

export function sourceAnchor(id: string) {
  return 'finding-source-' + encodeURIComponent(id);
}

export function hasLocalSource(o: Occurrence) {
  if (['grype', 'trivy'].includes(o.provenance.scanner)) return false;
  return !!o.source_context?.lines.length || (o.provenance.scanner !== 'gitleaks' && !!o.snippet);
}

export function sourceRange(start: number | null, end: number | null) {
  if (!start || !Number.isSafeInteger(start) || start < 1) return '';
  return String(start) + (end && Number.isSafeInteger(end) && end > start ? '–' + end : '');
}

// Use the repository and immutable revision saved by the import, never a
// branch name or an arbitrary URL from a scanner message.
export function gitlabSourceLink(o: Occurrence, path: string) {
  const {source_kind, gitlab_web_url: base, commit_sha: commit, scanner} = o.provenance;
  if (source_kind !== 'gitlab' || typeof base !== 'string' || !/^https?:\/\//i.test(base) ||
      typeof commit !== 'string' || !/^[\da-f]{40}$/i.test(commit) ||
      (o.snippet === undefined && !o.source_context) ||
      ['gitleaks', 'trivy', 'grype'].includes(scanner)) return null;
  if (!path || /[\x00-\x1f\x7f\\]/.test(path) || /[\s\\?#@]/.test(base)) return null;
  const segments = path.split('/');
  if (segments.some(part => !part || part === '.' || part === '..')) return null;
  try {
    const url = new URL(base);
    const local = url.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(url.hostname);
    if (!(local || url.protocol === 'https:') || url.username || url.password) return null;
    const repo = base.replace(/\/+$/, '');
    const parts = repo.slice(repo.indexOf('://') + 3).split('/');
    if (parts.length < 3 || parts.slice(1).some(s => !/^[\w.-]+$/.test(s) || s === '.' || s === '..')) return null;
    const range = sourceRange(o.location.start_line, o.location.end_line);
    return repo + '/-/blob/' + commit + '/' + segments.map(encodeURIComponent).join('/') +
      (range ? '#L' + range.replace('–', '-') : '');
  } catch {
    return null;
  }
}
