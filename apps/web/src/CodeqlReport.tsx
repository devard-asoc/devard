import {msg} from './i18n';
import {useRef, useState} from 'react';

type Summary = {version: string, findings: number, completed: boolean};

function summarize(value: unknown): Summary {
  if (!value || typeof value !== 'object' || !('version' in value) || value.version !== '2.1.0'
      || !('runs' in value) || !Array.isArray(value.runs) || !value.runs.length) {
    throw new Error(msg("Выберите SARIF 2.1.0 с результатами CodeQL."));
  }
  const summaries = value.runs.map(run => {
    const driver = run?.tool?.driver;
    if (driver?.name !== 'CodeQL' || typeof driver.semanticVersion !== 'string'
        || !/^\d+\.\d+\.\d+([.-][A-Za-z0-9.-]+)?$/.test(driver.semanticVersion)
        || driver.semanticVersion.length > 60 || !Array.isArray(run.results)
        || !run.results.every((item: unknown) => item && typeof item === 'object'
          && 'message' in item && item.message && typeof item.message === 'object')) {
      throw new Error(msg("Не удалось прочитать результаты CodeQL."));
    }
    return {
      version: driver.semanticVersion, findings: run.results.length,
      completed: Array.isArray(run.invocations) && run.invocations.length > 0
        && run.invocations.every((item: {executionSuccessful?: boolean} | null) => item?.executionSuccessful === true),
    };
  });
  return {
    version: [...new Set(summaries.map(run => run.version))].join(', '),
    findings: summaries.reduce((count, run) => count + run.findings, 0),
    completed: summaries.every(run => run.completed) && !(
      'properties' in value && value.properties && typeof value.properties === 'object'
      && 'asocUncoveredLanguages' in value.properties && Array.isArray(value.properties.asocUncoveredLanguages)
      && value.properties.asocUncoveredLanguages.length > 0
    ),
  };
}

export function CodeqlReport() {
  const [result,setResult] = useState<Summary | null>(null);
  const [error,setError] = useState('');
  const sequence = useRef(0);
  async function select(file?: File) {
    const current = ++sequence.current;
    setResult(null);
    setError('');
    if (!file) return;
    try {
      if (file.size > 20 * 1024 * 1024) throw new Error(msg("Максимальный размер отчёта — 20 МиБ."));
      const summary = summarize(JSON.parse(await file.text()));
      if (current === sequence.current) setResult(summary);
    } catch (err) {
      if (current === sequence.current) setError(err instanceof SyntaxError ? msg("Некорректный JSON.") : String((err as Error).message));
    }
  }
  return <div>
    <label>{msg("Локальный отчёт CodeQL (SARIF)")}
      <input type="file" accept=".sarif,.json" onChange={e => void select(e.currentTarget.files?.[0])}/>
    </label>
    {result && <p role="status">CodeQL {result.version} {msg("· Находок в отчёте:")} {result.findings} · {result.completed ? msg("Анализ завершён по данным отчёта") : msg("Завершение анализа не подтверждено")}</p>}
    {error && <p role="alert">{error}</p>}
  </div>;
}
