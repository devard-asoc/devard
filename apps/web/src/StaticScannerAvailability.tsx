import {msg} from './i18n';
import {CodeqlReport} from "./CodeqlReport";

export function StaticScannerAvailability() {
  return <details className="footnote"><summary>{msg("Доступность дополнительных движков")}</summary>
    <dl>
      <dt>{msg("CodeQL · внешний отчёт")}</dt><dd>{msg("Откройте ранее сохранённый SARIF для просмотра в браузере.")}<CodeqlReport/></dd>
      <dt>{msg("SonarScanner · мультиязычный анализ")}</dt><dd>{msg("Результат анализа SonarQube для точного GitLab-коммита доступен в карточке запуска при настроенной привязке. Для проекта с отдельным исполнителем можно проанализировать исходники поддерживаемых языков из снимка. Для многомодульной Java с внешними зависимостями включите в снимок скомпилированные классы Maven или Gradle.")}</dd>
    </dl>
  </details>;
}
