import {labelTable, msg} from './i18n';
// Keep explanations independent of report contents and raw process output.
const reportMessages: Record<string, string> = labelTable(() => ({
  report_validation_failed: msg("Devard не принял отчёт на этапе проверки. Точная причина не записана."),
  report_missing: msg("Devard не получил отчёт для проверки."),
  report_exit_unexpected: msg("Devard не принял отчёт из-за неожиданного кода завершения процесса."),
  report_hash_mismatch: msg("Контрольная сумма отчёта не совпадает с ожидаемой."),
  report_read_failed: msg("Devard не смог прочитать полученный отчёт."),
  report_exit_mismatch: msg("Содержимое отчёта не соответствует коду завершения процесса."),
  report_incomplete: msg("Инструмент не подтвердил полноту отчёта."),
  report_too_large: msg("Превышен предел размера отчёта."),
  report_unknown_file: msg("Отчёт ссылается на файл за пределами проверенного набора."),
  report_invalid_json: msg("При подготовке отчёта не удалось прочитать JSON."),
  report_preparation_failed: msg("Исполнитель не смог подготовить отчёт для передачи в Devard."),
  report_collection_failed: msg("Исполнитель не смог собрать отчёт."),
  report_format_invalid: msg("Формат отчёта не соответствует ожидаемому."),
  report_redaction_failed: msg("Исполнитель не смог скрыть конфиденциальные данные в отчёте."),
  report_packaging_failed: msg("Исполнитель не смог упаковать отчёт для передачи в Devard."),
  report_rejected: msg("Devard отклонил отчёт при загрузке."),
  report_rejected_400: msg("Devard отклонил запрос на загрузку отчёта (HTTP 400)."),
  report_rejected_413: msg("Размер отчёта превышает лимит загрузки (HTTP 413)."),
  report_rejected_422: msg("Devard не смог обработать загруженный отчёт (HTTP 422)."),
  report_upload_failed: msg("Исполнитель не получил подтверждение загрузки отчёта от Devard."),
}));

export function reportMessage(code: string) {
  return Object.hasOwn(reportMessages, code) ? reportMessages[code] : null;
}
