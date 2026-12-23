// Keep explanations independent of report contents and raw process output.
const reportMessages: Record<string, string> = {
  report_validation_failed: 'Devard не принял отчёт на этапе проверки. Точная причина не записана.',
  report_missing: 'Devard не получил отчёт для проверки.',
  report_exit_unexpected: 'Devard не принял отчёт из-за неожиданного кода завершения процесса.',
  report_hash_mismatch: 'Контрольная сумма отчёта не совпадает с ожидаемой.',
  report_read_failed: 'Devard не смог прочитать полученный отчёт.',
  report_exit_mismatch: 'Содержимое отчёта не соответствует коду завершения процесса.',
  report_incomplete: 'Инструмент не подтвердил полноту отчёта.',
  report_too_large: 'Превышен предел размера отчёта.',
  report_unknown_file: 'Отчёт ссылается на файл за пределами проверенного набора.',
  report_invalid_json: 'При подготовке отчёта не удалось прочитать JSON.',
  report_preparation_failed: 'Исполнитель не смог подготовить отчёт для передачи в Devard.',
  report_collection_failed: 'Исполнитель не смог собрать отчёт.',
  report_format_invalid: 'Формат отчёта не соответствует ожидаемому.',
  report_redaction_failed: 'Исполнитель не смог скрыть конфиденциальные данные в отчёте.',
  report_packaging_failed: 'Исполнитель не смог упаковать отчёт для передачи в Devard.',
  report_rejected: 'Devard отклонил отчёт при загрузке.',
  report_rejected_400: 'Devard отклонил запрос на загрузку отчёта (HTTP 400).',
  report_rejected_413: 'Размер отчёта превышает лимит загрузки (HTTP 413).',
  report_rejected_422: 'Devard не смог обработать загруженный отчёт (HTTP 422).',
  report_upload_failed: 'Исполнитель не получил подтверждение загрузки отчёта от Devard.',
};

export function reportMessage(code: string) {
  return Object.hasOwn(reportMessages, code) ? reportMessages[code] : null;
}
