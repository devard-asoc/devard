"""Russian renderings of published MITRE CWE and FIRST CVSS metric values."""

IMPACT = {
    "Alter Execution Logic": "Изменение логики выполнения",
    "Bypass Protection Mechanism": "Нарушение работы защитных механизмов",
    "DoS: Amplification": "Отказ в обслуживании из-за усиления нагрузки",
    "DoS: Crash, Exit, or Restart": "Сбой, остановка или перезапуск сервиса",
    "DoS: Instability": "Нестабильная работа сервиса",
    "DoS: Prevent Access": "Недоступность сервиса",
    "DoS: Resource Consumption (CPU)": "Исчерпание ресурсов процессора",
    "DoS: Resource Consumption (Memory)": "Исчерпание памяти",
    "DoS: Resource Consumption (Other)": "Исчерпание ресурсов",
    "Execute Unauthorized Code or Commands": "Выполнение постороннего кода или команд",
    "Gain Privileges or Assume Identity": "Получение чужих прав или доступ от имени другого пользователя",
    "Hide Activities": "Сокрытие действий",
    "Increase Analytical Complexity": "Усложнение анализа",
    "Modify Application Data": "Изменение данных приложения",
    "Modify Files or Directories": "Изменение файлов или каталогов",
    "Modify Memory": "Изменение содержимого памяти",
    "Quality Degradation": "Снижение качества",
    "Read Application Data": "Чтение данных приложения",
    "Read Files or Directories": "Чтение файлов или каталогов",
    "Read Memory": "Чтение содержимого памяти",
    "Reduce Maintainability": "Усложнение сопровождения",
    "Reduce Performance": "Снижение производительности",
    "Reduce Reliability": "Снижение надёжности",
    "Undefined Behavior": "Неопределённое поведение",
    "Unexpected State": "Переход в непредусмотренное состояние",
    "Varies by Context": "Последствия зависят от условий использования",
}

STRATEGY = {
    "Attack Surface Reduction": "Сокращение поверхности атаки",
    "Compilation or Build Hardening": "Защитные настройки компиляции и сборки",
    "Enforcement by Conversion": "Ограничение значений через преобразование типов",
    "Environment Hardening": "Защитные настройки окружения",
    "Firewall": "Фильтрация трафика межсетевым экраном",
    "Input Validation": "Проверка входных данных",
    "Language Selection": "Выбор языка с подходящими средствами защиты",
    "Libraries or Frameworks": "Использование защитных механизмов библиотек или фреймворков",
    "Output Encoding": "Кодирование данных при выводе",
    "Parameterization": "Параметризация",
    "Refactoring": "Переработка кода",
    "Resource Limitation": "Ограничение ресурсов",
    "Sandbox or Jail": "Изоляция процесса в ограниченной среде",
    "Separation of Privilege": "Разделение привилегий",
}

# Base metrics only. The caller passes a validated NVD vector, never a scanner URL.
CONDITIONS = {
    "AV": {
        "N": "Возможен доступ по сети.",
        "A": "Требуется доступ из смежной сети.",
        "L": "Требуется локальный доступ.",
        "P": "Требуется физический доступ к устройству.",
    },
    "PR": {
        "N": "Предварительные права доступа не требуются.",
        "L": "Нужны базовые права пользователя.",
        "H": "Нужны повышенные привилегии.",
    },
    "UI": {
        "N": "Действия другого пользователя не требуются.",
        "R": "Необходимо действие другого пользователя.",
        "P": "Достаточно обычного взаимодействия другого пользователя с системой.",
        "A": "От другого пользователя требуется осознанное действие.",
    },
    "AC": {"L": "Низкая сложность реализации.", "H": "Высокая сложность реализации."},
    "AT": {
        "P": "Необходимы дополнительные условия развёртывания или выполнения.",
        "N": "Специальные условия развёртывания или выполнения не требуются.",
    },
}


def cvss_labels(vector):
    if not vector:
        return None, [], []
    prefix, *fields = vector.split("/")
    version = prefix.removeprefix("CVSS:")
    metrics = dict(f.split(":", 1) for f in fields)
    conditions = [names[metrics[k]] for k, names in CONDITIONS.items() if metrics.get(k) in names]
    impacts = []
    for key, title in (("C", "Конфиденциальность"), ("I", "Целостность"), ("A", "Доступность")):
        key = "V" + key if version == "4.0" else key
        label = {"H": "высокое влияние", "L": "низкое влияние"}.get(metrics.get(key))
        if label:
            impacts.append(f"{title} — {label}")
    return version, conditions, impacts
