# ssh-mcp and mcp-ssh-manager 3.7.0

[English README](../README.md) · [Русский](#русский) · [Raw samples / Исходные данные](stdio.csv) · [Python](../scripts/bench_stdio.py)

## What changes with several agents?

When five clients each started their own stdio server, the median sum of RSS readings fell by **396.5 MiB**. A gateway that starts only one server should use the single-process row instead. The broker shares live SSH connections, but these tests opened none. The memory difference was already present at idle.

| Metric, median (min–max) | ssh-mcp | Node.js |
| --- | ---: | ---: |
| RSS, one process, MiB | 9.44 (9.41–9.47) | 89.34 (87.19–90.20) |
| RSS, five processes, MiB | 48.47 (48.36–48.56) | 444.95 (441.19–446.34) |
| First tool list, ms | 11.44 (8.04–13.11) | 146.71 (133.40–175.83) |

Summing RSS can count shared pages multiple times. The numbers describe process footprints. They cannot predict exactly how much physical RAM the OS will reclaim.

### Where the implementations differ

| Area | ssh-mcp | mcp-ssh-manager 3.7.0 |
| --- | --- | --- |
| SSH connections | One [broker](../src/broker.rs) owns a shared pool on supported platforms | Each process maintains its [own map](../reference/mcp-ssh-manager-3.7.0/src/index.js#L224) |
| Server identity | Strict key matching by default for native SSH connections | The [verification callback](../reference/mcp-ssh-manager-3.7.0/src/ssh-manager.js#L109-L123) accepts known hosts without comparing the presented fingerprint |
| Command controls | Per-host rules, MCP confirmation and an audit log | [Policy modes](../reference/mcp-ssh-manager-3.7.0/docs/SECURITY_MODES.md), profiles, hooks and command history |
| Scope | Linux administration and PostgreSQL on hosts or Kubernetes | Wider automation suite including scheduled backups, deployment and database import |

The default tool arrays took 25,451 and 39,873 UTF-8 bytes respectively, a 36% reduction. The counts also differ (29 vs 37). Node supports [tool selection](../reference/mcp-ssh-manager-3.7.0/src/tool-config-manager.js). JSON size alone cannot establish model token cost.

These are two applications with different SDKs, dependencies and features. The test does not isolate the effect of the programming language. It measures neither network latency, file throughput nor remote command time.

### Method

13 December 2026, Apple M3 Pro, macOS 26.4.1 arm64, Python 3.13.5. Rust 1.93.0, release build of `35673dd`. Node.js 22.23.2, MCP SDK 1.29.0, installed 3.7.0 sources matching the [vendored copy](../reference/mcp-ssh-manager-3.7.0/).

Each batch uses a temporary home and broker directory. The driver starts one process, sends `initialize`, `notifications/initialized` and `tools/list` over stdio, then stops the timer after parsing the reply. It samples RSS via `ps` after one second, starts four more processes sequentially, keeps all five alive, waits one second and samples again. It alternates which implementation goes first. Round 0 warms caches and is excluded from all summaries. Rounds 1–7 use fresh processes. No package launcher is timed.

## Русский

При пяти отдельных клиентах разница между медианами суммарного RSS составила **396,5 МиБ**. Если шлюз запускает один общий процесс, ориентируйтесь на первую строку. Брокер позволяет переиспользовать SSH-соединения, но в этом тесте их не открывали. Разница в памяти видна уже в простое.

| Метрика, медиана (минимум–максимум) | ssh-mcp | Node.js |
| --- | ---: | ---: |
| RSS одного процесса, МиБ | 9,44 (9,41–9,47) | 89,34 (87,19–90,20) |
| Сумма RSS пяти процессов, МиБ | 48,47 (48,36–48,56) | 444,95 (441,19–446,34) |
| Время до первого списка инструментов, мс | 11,44 (8,04–13,11) | 146,71 (133,40–175,83) |

В сумму RSS общие страницы могут входить несколько раз. По этим цифрам нельзя точно предсказать, сколько физической памяти освободит ОС.

### Различия в работе

| Область | ssh-mcp | mcp-ssh-manager 3.7.0 |
| --- | --- | --- |
| Соединения | [Брокер](../src/broker.rs) хранит общий пул на поддерживаемых платформах | У каждого процесса [свой набор соединений](../reference/mcp-ssh-manager-3.7.0/src/index.js#L224) |
| Ключи серверов | Встроенный SSH-клиент по умолчанию сверяет ключи в строгом режиме | [Функция проверки](../reference/mcp-ssh-manager-3.7.0/src/ssh-manager.js#L109-L123) принимает известный хост без сравнения предъявленного отпечатка |
| Контроль команд | Правила для каждого сервера, подтверждение через MCP и журнал аудита | [Режимы доступа](../reference/mcp-ssh-manager-3.7.0/docs/SECURITY_MODES.md), профили, хуки и история команд |
| Возможности | Администрирование Linux и PostgreSQL на хосте или в Kubernetes | Дополнительно есть бэкапы по расписанию, деплой и импорт баз |

Описания инструментов заняли 25 451 и 39 873 байта в компактном JSON в UTF-8. Разница составила 36%. Наборы отличаются и по размеру (29 и 37 инструментов). В Node.js можно [выбрать нужные инструменты](../reference/mcp-ssh-manager-3.7.0/src/tool-config-manager.js). По размеру JSON нельзя точно рассчитать расход токенов.

У приложений разные SDK, зависимости и функции. По этому тесту нельзя выделить вклад одного только языка программирования. Скорость передачи файлов, задержки сети и время выполнения удалённых команд мы не измеряли.

### Методика

13 декабря 2026 года, Apple M3 Pro, macOS 26.4.1 arm64, Python 3.13.5. Rust 1.93.0, release-сборка `35673dd`. Node.js 22.23.2, MCP SDK 1.29.0. Исходники установленной версии 3.7.0 совпали с [копией в репозитории](../reference/mcp-ssh-manager-3.7.0/).

На каждый прогон скрипт создаёт временный домашний каталог и отдельный сокет брокера. Таймер стартует перед запуском первого процесса и останавливается после разбора ответа на `tools/list`. В интервал входят `initialize` и `notifications/initialized`. Через секунду скрипт читает RSS через `ps`, по очереди запускает ещё четыре процесса и через секунду измеряет RSS всех пяти. Порядок реализаций чередуется. Прогон 0 служит для прогрева, в расчёт входят прогоны 1–7. Каждый раз процессы создаются заново. Время запуска пакетного менеджера исключено.

## Reproduce / Как повторить

macOS or Linux, Python 3, Node.js, npm, Rust. Run from the repository root. / Запустите из корня репозитория.

```sh
cargo build --release --locked
work=$(mktemp -d)
cp -R reference/mcp-ssh-manager-3.7.0 "$work/node"
npm install --prefix "$work/node" --omit=dev --ignore-scripts --no-audit --no-fund
python3 scripts/bench_stdio.py target/release/ssh-mcp "$work/node/src/index.js"
```

The reference package has no npm lockfile. Dependency versions may vary. / В копии Node.js-проекта нет lock-файла npm. Версии зависимостей могут отличаться.
