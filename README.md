# ssh-mcp

Форк [mixelpixx/SSH-Connect](https://github.com/mixelpixx/SSH-Connect): MCP-сервер на Rust для работы агентов с серверами по SSH. Мы адаптируем его под администрирование своих серверов и прода, вместо Node-версии [mcp-ssh-manager](https://github.com/bvisible/mcp-ssh-manager).

Что уже сделано относительно оригинала:

- убрали Telnet, Serial, инструменты для сетевого оборудования и ненужные серверные инструменты (nginx, certbot, ufw, mysql, redis, обновление пакетов, деплой сайта);
- переименовали крейт, бинарник и префикс переменных окружения (`SSHCONNECT_` → `SSH_MCP_`).

- инструменты принимают имя сервера из инвентаря или `~/.ssh/config`, соединение открывается само при первом вызове (раздел «Инвентарь серверов» ниже);
- политика `unrestricted` / `readonly` / `restricted`, подтверждение через MCP elicitation и журнал аудита (раздел «Политика» ниже);
- SSH-туннели local, remote и SOCKS5 (раздел «Туннели» ниже);
- строгая проверка host key по умолчанию и инструмент `ssh_host_key` (раздел «Host key» ниже).

Цели форка выполнены, кроме Postgres (#25, отдельный PR): изменения вошли в PR #27–#37.

Папка `reference/mcp-ssh-manager-3.7.0/` содержит исходник mcp-ssh-manager (MIT). По нему мы переносим недостающие инструменты.

## Память

Замеры на macOS arm64, RSS.

| Процесс | Нагрузка | 11.12.2026 | 12.12.2026, release-сборка |
| --- | --- | --- | --- |
| ssh-mcp, владелец | без соединений | — | 9,0 МБ |
| ssh-mcp, владелец | одно открытое соединение | 10,7 МБ | — |
| ssh-mcp, владелец | 6 SSH-соединений, одна shell-сессия и SFTP | — | 14,1 МБ |
| ssh-mcp, прокси брокера | второй процесс | 9,6 МБ | 9,6 МБ |
| mcp-ssh-manager 3.7.0 (Node) | без соединений | — | 89,0 МБ |
| mcp-ssh-manager 3.7.0 (Node) | одно соединение | 93,2 МБ | 93,2 МБ |

## Переход с mcp-ssh-manager

1. Перенесите серверы из `~/.ssh-manager/.env` в `~/.config/ssh-mcp/servers.toml` (раздел «Инвентарь серверов» ниже). Пароли не переносите: инвентарь их не принимает.
2. Сравните ключи серверов с `known_hosts`, например действием `verify` инструмента `ssh_host_key`. mcp-ssh-manager ключи не проверял, поэтому строгая проверка может найти сменившиеся ключи.
3. Зарегистрируйте ssh-mcp как MCP-сервер (раздел «Register with an MCP client» ниже). Удалите mcp-ssh-manager из настроек клиентов.
4. В Claude Code запретите прямой вызов SSH из shell, чтобы агент не обходил политику и журнал. Добавьте в `settings.json`:

```json
{"permissions": {"deny": ["Bash(ssh:*)", "Bash(scp:*)", "Bash(rsync:*)"]}}
```

## Инвентарь серверов

Решения описаны в [ADR 0001](docs/adr/0001-inventory-policy-hostkeys.md), раздел 1.

Файл: `~/.config/ssh-mcp/servers.toml`. Переменная `SSH_MCP_INVENTORY` задаёт другой путь. Файл читает только процесс-владелец брокера. Владелец перечитывает файл, когда меняются время изменения или размер. Если файла нет, работают только алиасы из `~/.ssh/config` с настройками по умолчанию.

```toml
version = 1

# Для алиасов из ~/.ssh/config, которых нет в [servers], и для разовых ssh_connect.
[defaults]
mode = "readonly"        # unrestricted | readonly | restricted
confirm = "never"        # never | writes
host_key = "strict"      # strict | accept-new | accept-any
audit = true

[audit]
path = "~/.local/state/ssh-mcp/audit.jsonl"

# Прод: агент работает без подтверждений. Защита: deny_patterns и журнал.
[servers.prod-1]
description = "k3s control plane, Postgres primary"
groups = ["prod", "k3s"]
mode = "unrestricted"
confirm = "never"
deny_patterns = [
  '\brm\s+(-\S+\s+)*/(\s|$)',                    # rm -rf /
  '\bmkfs(\.|\s)',                                # mkfs, mkfs.ext4
  '\bdd\s.*\bof=/dev/',                           # dd of=/dev/sda
  '(?i)\bdrop\s+(database|schema)\b',             # DROP DATABASE
  '(^|[\s;&|])(shutdown|reboot|poweroff|halt)(\s|$)',
  '\bkubectl\s+delete\s+(ns|namespace|pv|pvc)\b',
  '^tunnel remote 0\.0\.0\.0',                    # не открывать порт на сервере наружу
]

[servers.vault-1]
ssh_alias = "vault"      # имя в ~/.ssh/config, если оно другое
mode = "restricted"
allow_patterns = ['^vault status$']

[servers.home]
host = "192.168.1.10"    # иначе адрес берётся из ssh -G
user = "admin"
mode = "unrestricted"
host_key = "accept-new"
```

Поля сервера:

| Поле | По умолчанию | Значение |
| --- | --- | --- |
| `servers.<имя>` | — | Имя сервера: `a-z`, `0-9`, `.`, `_`, `-`. Не начинается с `adhoc-` |
| `ssh_alias` | имя сервера | Что передать в `ssh -G` |
| `host`, `port`, `user` | из `ssh -G` | Замена адреса, порта и пользователя |
| `identity_file` | из `ssh -G` | Ключ, который пробуется первым |
| `use_agent` | `true` | Предлагать ключи из ssh-agent |
| `description`, `groups` | пусто | Показываются в `ssh_list_servers` |
| `mode`, `confirm`, `audit` | из `[defaults]` | Политика, раздел «Политика» ниже |
| `allow_patterns`, `deny_patterns` | `[]` | Regex для политики. Каждый allow-шаблон начинается с `^` |
| `host_key` | `strict` | `strict`, `accept-new` или `accept-any`, раздел «Host key» ниже. В `[defaults]` допустим только `strict` |

Правила загрузки:

- Если файл не разбирается, владелец отказывает во всех вызовах по имени. Ошибка называет файл, строку и причину. Старую версию файла владелец не использует.
- Поля `password` и `passphrase` запрещены во всём файле. Пароль и парольную фразу владелец берёт из переменных `SSH_MCP_<ИМЯ>_PASSWORD` и `SSH_MCP_<ИМЯ>_PASSPHRASE`. `<ИМЯ>` — имя сервера в верхнем регистре, другие символы заменены на `_`.
- Неизвестное поле, неизвестный режим или неверный regex ломают только этот сервер. Вызовы к нему получают отказ с причиной, остальные серверы работают.
- Если текущий пользователь может записать файл или его каталог, `ssh_list_servers` показывает предупреждение.

Параметр `server` есть у всех инструментов. Старое имя `connectionId` пока тоже работает. ssh-mcp ищет значение в таком порядке:

1. разовое соединение `adhoc-…` от `ssh_connect`;
2. сервер из инвентаря; имя, равное `ssh_alias` одного сервера, тоже даёт этот сервер;
3. алиас из `Host` в `~/.ssh/config` и включённых через `Include` файлах, без шаблонов с `*`, `?`, `!`;
4. иначе ошибка со списком известных имён.

Отказ получают два случая. Первый: имя равно `ssh_alias` нескольких серверов. Второй: алиас из `~/.ssh/config` указывает на адрес и порт сервера из инвентаря. В ошибке ssh-mcp называет имя сервера, которое нужно использовать. `ssh_list_servers` такие алиасы отдельно не показывает.

Соединение открывается само при первом вызове. Параллельные вызовы к одному имени ждут одно подключение. Keepalive отправляется раз в 30 секунд. Если соединение закрыто или канал не открылся, ssh-mcp подключается заново и повторяет вызов один раз. Если соединение оборвалось после отправки команды, повтора нет: команда могла выполниться, и инструмент возвращает ошибку «результат неизвестен».

`ssh_connect` нужен только для хостов, которых нет в конфиге. Он возвращает ID с префиксом `adhoc-`. Если адрес и порт совпадают с сервером из инвентаря, `ssh_connect` отказывает и называет имя этого сервера.

`ssh_list_servers` показывает имя, источник, адрес, пользователя, описание, группы, поля политики, состояние соединения и ошибку конфигурации. Секретов в ответе нет.

## Группы серверов

`ssh_execute_group` выполняет одну команду на всех серверах группы. Группа — это все серверы инвентаря, у которых в `groups` есть её имя. Алиасы `~/.ssh/config` и разовые подключения в группы не входят. Если серверов с таким именем нет, вызов получает отказ.

| Параметр | Значение |
| --- | --- |
| `group` | имя группы |
| `command` | команда |
| `strategy` | `parallel` (по умолчанию) — все сразу; `sequential` — по одному; `rolling` — шагами |
| `batchSize` | для `rolling`: серверов в шаге, по умолчанию 1 |
| `delay` | для `rolling`: пауза между шагами в миллисекундах, по умолчанию 0 |
| `stopOnError` | пропустить оставшиеся серверы после отказа, ошибки или ненулевого кода выхода; в `parallel` не действует |
| `timeout` | таймаут команды на каждом сервере, по умолчанию 60000 мс |

Серверы идут в алфавитном порядке имён.

Политика проверяется для каждого сервера отдельно, как при `ssh_exec` (класс C): один сервер может выполнить команду, а другой отклонить. Вопросы `confirm = "writes"` идут по одному. Журнал аудита получает свои строки на каждый сервер с общим полем `group_id`.

Ответ — JSON с итогом и результатом по каждому серверу: `allowed` (`exit_code`, `stdout`, `stderr`, а при сбое `error`), `denied` (`reason`) или `skipped`.

## Туннели

| Инструмент | Что делает |
| --- | --- |
| `ssh_tunnel_create` | Открывает туннель, возвращает `tunnelId` и адрес, который слушает |
| `ssh_tunnel_list` | Показывает открытые туннели, можно выбрать один `server` |
| `ssh_tunnel_close` | Закрывает туннель по `tunnelId` и освобождает порт |

| `type` | Куда идут соединения | Параметры |
| --- | --- | --- |
| `local` | `127.0.0.1:localPort` → `remoteHost:remotePort`, как их видит сервер | все три обязательны |
| `remote` | `remoteHost:remotePort` на сервере → `127.0.0.1:localPort` на этой машине | `localPort`, `remotePort`; `remoteHost` по умолчанию `127.0.0.1` |
| `dynamic` | SOCKS5 на `127.0.0.1:localPort` без пароля, только `CONNECT` | `localPort` |

```json
{"server": "prod-1", "type": "local", "localPort": 15432, "remoteHost": "db", "remotePort": 5432}
```

- `localPort: 0` у `local` и `dynamic` берёт свободный порт. `remotePort: 0` у `remote` отдаёт выбор порта серверу.
- Локальные порты слушают только `127.0.0.1`. Адрес, кроме `127.0.0.1`, на сервере открывается, только если это разрешает `GatewayPorts` в `sshd`.
- Туннели живут в процессе-владельце брокера, поэтому их видят все клиенты. Они закрываются вместе с этим процессом.
- У каждого туннеля своё SSH-соединение, чтобы долгая команда его не останавливала. `ssh_disconnect` такой туннель не закрывает, для этого есть `ssh_tunnel_close`.
- Туннель к разовому `adhoc-…` идёт по его соединению и закрывается после `ssh_disconnect`. Пока на нём выполняется команда, новые соединения туннеля ждут. Тип `remote` для разового соединения недоступен.
- Если SSH-соединение оборвалось, ssh-mcp закрывает туннель и убирает его из списка. Заново он его не открывает.
- `ssh_tunnel_create` — класс W. `readonly` и `restricted` отказывают, `allow_patterns` этого не меняет. `deny_patterns` и `confirm = "writes"` действуют на строку вида `tunnel local 127.0.0.1:15432 -> db:5432`, `tunnel remote 127.0.0.1:9000 -> 127.0.0.1:3000` или `tunnel dynamic 127.0.0.1:1080`.
- `ssh_tunnel_list` и `ssh_tunnel_close` — класс L.

## Сессии

Каждый вызов `ssh_exec` идёт в новом канале, поэтому `cd` и `export` теряются. Сессия — это один `bash` без PTY на соединении сервера. Она сохраняет каталог, переменные и функции между вызовами.

| Инструмент | Параметры | Класс | Что делает |
| --- | --- | --- | --- |
| `ssh_session_start` | `server`, `cwd` (необязательно) | R | Открывает сессию, возвращает `sessionId` вида `<server>/<uuid>` |
| `ssh_session_send` | `sessionId`, `command`, `timeout` (мс, по умолчанию 60 000) | C | Выполняет команду, возвращает `exit_code`, stdout и stderr |
| `ssh_session_list` | — | L | Показывает сессии: `ready`, `busy` или `broken` |
| `ssh_session_close` | `sessionId` | L | Закрывает сессию |

- Политика проверяет каждую команду `ssh_session_send`, как в `ssh_exec`. Она видит только текст этой команды, а не состояние сессии. Функция или переменная из прошлого вызова может изменить смысл следующей команды.
- Конец вывода ssh-mcp находит по маркеру с новым id. ssh-mcp пишет маркер в stdout (с кодом выхода) и в stderr. Потоки stdout и stderr он отдаёт раздельно.
- Команда идёт через `eval`, её stdin — `/dev/null`. Незакрытая кавычка даёт ошибку этой команды и не ломает сессию.
- Вывод фоновой задачи, который пришёл между командами, ssh-mcp отбрасывает.
- Если сработал таймаут, сессия получает состояние `broken` и больше не принимает команды. Откройте новую. Команда на сервере может продолжать работу.
- Если команда завершила shell (`exit`, `set -e`), сессия закрывается. Она закрывается и при обрыве SSH-соединения или после `ssh_disconnect`.
- Сессии живут в процессе-владельце брокера. На один сервер — не больше 8 открытых, потому что `sshd` по умолчанию даёт 10 каналов на соединение.

## Postgres

Инструменты `db_list`, `db_query` и `db_dump` работают с Postgres на сервере из инвентаря. Способ доступа задаёт таблица `[servers.<имя>.postgres]`. Если её нет, инструменты отказывают и называют таблицу, которую нужно добавить. Разовые соединения `adhoc-…` и алиасы из `~/.ssh/config` без инвентаря не поддерживаются.

```toml
# psql и pg_dump на самом сервере
[servers.db-1.postgres]
user = "app"
database = "app"            # база по умолчанию
host = "127.0.0.1"          # необязательно: -h, хост или каталог сокета
port = 5432                 # необязательно: -p

# Postgres в поде k3s: команда идёт через kubectl exec на сервере
[servers.sb-app.postgres]
exec = "kubectl"
namespace = "db"
pod = "postgres-0"          # или statefulset/postgres; вместо pod можно selector = "app=postgres"
container = "postgres"      # необязательно
kubeconfig = "/etc/rancher/k3s/k3s.yaml"   # необязательно
sudo = true                 # необязательно: sudo -n kubectl, если kubeconfig читает только root
user = "postgres"
database = "app"
```

| Поле | По умолчанию | Значение |
| --- | --- | --- |
| `exec` | `host` | `host`: `psql` на сервере. `kubectl`: `psql` в поде через `kubectl exec -i` |
| `user`, `database` | не заданы | `-U` и база по умолчанию. Без `database` вызов должен передать `database` |
| `host`, `port` | не заданы | `-h` и `-p` |
| `sudo` | `false` | Префикс `sudo -n` для `kubectl` или для `psql` при `exec = "host"` |
| `namespace`, `container`, `kubeconfig` | не заданы | Только для `kubectl` |
| `pod` или `selector` | — | Только для `kubectl`, нужно одно из двух. С `selector` берётся первый под из `kubectl get pod -l` |

Пароль. Поля `password` в файле нет. Есть два способа:

- Без пароля. В поде официального образа и CloudNativePG `psql` через локальный сокет входит по trust или peer. Это основной способ для k3s.
- Переменная `SSH_MCP_<ИМЯ>_PG_PASSWORD` в окружении ssh-mcp. ssh-mcp передаёт пароль в stdin команды. Команда читает его в `PGPASSWORD` через `IFS= read -r`. Пароля нет в командной строке процессов на сервере, в плане вызова и в журнале аудита. Для `kubectl` пароль идёт в под тем же stdin.

Инструменты:

- `db_list` (R) — без `database` список баз, с `database` список таблиц `схема.таблица`.
- `db_query` (R) — один SELECT, ответ в CSV. Лимит строк: по умолчанию 100, не больше 10000. Запрос выполняется в `BEGIN READ ONLY` с `statement_timeout` 50 секунд, затем `ROLLBACK`.
- `db_dump` (W) — `pg_dump` в новый файл на сервере по абсолютному пути `outputPath`. Формат `custom` (по умолчанию) или `plain`, `tables` ограничивает таблицы. Существующий файл не перезаписывается (`set -C`). В `restricted` вызов всегда получает отказ: команда пишет файл перенаправлением `>`.

Проверка `db_query` повторяет `isSafeQuery` mcp-ssh-manager и строже его:

- запрос начинается с `SELECT`;
- внутри нет `;`, допускается один `;` в конце;
- нет комментариев `--` и `/*` и нет обратной косой черты: через `\!` psql выполняет команды shell;
- нет запрещённых слов, функций и префиксов, в том числе внутри строк: `insert`, `update`, `delete`, `into`, `copy`, `pg_terminate_backend`, `pg_read_*`, `lo_*`, `dblink*` и другие.

Слова сравниваются целиком, поэтому `updated_at` проходит. В оригинале такой столбец отклоняется. Вторая линия защиты — `READ ONLY`: функция, которая пишет в базу, получает ошибку от Postgres.

SQL передаётся в `psql` через heredoc в кавычках, shell его не разбирает. План вызова содержит весь SQL, поэтому `deny_patterns` сервера проверяют и `db_query`, и `db_list`, хотя это R. Пример строки в журнале:

```
psql -X -q -v ON_ERROR_STOP=1 -U 'app' -d 'app' --csv <<'__SSH_MCP_SQL__'
BEGIN READ ONLY;
SET LOCAL statement_timeout = 50000;
SELECT * FROM (
SELECT id FROM users
) AS ssh_mcp_q LIMIT 101;
ROLLBACK;
__SSH_MCP_SQL__
```

## Политика

Решения описаны в [ADR 0001](docs/adr/0001-inventory-policy-hostkeys.md), раздел 2. Проверку делает процесс-владелец брокера до обращения к серверу. Вызов через прокси брокера проверяется так же, как прямой.

Для каждого вызова ssh-mcp сначала строит итоговую строку команды. По ней же он проверяет политику и пишет журнал. Например, `ubuntu_service_control` с `action=restart` и `service=k3s` проверяется как `systemctl restart 'k3s'`. Поэтому `allow_patterns` и `deny_patterns` удобно писать по строкам журнала.

Классы вызовов:

- **R** — чтение: `db_list`, `db_query`, `vps_system_stats`, `vps_logs`, `vps_file_read`, `ssh_download_file`, `ssh_list_files`, `ssh_sync` с сервера или с `dryRun`, `vps_health_check`, а также действия чтения у `vps_process`, `vps_file_ops`, `vps_cron`, `vps_docker`, `ubuntu_service_control`, `ssh_session_start` (`cwd` проверяется как `cd '<путь>'`).
- **W** — запись, команду строит ssh-mcp: `db_dump`, `ssh_upload_file` (проверяется как `sftp put '<путь>'`), `ssh_sync` на сервер, `vps_process kill`, `vps_file_ops` кроме `find`, `vps_cron add|remove`, `vps_docker start|stop|restart|pull`, `ubuntu_service_control start|stop|restart|reload|enable|disable`, `ssh_tunnel_create` (раздел «Туннели»).
- **C** — команда агента: `ssh_exec`, `ssh_execute_group` (на каждом сервере), `vps_docker exec`, `ssh_session_send`.
- **L** — локальные: `ssh_list_servers`, `ssh_connect`, `ssh_disconnect`, `ssh_tunnel_list`, `ssh_tunnel_close`, `ssh_host_key`, `ssh_session_list`, `ssh_session_close`. Политика их не проверяет, кроме `ssh_host_key accept|remove`: в `readonly` отказ, в `restricted` вопрос всегда, в `unrestricted` вопрос, если `confirm = "writes"`.

Режимы:

| Режим | R | W | C |
| --- | --- | --- | --- |
| `unrestricted` | да | да | да |
| `readonly` | да | отказ | встроенный список запретов |
| `restricted` | да | только по `allow_patterns` | только по `allow_patterns` |

Правила для всех режимов:

- Если W или C совпала с `deny_patterns`, вызов получает отказ. Для `db_list` и `db_query` это правило действует тоже, хотя они R: их команда содержит SQL агента. Deny сильнее allow. `deny_patterns` ищутся в любом месте строки.
- Для `allow_patterns` ssh-mcp делит команду на сегменты по `;`, `&&`, `||`, `|`, `&` и переводу строки вне кавычек. Каждый сегмент должен подойти под allow-шаблон сам.
- Команда с `$(`, `` ` ``, `<(` или `>(` под `allow_patterns` не подходит никогда.
- Перенаправления `>` и `>>` под `allow_patterns` разрешены только в `/dev/null` и в форме `2>&1`.
- Пустой `allow_patterns` в `restricted` означает отказ на все W и C.
- Неверный regex или allow-шаблон без `^` ломают сервер: все вызовы к нему получают отказ.

Встроенный список запретов `readonly` взят из `policy.js` mcp-ssh-manager и дополнен командами нашего стека: `kubectl` с изменяющими подкомандами, `helm install|upgrade|uninstall|rollback`, изменяющий SQL в `psql` и `clickhouse-client`, `redis-cli flushall|del|set|…`, `vault write|delete|kv put|…`, `iptables`, `nft`, `ufw`, обёртки `bash -c`, `eval`, `xargs`, `find -exec|-delete`, `python -c`, `perl -e`, а также `touch`, `mkdir`, `cp`, `ln`, `sed -i` и запись перенаправлением вне `/tmp/`. Этот список защищает от случайной ошибки агента, а не от обхода: base64, переменные и скрипт на сервере его обходят.

Перед построением команды ssh-mcp проверяет параметры, которые попадают в shell:

| Инструмент | Параметр | Правило |
| --- | --- | --- |
| `vps_logs` | `unit` | `^[A-Za-z0-9@._:-]+$`, затем в кавычках |
| `vps_process` | `signal` | одно из `TERM`, `KILL`, `HUP`, `INT`, `USR1`, `USR2` |
| `vps_file_ops` | `permissions` | `^[0-7]{3,4}$` или `^[ugoa]*[-+=][rwxXst]+$` |
| `vps_health_check` | `domains[]` | `^[A-Za-z0-9.-]+$` |
| `ssh_exec` | `cwd` | в одинарных кавычках |
| `vps_cron` | `user` | `^[a-z_][a-z0-9_-]*$` |

Отказ возвращается агенту как результат с `isError: true` и причиной, например `policy: vault-1 (restricted): сегмент "ls" не подходит под allow_patterns`.

### Подтверждение

`confirm = "writes"` включает вопрос человеку. Вопрос идёт, если вызов класса W или C не подошёл под `allow_patterns` и не попал в `deny_patterns`. В `restricted` вопроса нет: такой вызов получает отказ.

ssh-mcp спрашивает через MCP elicitation. Ответ даёт интерфейс клиента, а не модель, и режим bypass permissions его не выключает. Запрос — форма с пустой схемой, в тексте сервер, команда, причина и уникальный ID запроса:

```
[ssh-mcp] prod-1 (unrestricted, confirm=writes)
ssh_exec: kubectl rollout restart deploy/api -n app
Причина: сегмент "kubectl rollout restart deploy/api -n app" не подходит под allow_patterns, confirm=writes
Запрос 4F1C2A9B07DE
```

- `accept` — команда выполняется.
- `decline`, `cancel`, нет ответа за 5 минут — отказ.
- Клиент не объявил elicitation — отказ с подсказкой выполнить команду самому или добавить её в `allow_patterns`.

Прокси брокера объявляет elicitation владельцу и пересылает вопрос своему клиенту. Поэтому вопрос приходит в тот клиент, чей агент сделал вызов.

Владелец выбрал `confirm = "never"` для прода: агенты работают долго и без человека. Прод защищают `deny_patterns` и журнал. `confirm = "writes"` остаётся опцией для отдельных серверов. Работу карточки подтверждения в T3 и Claude Code в режиме bypass permissions пока не проверяли.

### Журнал аудита

Решения описаны в ADR 0001, раздел 2.6.

- Файл JSONL, путь из `[audit].path`, по умолчанию `~/.local/state/ssh-mcp/audit.jsonl`. ssh-mcp создаёт файл с правами 0600 и каталог с правами 0700.
- `audit = false` у сервера или в `[defaults]` выключает журнал для него.
- На каждый вызов к серверу ssh-mcp пишет две строки с общим `id`. Строку `decision` он пишет до выполнения, строку `result` — после. Вызов с отказом получает только строку `decision`.
- `decision`: `allow`, `deny`, `confirmed`, `declined`, `cancelled`, `unsupported`, `timeout`.
- Stdout и stderr в журнал не попадают. Строка короче 4 КБ, длинные поля обрезаются.
- Секреты скрываются по имени поля (`password`, `passphrase`, `token`, `secret`, `apikey`, `private_key`, `authorization`, …) и внутри команды: `-p<пароль>`, `--password`, `PGPASSWORD=`, `MYSQL_PWD=`, `*_TOKEN=`, `*_SECRET=`, `*_PASSWORD=`, `Authorization: Bearer`, `redis-cli -a`, `user:pass@` в URL. Это эвристика, поэтому секреты в командах лучше не передавать.
- Если запись не удалась, вызов всё равно выполняется. ssh-mcp пишет предупреждение в stderr один раз на путь, `ssh_list_servers` показывает ошибку в поле `audit.error`.
- Ротацию ssh-mcp не делает. Используйте `newsyslog` или `logrotate`.

```json
{"id":"4F1C2A9B07DE","ts":"2026-12-12T10:15:02.331Z","phase":"decision","server":"prod-1","source":"inventory","tool":"ubuntu_service_control","action":"restart","class":"W","mode":"unrestricted","command":"systemctl restart 'k3s'","args":{"action":"restart","service":"k3s"},"decision":"allow","reason":"confirm=never","confirm":null,"client":"claude-code","pid":48211}
{"id":"4F1C2A9B07DE","ts":"2026-12-12T10:15:04.902Z","phase":"result","server":"prod-1","exit_code":0,"duration_ms":2571,"error":null}
```

## Синхронизация (`ssh_sync`)

`ssh_sync` запускает локальный `rsync` поверх системного `ssh`. rsync нужен на обеих сторонах.

```json
{"server": "prod-1", "source": "local:~/site/", "destination": "remote:/srv/site/", "delete": true, "dryRun": true, "exclude": ["*.log"]}
```

- Одна сторона — `local:`, другая — `remote:`. Локальный путь должен быть абсолютным или начинаться с `~/`: рабочий каталог владельца брокера агент не знает.
- `/` в конце источника копирует содержимое каталога, как в rsync.
- `delete` удаляет в приёмнике то, чего нет в источнике. При `pull` он удаляет локальные файлы. Сначала запустите с `dryRun`.
- Системному `ssh` ssh-mcp передаёт `ssh_alias` сервера. Поэтому действует ваш блок `Host` из `~/.ssh/config`: ProxyJump, IdentitiesOnly и прочее. `-p`, `-l` и `-i` ssh-mcp добавляет, только если `port`, `user` или `identity_file` заданы в инвентаре. `host` из инвентаря он передаёт как `-o HostName=`.
- Если у сервера есть `host`, но нет своего `ssh_alias`, ssh-mcp передаёт `ssh` адрес, порт, пользователя и ключи.
- Host key проверяет системный `ssh` по вашим настройкам, `BatchMode=yes`.
- Вход только по ключу или через ssh-agent. Пароль из `SSH_MCP_<ИМЯ>_PASSWORD` ssh-mcp в rsync не передаёт.
- Разовые соединения `adhoc-…` не поддерживаются.
- `push` без `dryRun` — это запись. В `readonly` и `restricted` он получает отказ, `allow_patterns` его не открывает. `pull` и `dryRun` — чтение.
- `timeout` по умолчанию 300 000 мс.

### Ручная проверка подтверждения

`scripts/elicit_driver.py` запускает собранный бинарник как владельца и как прокси и отвечает на вопросы сам. К серверам скрипт не подключается:

```sh
cargo build
python3 -I scripts/elicit_driver.py "$PWD/target/debug/ssh-mcp" "$(mktemp -d)"
```

Ниже — README оригинала, сокращённый под оставшиеся инструменты.

---

# ssh-mcp

A Rust [Model Context Protocol](https://modelcontextprotocol.io) (MCP) server for
administering Linux servers over **SSH**, with a set of bundled skills and agents.

Each command runs on its own SSH channel and reports an exit code. File transfer uses
SFTP. Optional trust-on-first-use host-key checking is available. A broker (Windows
named pipe / Unix domain socket) lets multiple MCP clients share one set of live
connections.

Built on the `rmcp` MCP SDK. SSH is pure Rust via `russh`. OpenSSL is not needed, but
the build needs a C compiler, because `ring` compiles C code.

**Download:** prebuilt binaries for Linux, macOS, and Windows are on the
[Releases page](https://github.com/Mnntn/ssh-mcp/releases) — no Rust
toolchain required to run them.

## Host key

Решения описаны в [ADR 0001](docs/adr/0001-inventory-policy-hostkeys.md), раздел 4.

ssh-mcp проверяет ключ сервера до входа на сервер. Ключ сверяется с такими файлами:

1. `UserKnownHostsFile` и `GlobalKnownHostsFile` из `ssh -G`. Обычно это `~/.ssh/known_hosts`, `~/.ssh/known_hosts2` и системный файл.
2. Свой файл ssh-mcp `~/.config/ssh-mcp/known_hosts`. Переменная `SSH_MCP_KNOWN_HOSTS` задаёт другой путь. ssh-mcp пишет только в этот файл.
3. Старые файлы `~/.ssh-mcp/known_hosts` и `~/.ssh-connect/known_hosts` в формате `host:port <ключ>`. ssh-mcp их только читает.

Хост ищется по `HostKeyAlias`, если он задан. Иначе ищется адрес, а для порта не 22 — форма `[host]:port`. Разбор понимает списки имён через запятую, хешированные имена `|1|…`, шаблоны `*` и `?`, отрицание `!`, табуляции и маркер `@revoked`. Строку, которую не удалось прочитать, ssh-mcp пропускает и пишет предупреждение в лог. Маркер `@cert-authority` не поддерживается: если хост известен только через него, подключение получает отказ с объяснением.

Перед подключением ssh-mcp просит у сервера сначала те типы ключей, которые уже есть в known_hosts для этого хоста. OpenSSH делает так же.

Режимы поля `host_key`:

| Режим | Неизвестный хост | Ключ изменился | Ключ отозван |
| --- | --- | --- | --- |
| `strict` (по умолчанию) | отказ | отказ | отказ |
| `accept-new` | ключ записывается в файл ssh-mcp, подключение идёт | отказ | отказ |
| `accept-any` | подключение без проверки | подключение без проверки | подключение без проверки |

- `accept-new` и `accept-any` задаются только у отдельного сервера в `[servers.<имя>]`. Если они стоят в `[defaults]`, инвентарь не загружается.
- При `accept-any` каждое подключение пишет предупреждение в stderr и строку `phase = "host_key"` в журнал аудита. `accept-new` пишет такую строку, когда запоминает новый ключ.
- Разовые соединения `ssh_connect` всегда работают в `strict`.

Отказ для неизвестного хоста содержит имя, по которому шёл поиск, тип и SHA256-отпечаток ключа. Добавить ключ можно двумя способами:

1. Владелец выполняет `ssh <алиас>` в терминале и сверяет отпечаток. Это основной способ.
2. Агент вызывает `ssh_host_key` с `action: "accept"` и этим отпечатком.

Отказ для изменившегося ключа называет файл и строку старого ключа. Если смена ожидаемая, владелец удаляет старую строку: для `~/.ssh/known_hosts` командой `ssh-keygen -R '<имя>'`, для файла ssh-mcp вызовом `ssh_host_key` с `action: "remove"`.

Инструмент `ssh_host_key`:

| Действие | Что делает |
| --- | --- |
| `list` | Строки файла ssh-mcp и совпадения во всех файлах для серверов инвентаря. С `server` — только для этого сервера |
| `show` | Подключается до входа и возвращает тип, отпечаток и ключ сервера. Ничего не сохраняет |
| `verify` | Сравнивает ключ сервера с known_hosts: `known`, `changed`, `unknown`, `revoked`, `other-types`, `cert-authority` |
| `accept` | Записывает ключ в файл ssh-mcp. Нужен параметр `fingerprint` |
| `remove` | Удаляет строки этого сервера из файла ssh-mcp |

Правила для `accept`:

- ssh-mcp заново получает ключ сервера и записывает его, только если отпечаток совпал с `fingerprint`.
- `accept` не перекрывает другой ключ того же типа. Если он записан в `~/.ssh/known_hosts` или в системном файле, нужен `ssh-keygen -R` от владельца. Если он в файле ssh-mcp, сначала нужен `remove`.
- Если в `ssh -G` стоит `HashKnownHosts yes`, имя в новой строке хешируется.
- `accept` и `remove` проходят через политику сервера: в `readonly` отказ.

`ssh_host_key` работает с именами серверов. Для разовых хостов ключ добавляет владелец через `ssh <хост>` в терминале.

## Tools

- **SSH:** `ssh_list_servers`, `ssh_connect`, `ssh_exec`, `ssh_upload_file`, `ssh_download_file`,
  `ssh_list_files`, `ssh_sync`, `ssh_disconnect`, `ssh_execute_group`, `ssh_host_key`
- **Server administration:** `vps_system_stats`, `vps_logs`, `vps_process`,
  `vps_file_read`, `vps_file_ops`, `vps_cron`, `vps_docker`, `ubuntu_service_control`,
  `vps_health_check`
- **Tunnels:** `ssh_tunnel_create`, `ssh_tunnel_list`, `ssh_tunnel_close`
- **Sessions:** `ssh_session_start`, `ssh_session_send`, `ssh_session_list`, `ssh_session_close`
- **Postgres:** `db_list`, `db_query`, `db_dump` (see «Postgres» above)

Pass a server name (see `ssh_list_servers`) as `server` to any tool; the connection opens on
first use. `ssh_connect` is only for one-off hosts that are not configured.

On timeout, `ssh_exec` (and the `vps_*`/`ubuntu_*` tools) return an error and make a
best-effort attempt to terminate the remote command. The attempt is not guaranteed —
OpenSSH may ignore a signal on a non-PTY exec channel. `vps_docker` accepts an optional
`timeoutMs`. For operations that can run for minutes, run them detached and poll a log
file rather than relying on a long timeout (see the `vps-management` skill).

## Skills (`skills/`)

- **vps-management** — safe-change discipline and standard workflows (patch + reboot,
  service recovery, long-running-operation polling).
- **vps-health-report** — a standardized HTML server health report (plus JSON sidecar
  and delta), driven by `vps_health_check`.

## Agents (`.claude/agents/`)

`vps-troubleshooter`, `deployment-runner`, `vps-health-reporter`.

## Build

Requires a recent stable Rust toolchain. Rust dependencies (including `rmcp = "1.8"`
from crates.io) are fetched by Cargo. On Linux, the build needs GCC or Clang.

```sh
cargo build --release
# Binary: target/release/ssh-mcp  (ssh-mcp.exe on Windows)
```

Prebuilt binaries for Linux, macOS, and Windows are attached to every tagged release on
the [Releases page](https://github.com/Mnntn/ssh-mcp/releases) (produced
by the `release` GitHub Actions workflow).

## Register with an MCP client

Claude Code:

```sh
claude mcp add ssh-mcp --scope user -- /path/to/ssh-mcp/target/release/ssh-mcp
```

Or in an MCP settings file:

```json
{
  "mcpServers": {
    "ssh-mcp": {
      "command": "/path/to/ssh-mcp/target/release/ssh-mcp"
    }
  }
}
```

The server speaks MCP over stdio; all logging goes to stderr (set `RUST_LOG=info` to see
broker/role messages).

## Configuration

- **Environment variable prefix:** `SSH_MCP_`. The old `SSHCONNECT_` names are still read
  as a fallback.
- **Host-key checking:** strict by default, against the known_hosts files of `ssh -G`
  and `~/.config/ssh-mcp/known_hosts` (`SSH_MCP_KNOWN_HOSTS` overrides the path). See the
  «Host key» section above. The old `SSH_MCP_HOST_KEY_CHECK`, `SSHCONNECT_HOST_KEY_CHECK`
  and `VPS_HOST_KEY_CHECK` variables are gone.
- **SSH client config:** resolution is delegated to the local OpenSSH client —
  `ssh_connect` runs `ssh -G <host>` and uses the HostName, User, Port and IdentityFile
  it reports, so `Host`/`Match` blocks, `Include`s, wildcards, percent tokens,
  canonicalization and OpenSSH's own defaults (User = the local account, Port 22) all
  behave exactly as they do for `ssh` itself. Explicit arguments still win. With no
  `ssh` on PATH, only the local account name is inferred.
- **ssh-agent:** identities held by the agent are offered after any password and key file.
  On Unix the socket comes from `SSH_AUTH_SOCK`; on Windows the OpenSSH named pipe
  (`\\.\pipe\openssh-ssh-agent`) is used when that variable is unset. Pass
  `useAgent: false` to force a specific credential instead. RSA identities are signed
  with the strongest hash the server advertises, so agent auth also works against
  OpenSSH 8.8+, which rejects SHA-1 `ssh-rsa`.

## Broker (multi-instance connection sharing)

The first instance becomes the owner of a per-machine rendezvous endpoint and holds the
live connections:

- **Windows:** the named pipe `\\.\pipe\ssh-mcp-broker-v1`.
- **Linux/macOS:** the Unix socket `broker-v1.sock` in the directory `ssh-mcp-<uid>`
  under `$XDG_RUNTIME_DIR` (or the temp dir when it is unset). The directory is 0700 and
  must belong to the current user; the socket is 0600. If that path is longer than the
  `sun_path` limit (103 bytes on macOS), the directory is `/tmp/ssh-mcp-<uid>` instead.
  If no usable path exists, the error is logged and the instance runs as a standalone
  owner.

Later instances act as proxies that forward `tools/call` to the owner, so a connection
opened in one client is usable from another. Tool schemas are served locally by every
instance. On a platform with neither transport, each instance is a standalone owner.

If the owner process exits, the next call through a proxy runs the election again. One
process becomes the new owner: it reads its own inventory, keeps the pool, the audit log
and the tunnels, and checks the policy itself. The other proxies connect to it. On Unix
the election runs under a lock file next to the socket, so two proxies never both become
owners. Connections and tunnels of the old owner are lost; the new owner opens a
connection again on the first call that names the server.

A call is repeated after the election once, and only if it never reached the old owner.
If the owner exited while the call was running, the result is unknown: the call returns
an error and is not repeated. Check the server state before you run it again.

## Tests

```sh
cargo test --bin ssh-mcp
```

Unit tests cover `ssh -G` alias resolution, inventory parsing, name resolution, the
single-flight connection pool, the one-off connection check, every policy mode and
rule, the parameter checks, audit masking and the audit file. The policy also runs end
to end against an in-process SSH server, both directly and through a broker proxy on a
Unix socket in a temporary directory, with a test client that accepts, declines,
cancels or does not support elicitation. Auto-connect, reconnect
after a dropped connection and the no-retry rule run against an in-process SSH server on
127.0.0.1. Protocol and
broker behavior are checked by sending an `initialize` + `tools/list` sequence to the
binary and by running two instances to confirm owner/proxy election. Broker re-election
runs in one process with a socket in a temporary directory: a proxy takes over after the
owner exits, two proxies elect exactly one new owner, a call cut off by the owner's exit
is not repeated, and the socket directory and socket are private.

## License

MIT — see [LICENSE](LICENSE).
