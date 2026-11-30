# Архитектура

## Общая схема

Проект делится на три слоя:

1. сенсоры — принимают подключения и превращают действия атакующего в события;
2. общая часть — формат события, логгер и хранилище;
3. аналитика — читает базу и собирает отчёт, дашборд и IoC.

Сенсоры не знают, как данные будут анализировать, а аналитика не лезет в сеть. Связывает их только база.

## Поток события

1. Сенсор принимает подключение (`sensors/ssh_server.py`, `http_server.py`, `telnet_server.py`).
2. Создаётся событие `Event` (`events.py`).
3. `EventLogger` (`logger.py`) пишет его в `logs/events.jsonl` и в SQLite (`storage/db.py`).
4. Аналитика читает базу: `analysis/sessions.py`, `analysis/mitre.py`, `analysis/ioc.py`, `analysis/stats.py`.
5. `analysis/report.py` собирает Markdown, `dashboard/html_dashboard.py` — HTML.
6. `enrich/geoip.py` добавляет к IP страну, ASN и провайдера.

## Событие

Поля: `service`, `event_type`, `src_ip`, `src_port`, `session_id`, `ts`, `payload`.

Типы: `connect`, `auth`, `command`, `download`, `http_request`, `disconnect`.

`payload` — словарь, у каждого типа свой набор: логин и пароль, команда, URL, найденные атаки и так далее.

## База

Таблица `events`: `id`, `ts`, `service`, `event_type`, `src_ip`, `src_port`, `session_id`, `payload`.

`payload` хранится как JSON. Индексы по `src_ip` и `session_id`. `get_events` отдаёт события с конца — `ORDER BY id DESC`.

## Сенсоры

### SSH

Работает на `asyncssh`. Свой баннер, лимит соединений, лимит попыток пароля и таймаут простоя. После входа атакующий попадает в `FakeShell`.

HASSH считается по `KEXINIT` клиента: `md5(kex;enc;mac;comp)`. Он пишется в событие `auth` и помогает отличать инструменты, даже если атакующий поменял версию в баннере.

### HTTP

Работает на `aiohttp`. Один обработчик на все пути: отдаёт фейковую админку на `/`, `/admin`, `/login`, `/wp-login.php` и `/phpmyadmin`.

Строка запроса, тело и `User-Agent` проверяются регулярками на SQLi, XSS, traversal, RCE и сканеры. Запросы с одного IP в пределах 5 минут считаются одной сессией.

### Telnet

Работает на `asyncio`. Минимально разбирает IAC-последовательности, спрашивает логин и пароль, при слабом пароле пускает в ту же `FakeShell`.

### Поддельная консоль

`shell/fake_shell.py` держит виртуальную файловую систему и набор команд: `pwd`, `cd`, `ls`, `cat`, `whoami`, `id`, `uname`, `echo`, `wget`, `curl`, `chmod`, `ps`, `history`, `grep`, `wc`, `head`, `tail`.

Понимает `;`, `&&`, `||` и пайпы. `wget` и `curl` ничего не скачивают: генерируют заглушку, считают sha256 и складывают её в `quarantine/`. Сенсор превращает это в событие `download`.

## Аналитика

- `sessions` — группирует события по `session_id`, классифицирует сессию (`recon`, `dropper`, `bruteforce`, `web_attack`, `web_probe`, `failed_login`, `scan`) и пытается понять, бот это или человек.
- `mitre` — правила «команда или атака → техника ATT&CK».
- `ioc` — достаёт URL, домены, IP и хэши. В блоклист попадают опасные сессии и IP с перебором паролей.
- `stats` — топы IP, логинов, паролей и команд, события по дням.
- `enrich` — страна, ASN и провайдер. Если в `configs/` лежат базы MaxMind, берёт из них, иначе из встроенного справочника подсетей.

## Настройки

`configs/settings.json` → `honeypot/config.py` → `app.start_all`. Флаги командной строки перекрывают конфиг.
