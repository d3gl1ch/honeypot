# Honeypot с анализом атак

Семестровая работа по компьютерной безопасности. Honeypot на Python: он принимает подключения, записывает, что делает атакующий, и показывает это в отчёте и на HTML-странице.

Делали вдвоём: сенсоры и поддельная консоль — одна часть, анализ и вывод — вторая.

## Что стоит на приманках

Подняты три сервиса:

- SSH на `2222`;
- HTTP на `8080`;
- Telnet на `2323`.

SSH и Telnet пускают по слабым паролям в поддельную консоль. HTTP отдаёт фейковую админку и ищет SQLi, XSS, traversal, RCE и сканеры.

В консоли работают `pwd`, `cd`, `ls`, `cat`, `whoami`, `id`, `uname`, `echo`, `wget`, `curl`, `chmod`, `ps`, `history`, `grep`, `wc`, `head`, `tail`. Понимает `;`, `&&`, `||` и пайпы. Файлы, которые «скачивают» через `wget` или `curl`, сохраняются в `quarantine/`, для них считается sha256.

## Что видно в аналитике

События пишутся в `logs/events.jsonl` и в SQLite. Дальше по ним собирается:

- разбор сессий и попытка понять, бот это или человек;
- HASSH для SSH — отпечаток клиента по спискам алгоритмов, а не по баннеру;
- HTTP-запросы с одного IP в пределах 5 минут считаются одной сессией;
- привязка действий к MITRE ATT&CK;
- IoC: URL, домены, IP, хэши и блоклист;
- страна, ASN и провайдер по IP;
- отчёт в Markdown и HTML-дашборд.

## Как это работает

Сенсор принимает подключение и создаёт событие. `EventLogger` пишет его в `jsonl` и в SQLite. Аналитика читает базу: группирует события по сессиям, ищет техники MITRE, собирает IoC и считает статистику. Отчёт и дашборд — просто читатели базы, на работу сенсоров они не влияют.

## Структура

```
honeypot/
  sensors/   ssh, http, telnet — приманки
  shell/     поддельная консоль
  analysis/  сессии, MITRE, IoC, статистика, отчёт
  dashboard/ HTML-дашборд
  enrich/    страна, ASN и провайдер по IP
  events.py  общий формат события
  logger.py  запись в jsonl и SQLite
  storage/   SQLite
configs/     настройки
tests/       тесты
```

## Запуск

Проверяли на Windows 11, запускали из `cmd`. Нужен Python 3.11 или новее (в Docker стоит 3.12).

```cmd
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m honeypot
```

После запуска:

- SSH: `ssh root@127.0.0.1 -p 2222`
- HTTP: `http://127.0.0.1:8080/admin`
- Telnet: `telnet 127.0.0.1 2323`

Пароли по умолчанию: `123456`, `admin`, `password`, `root`, `1234`, `qwerty`.

## Настройки

Порты, пути, слабые пароли и лимиты лежат в `configs/settings.json`. Флаги командной строки важнее конфига:

```cmd
python -m honeypot --ssh-port 2222 --telnet-port 0
```

`--telnet-port 0` отключает telnet, если он не нужен.

Если положить `GeoLite2-City.mmdb` и `GeoLite2-ASN.mmdb` в `configs/`, страна и провайдер будут браться из MaxMind. Без них работает встроенный справочник по подсетям. Пути можно задать через `GEOIP_CITY_DB` и `GEOIP_ASN_DB`.

## Как проверить, что всё работает

Проще всего симулятором. Он сам стучится в SSH, перебирает пароли, заходит и выполняет команды, а ещё ходит по веб-приманке:

```cmd
python -m honeypot.simulate --scans 10 --brutes 5 --bots 8 --webs 10 --one-ip
```

`--one-ip` — все подключения с `127.0.0.1`. Без него симулятор пытается занять другие адреса, а на Windows это обычно не получается.

Потом можно собрать отчёт и дашборд:

```cmd
python -m honeypot.analysis.report --db logs/events.db --out logs/report.md
python -m honeypot.dashboard.html_dashboard --db logs/events.db --out logs/dashboard.html
```

`logs/report.md` — обычный Markdown. `logs/dashboard.html` открывается в браузере.

## Docker

```cmd
docker compose up --build
```

Контейнер работает не от root, с `read_only` и без лишних прав. Данные лежат в volume `honeypot_data` (`/data` внутри).

## Тесты

```cmd
.venv\Scripts\python -m pytest -q
```

Тестов больше 60. Они поднимают серверы на свободных портах (`229x`, `239x`, `809x`), так что можно запускать на своей машине, ничего не мешает.

## Ветки

- `sensors` — приманки и поддельная консоль;
- `analysis` — анализ, отчёт, дашборд;
- `main` — общая часть и итоговая сборка.