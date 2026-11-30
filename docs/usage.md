# Использование

## Локальный запуск

```cmd
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m honeypot
```

По умолчанию поднимаются SSH на `2222`, HTTP на `8080` и Telnet на `2323`.

## Проверка вручную

SSH:

```cmd
ssh root@127.0.0.1 -p 2222
```

Пароль из `configs/settings.json` — по умолчанию подходят `123456`, `admin`, `password`, `root`, `1234` и `qwerty`.

HTTP: открыть `http://127.0.0.1:8080/admin`.

Telnet:

```cmd
telnet 127.0.0.1 2323
```

## Симулятор

Симулятор сам создаёт трафик: стучится в SSH, перебирает пароли, заходит и выполняет команды, ходит по веб-приманке.

```cmd
python -m honeypot.simulate --scans 10 --brutes 5 --bots 8 --webs 10 --one-ip
```

Основные параметры:

- `--scans` — сколько раз просто постучаться в SSH;
- `--brutes` — сколько ботов перебирают пароли;
- `--attempts` — сколько попыток делает один бот;
- `--bots` и `--humans` — сколько ботов и людей заходят и выполняют команды;
- `--webs` — сколько веб-проверок сделать;
- `--one-ip` — все подключения с `127.0.0.1`.

`--one-ip` лучше включать на Windows: без него симулятор пытается занять другие адреса, и это обычно не получается.

## Отчёт

```cmd
python -m honeypot.analysis.report --db logs/events.db --out logs/report.md
```

В отчёте: сводка, сервисы, типы сессий, бот или человек, топы IP/логинов/паролей/команд, веб-атаки, IP с перебором паролей, IoC, MITRE ATT&CK и география IP.

## Дашборд

```cmd
python -m honeypot.dashboard.html_dashboard --db logs/events.db --out logs/dashboard.html
```

Открыть `logs/dashboard.html` в браузере. Страница статическая — интернет и сервер для неё не нужны.

## Настройки

Порты, пути, слабые пароли и лимиты лежат в `configs/settings.json`. Флаги командной строки важнее конфига:

```cmd
python -m honeypot --ssh-port 2222 --http-port 8080 --telnet-port 2323
```

`--telnet-port 0` отключает telnet.

## География IP

Чтобы получить полную базу, положи `GeoLite2-City.mmdb` и `GeoLite2-ASN.mmdb` в `configs/`. Файлы берутся с maxmind.com, нужна бесплатная регистрация.

Если баз нет, используется встроенный справочник по подсетям. Пути можно задать переменными `GEOIP_CITY_DB` и `GEOIP_ASN_DB`.

## Docker

```cmd
docker compose up --build
```

Контейнер работает не от root, с `read_only` и без лишних прав. Данные лежат в volume `honeypot_data` (`/data` внутри контейнера).

## VPS

1. Перенести настоящий SSH на `22022`.
2. В `docker-compose.yml` раскомментировать проброс `22:2222` и `80:8080`.
3. Запустить:

```cmd
docker compose up -d
```

4. Забрать базу к себе:

```cmd
scp root@vps:/path/events.db .
```

5. Собрать отчёт локально:

```cmd
python -m honeypot.analysis.report --db events.db --out report.md
```

## Если что-то не работает

- **Порт занят** — поменять в `configs/settings.json` или флагом `--ssh-port`.
- **Нет событий** — проверить, что клиент дошёл до приманки: порт открыт, фаервол не режет.
- **Пустой отчёт** — в базе нет событий, сначала прогнать симулятор.
- **Пустая география** — IP нет в справочнике; положить базы MaxMind в `configs/` или добавить подсеть в `_ROWS`.
