# дашборд: один html файл с графиками, без библиотек
import argparse
from collections import Counter
from datetime import datetime, timezone
from html import escape
from pathlib import Path

from honeypot.analysis import ioc, mitre, sessions, stats
from honeypot.enrich import geoip
from honeypot.events import HTTP_REQUEST
from honeypot.storage.db import Storage

STYLE = """
body {
    font-family: Arial, Helvetica, sans-serif;
    background: #f2f2f2;
    color: #222;
    margin: 0;
    padding: 24px;
}
.page {
    max-width: 1100px;
    margin: 0 auto;
    background: #fff;
    border: 1px solid #ccc;
    padding: 24px 28px;
}
h1 { font-size: 24px; margin: 0 0 4px; }
h2 { font-size: 17px; margin: 26px 0 10px; padding-bottom: 4px; border-bottom: 1px solid #ddd; }
h3 { font-size: 14px; margin: 0 0 8px; }
.sub { color: #666; font-size: 13px; margin: 0 0 20px; }
.summary { display: flex; gap: 14px; flex-wrap: wrap; margin-bottom: 8px; }
.summary div { border: 1px solid #ccc; background: #fafafa; padding: 8px 14px; min-width: 110px; }
.summary b { display: block; font-size: 20px; }
.summary span { color: #666; font-size: 12px; }
.cols { display: flex; gap: 18px; flex-wrap: wrap; }
.col { flex: 1; min-width: 320px; }
.box { border: 1px solid #ccc; padding: 10px 12px; margin-bottom: 12px; }
.row { display: flex; align-items: center; gap: 6px; font-size: 13px; margin: 3px 0; }
.name { width: 42%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-family: Consolas, monospace; }
.bar { flex: 1; background: #e8e8e8; height: 12px; }
.bar span { display: block; height: 100%; background: #5b84c4; }
.num { width: 48px; text-align: right; color: #444; }
.empty { color: #888; font-size: 13px; margin: 0; }
.note { color: #888; font-size: 12px; margin-top: 24px; border-top: 1px solid #ddd; padding-top: 8px; }
"""


def number_card(label, value):
    return (f"<div><b>{escape(str(value))}</b>"
            f"<span>{escape(label)}</span></div>")


def bar_chart(title, rows):
    # rows: список (название, число)
    # всё, что пришло от атакующих, экранируем
    out = [f"<div class='box'><h3>{escape(title)}</h3>"]
    if not rows:
        out.append("<p class='empty'>нет данных</p>")
    else:
        biggest = max(n for _, n in rows) or 1
        for name, n in rows:
            width = max(round(n * 100 / biggest), 1)
            name = escape(str(name))
            out.append(f"<div class='row'><span class='name' title=\"{name}\">{name}</span>"
                       f"<div class='bar'><span style='width:{width}%'></span></div>"
                       f"<span class='num'>{n}</span></div>")
    out.append("</div>")
    return "\n".join(out)


def page(body):
    return ("<!doctype html><html lang='ru'><head><meta charset='utf-8'>"
            "<title>Honeypot — статистика</title><style>" + STYLE + "</style></head><body>"
            + body + "</body></html>")


def build_html(storage, top=10):
    events = storage.get_events(limit=1000000)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
    head = (f"<h1>Honeypot — статистика</h1>"
            f"<p class='sub'>обновлено {now} UTC. Данные взяты из базы событий.</p>")

    if not events:
        return page("<div class='page'>" + head + "<p>Событий пока нет.</p></div>")

    times = [e["ts"] for e in events]
    head = (f"<h1>Honeypot — статистика</h1>"
            f"<p class='sub'>обновлено {now} UTC, период {min(times)[:10]} — {max(times)[:10]}. "
            f"Данные взяты из базы событий.</p>")

    labels, actors = sessions.summarize(storage)
    techs, tactics = mitre.summarize(storage)
    found = ioc.collect(storage)

    web = Counter()
    for e in storage.get_events(event_type=HTTP_REQUEST, limit=1000000):
        web.update(e["payload"].get("attacks", []))

    summary = "".join([
        number_card("событий", len(events)),
        number_card("сессий", len(sessions.load_sessions(storage))),
        number_card("уникальных ip", len(storage.count_by("src_ip"))),
        number_card("ip в блоклисте", len(ioc.bad_ips(storage))),
    ])

    tech_rows = [(f"{t} {mitre.TECHNIQUES[t][0]}", n) for t, n in techs.most_common(top)]

    traffic = "".join([
        bar_chart("События по сервисам",
                  [(r["value"], r["cnt"]) for r in storage.count_by("service")]),
        bar_chart("Типы сессий", labels.most_common()),
        bar_chart("Бот или человек", actors.most_common()),
        bar_chart("События по дням (последние 14)", stats.events_per_day(storage)[-14:]),
    ])

    geo = "".join([
        bar_chart("Топ IP", stats.top_ips(storage, top)),
        bar_chart("Страны", geoip.count_by(events).most_common(top)),
        bar_chart("Провайдеры", geoip.count_by(events, "org").most_common(top)),
    ])

    creds = "".join([
        bar_chart("Топ логинов (SSH)", stats.top_payload(storage, "auth", "user", top)),
        bar_chart("Топ паролей (SSH)", stats.top_payload(storage, "auth", "password", top)),
        bar_chart("Топ команд", stats.top_payload(storage, "command", "cmd", top)),
    ])

    attacks = "".join([
        bar_chart("Веб-атаки", web.most_common()),
        bar_chart("MITRE: тактики", tactics.most_common()),
        bar_chart("MITRE: техники", tech_rows),
    ])

    indicators = "".join([
        bar_chart("IoC: домены", found["domains"].most_common(top)),
        bar_chart("IoC: URL", found["urls"].most_common(top)),
    ])

    body = (
        "<div class='page'>" + head
        + f"<div class='summary'>{summary}</div>"
        + "<h2>Трафик и сессии</h2><div class='cols'>"
        + f"<div class='col'>{traffic}</div><div class='col'>{geo}</div></div>"
        + "<h2>Логины, пароли и команды</h2><div class='cols'>"
        + f"<div class='col'>{creds}</div></div>"
        + "<h2>Атаки и индикаторы</h2><div class='cols'>"
        + f"<div class='col'>{attacks}</div><div class='col'>{indicators}</div></div>"
        + "<p class='note'>Страница собрана скриптом honeypot/dashboard/html_dashboard.py. "
        + "Её можно открыть без интернета.</p>"
        + "</div>"
    )
    return page(body)


def save_dashboard(storage, path="logs/dashboard.html"):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(build_html(storage), encoding="utf-8")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--db", default="logs/fake.db")
    p.add_argument("--out", default="logs/dashboard.html")
    args = p.parse_args()
    save_dashboard(Storage(args.db), args.out)
    print("дашборд сохранён:", args.out)
