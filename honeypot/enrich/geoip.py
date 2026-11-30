# обогащение ip: maxmind, если есть база, иначе встроенный справочник
import ipaddress
import os
import socket
from collections import Counter
from pathlib import Path

# небольшой встроенный справочник — на случай, если базы нет
_ROWS = [
    ("185.10.1.0/24", "RU", "AS49505", "Selectel"),
    ("45.33.2.0/24", "US", "AS63949", "Linode"),
    ("103.77.4.0/24", "SG", "AS13335", "Cloudflare"),
    ("91.200.8.0/24", "UA", "AS200000", "Example Hosting"),
    ("194.5.6.0/24", "NL", "AS60781", "LeaseWeb"),
    ("1.1.1.0/24", "US", "AS13335", "Cloudflare"),
    ("5.9.0.0/16", "DE", "AS24940", "Hetzner"),
    ("88.99.0.0/16", "DE", "AS24940", "Hetzner"),
    ("159.69.0.0/16", "DE", "AS24940", "Hetzner"),
    ("46.101.0.0/16", "DE", "AS14061", "DigitalOcean"),
    ("165.227.0.0/16", "US", "AS14061", "DigitalOcean"),
    ("178.62.0.0/16", "GB", "AS14061", "DigitalOcean"),
    ("89.248.0.0/16", "NL", "AS202425", "IP Volume"),
    ("162.142.125.0/24", "US", "AS398324", "Censys"),
    ("198.235.24.0/24", "US", "AS398324", "Censys"),
]
_NETWORKS = [(ipaddress.ip_network(net), country, asn, org)
             for net, country, asn, org in _ROWS]
UNKNOWN = {"country": "??", "asn": "-", "org": "unknown", "source": "none"}

_READERS = {"loaded": False, "city": None, "asn": None}


def _open_db(path):
    if not path or not Path(path).exists():
        return None
    try:
        import geoip2.database
        return geoip2.database.Reader(path)
    except Exception:
        return None


def _readers():
    # базы ищем в configs, путь можно переопределить переменными окружения
    if not _READERS["loaded"]:
        _READERS["loaded"] = True
        city = os.environ.get("GEOIP_CITY_DB", "configs/GeoLite2-City.mmdb")
        asn = os.environ.get("GEOIP_ASN_DB", "configs/GeoLite2-ASN.mmdb")
        _READERS["city"] = _open_db(city)
        _READERS["asn"] = _open_db(asn)
    return _READERS["city"], _READERS["asn"]


def _from_maxmind(ip, city, asn):
    # city даёт страну, asn — номер и провайдера
    data = {}
    if city is not None:
        try:
            rec = city.city(ip)
            data["country"] = rec.country.iso_code or "??"
        except Exception:
            pass
    if asn is not None:
        try:
            rec = asn.asn(ip)
            number = rec.autonomous_system_number
            data["asn"] = f"AS{number}" if number else "-"
            data["org"] = rec.autonomous_system_organization or "unknown"
        except Exception:
            pass
    return data


def _offline(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return dict(UNKNOWN)
    for net, country, asn, org in _NETWORKS:
        if addr in net:
            return {"country": country, "asn": asn, "org": org,
                    "source": "offline"}
    return {"country": "??", "asn": "-", "org": "unknown",
            "source": "offline"}


def lookup(ip, city_reader=None, asn_reader=None):
    # сначала maxmind, потом встроенный справочник
    if city_reader is None and asn_reader is None:
        city_reader, asn_reader = _readers()
    data = _offline(ip)
    mm = _from_maxmind(ip, city_reader, asn_reader)
    if mm:
        for key, value in mm.items():
            if value and value not in ("??", "-", "unknown"):
                data[key] = value
        if mm.get("country") or mm.get("asn"):
            data["source"] = "maxmind"
    return data


def reverse_dns(ip, resolver=socket.gethostbyaddr):
    # ptr-запись, по умолчанию через системный резолвер
    try:
        host, _, _ = resolver(ip)
        return host
    except OSError:
        return ""


def enrich_ip(ip, dns=False):
    data = lookup(ip)
    data["ptr"] = reverse_dns(ip) if dns else ""
    return data


def enrich_events(events, dns=False):
    # добавляем поле enrich в копии событий
    cache = {}
    for e in events:
        ip = e.get("src_ip", "")
        if ip not in cache:
            cache[ip] = enrich_ip(ip, dns)
        item = dict(e)
        item["enrich"] = cache[ip]
        yield item


def count_by(events, field="country", dns=False):
    # сколько событий пришло из каждой страны/провайдера
    return Counter(e["enrich"][field] for e in enrich_events(events, dns))