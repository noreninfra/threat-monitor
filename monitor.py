#!/usr/bin/env python3
"""Мониторинг событий Suricata, репутации IP и известных уязвимостей."""

import argparse
import csv
import getpass
import hashlib
import ipaddress
import json
import math
import os
import re
import sqlite3
import sys
import time
import warnings
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import quote
from uuid import uuid4

import pandas as pd
import requests
from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.figure import Figure
from matplotlib.ticker import MaxNLocator

from notifications import notification_result
from vulners_source import fetch_vulners, normalize_cve, validate_demo_record

ROOT = Path(__file__).resolve().parent
DEMO_LOG = ROOT / "data" / "suricata_eve.jsonl"
DEMO_VT = ROOT / "data" / "virustotal_demo.json"
DEMO_VULNERS = ROOT / "data" / "vulners_demo.json"
RULES = ("suricata_alert", "dns_rate", "vt_reputation", "vulners_cvss")
REACTIONS = {
    "suricata_alert": "notify",
    "dns_rate": "notify",
    "vt_reputation": "simulate_block",
    "vulners_cvss": "recommend_update",
}
KNOWN_PRODUCTS = {
    "CVE-2021-44228": "Apache Log4j Core",
    "CVE-2023-38545": "curl/libcurl",
    "CVE-2023-38546": "curl/libcurl",
}
MAX_LOG_LINE_BYTES = 4 * 1024 * 1024
MAX_WARNING_DETAILS = 20
MAX_CONSOLE_FINDINGS = 25
MAX_FIXTURE_BYTES = 256 * 1024
MAX_ENV_BYTES = 16 * 1024
LOCAL_API_KEYS = frozenset(("VT_API_KEY", "VULNERS_API_KEY"))
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
MAX_INPUTS = 4
MAX_CVES = 8
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
TIMESTAMP_FORMAT = re.compile(
    r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?)"
    r"(Z|[+-]\d{2}:?\d{2})",
    re.ASCII,
)


VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/"
TELEGRAM_URL = "https://api.telegram.org/bot{}/sendMessage"
NETWORK_TIMEOUT = (5, 20)
VT_MAX_RESPONSE_BYTES = 1024 * 1024
TELEGRAM_MAX_RESPONSE_BYTES = 64 * 1024
VT_STAT_FIELDS = ("malicious", "suspicious", "harmless", "undetected")
VT_MAX_STAT = 10000
VT_HTTP_HINTS = {
    401: "неверный API-ключ",
    403: "доступ запрещён",
    404: "отчёт об IP отсутствует",
    429: "исчерпана квота API",
}
TELEGRAM_HTTP_HINTS = {
    400: "проверьте ID чата",
    401: "проверьте токен бота",
    403: "бот не может отправить сообщение в чат",
    429: "превышен лимит запросов",
}


def read_secret(prompt):
    """Запрашивает скрытый ввод в интерактивном терминале."""
    if sys.stdin is None or not sys.stdin.isatty():
        raise ValueError("Скрытый ввод доступен в интерактивном терминале")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            value = getpass.getpass(prompt).strip()
    except getpass.GetPassWarning:
        raise ValueError("Терминал не поддерживает скрытый ввод") from None
    except (EOFError, KeyboardInterrupt, OSError):
        raise ValueError("Ввод отменён") from None
    if not value:
        raise ValueError("Пустое значение")
    return value


def validate_vt(payload):
    """Возвращает IP и четыре проверенных счётчика из отчёта VirusTotal."""
    try:
        data = payload["data"]
        if data["type"] != "ip_address":
            raise ValueError
        ip = canonical_ip(data["id"])
        stats = data["attributes"]["last_analysis_stats"]
        if not isinstance(stats, dict):
            raise ValueError
        trusted_stats = {field: stats[field] for field in VT_STAT_FIELDS}
        if any(
            type(value) is not int or not 0 <= value <= VT_MAX_STAT
            for value in trusted_stats.values()
        ):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise ValueError(
            "Некорректный ответ VirusTotal: нужны IP и четыре счётчика анализа"
        ) from None
    return ip, trusted_stats


def _check_api_status(response, service, hints):
    status = response.status_code
    if status == 200:
        return
    if type(status) is not int or not 100 <= status <= 599:
        raise RuntimeError("{}: некорректный HTTP-статус".format(service))
    hint = hints.get(status, "запрос не выполнен")
    raise RuntimeError("{}: HTTP {} ({})".format(service, status, hint))


def _api_response_hook(service, hints):
    def reject_error_response(response, **kwargs):
        # Requests может читать тело ответа 3xx даже без перехода по нему.
        try:
            _check_api_status(response, service, hints)
        except RuntimeError:
            response.close()
            raise

    return reject_error_response


def _read_api_json(response, service, hints, byte_limit):
    _check_api_status(response, service, hints)
    body = bytearray()
    deadline = time.monotonic() + 30
    for chunk in response.iter_content(chunk_size=8192):
        if time.monotonic() >= deadline:
            raise RuntimeError(f"{service}: слишком долгое чтение ответа")
        if len(body) + len(chunk) > byte_limit:
            raise ValueError(
                "{}: ответ превышает допустимый размер".format(service)
            )
        body.extend(chunk)
    try:
        return json.loads(
            body.decode("utf-8"),
            parse_constant=reject_json_constant,
            parse_int=parse_json_int,
        )
    except (ValueError, RecursionError):
        raise ValueError("{}: некорректный JSON".format(service)) from None


def fetch_vt(ip, key, session):
    """Запрашивает отчёт о переданном IP по HTTPS."""
    ip = canonical_ip(ip)
    if not isinstance(key, str) or not re.fullmatch(r"[!-~]{1,256}", key):
        raise ValueError("Некорректный формат API-ключа VirusTotal")

    try:
        with session.get(
            VT_URL + quote(ip, safe=""),
            headers={"x-apikey": key, "accept": "application/json"},
            timeout=NETWORK_TIMEOUT,
            allow_redirects=False,
            stream=True,
            verify=True,
            hooks={
                "response": _api_response_hook("VirusTotal", VT_HTTP_HINTS)
            },
        ) as response:
            payload = _read_api_json(
                response, "VirusTotal", VT_HTTP_HINTS, VT_MAX_RESPONSE_BYTES
            )
    except requests.RequestException:
        raise RuntimeError(
            "VirusTotal: ошибка соединения или тайм-аут"
        ) from None

    returned_ip, stats = validate_vt(payload)
    if returned_ip != ip:
        raise ValueError("VirusTotal вернул отчёт о другом IP")
    return {
        "data": {
            "type": "ip_address",
            "id": ip,
            "attributes": {"last_analysis_stats": stats},
        }
    }


def send_telegram(total, by_rule, token, chat_id, guidance):
    """Отправляет в указанный чат сводку с фиксированными названиями правил."""
    if not isinstance(token, str) or not re.fullmatch(
        r"[1-9][0-9]{0,19}:[A-Za-z0-9_-]{1,128}", token
    ):
        raise ValueError("Некорректный формат токена Telegram")

    if isinstance(chat_id, str) and re.fullmatch(
        r"-?[1-9][0-9]{0,15}", chat_id
    ):
        chat_id = int(chat_id)
    if not (
        type(chat_id) is int
        and 0 < abs(chat_id) < 2**52
        or isinstance(chat_id, str)
        and re.fullmatch(r"@[A-Za-z][A-Za-z0-9_]{3,31}", chat_id)
    ):
        raise ValueError("Некорректный ID чата Telegram")

    if not isinstance(by_rule, dict) or by_rule.keys() - RULES:
        raise ValueError("Некорректные правила в сводке Telegram")
    counts = {rule: by_rule.get(rule, 0) for rule in RULES}
    if (
        type(total) is not int
        or not 0 <= total <= 2**53 - 1
        or any(
            type(count) is not int or not 0 <= count <= total
            for count in counts.values()
        )
        or sum(counts.values()) != total
    ):
        raise ValueError("Некорректные счётчики в сводке Telegram")

    lines = ["Мониторинг угроз", "Всего срабатываний: {}".format(total)]
    lines.extend(
        "{}: {}".format(rule, count) for rule, count in counts.items()
    )
    lines.extend(guidance[:3])
    try:
        with requests.Session() as session, session.post(
            TELEGRAM_URL.format(token),
            json={"chat_id": chat_id, "text": "\n".join(lines)},
            timeout=NETWORK_TIMEOUT,
            allow_redirects=False,
            stream=True,
            verify=True,
            hooks={
                "response": _api_response_hook("Telegram", TELEGRAM_HTTP_HINTS)
            },
        ) as response:
            payload = _read_api_json(
                response,
                "Telegram",
                TELEGRAM_HTTP_HINTS,
                TELEGRAM_MAX_RESPONSE_BYTES,
            )
    except requests.RequestException:
        raise RuntimeError(
            "Telegram: ошибка соединения или тайм-аут"
        ) from None
    if not isinstance(payload, dict) or payload.get("ok") is not True:
        raise RuntimeError("Telegram не подтвердил отправку")


def reject_json_constant(value):
    raise ValueError("Недопустимая константа JSON: " + value)


def parse_json_int(value):
    digits = value[1:] if value.startswith("-") else value
    if len(digits) > 20:
        raise ValueError("Слишком большое целое в JSON")
    return int(value)


def to_json(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False)


def parse_time(value):
    """Преобразует время EVE с часовым поясом в целые микросекунды UTC."""
    match = (
        TIMESTAMP_FORMAT.fullmatch(value) if isinstance(value, str) else None
    )
    if not match:
        raise ValueError("Некорректная метка времени EVE")
    local_time, offset = match.groups()
    seconds, dot, fraction = local_time.partition(".")
    if dot:
        local_time = seconds + dot + fraction.ljust(6, "0")
    if offset == "Z":
        offset = "+00:00"
    elif len(offset) == 5:
        offset = offset[:3] + ":" + offset[3:]
    if int(offset[1:3]) > 23 or int(offset[4:6]) > 59:
        raise ValueError("Некорректное смещение часового пояса")
    utc_time = datetime.fromisoformat(local_time + offset).astimezone(
        timezone.utc
    )
    delta = utc_time - EPOCH
    return (
        delta.days * 86400 + delta.seconds
    ) * 1_000_000 + delta.microseconds


def canonical_ip(value):
    if not isinstance(value, str) or "%" in value or len(value) > 45:
        raise ValueError("Ожидается IPv4 или IPv6 без идентификатора зоны")
    address = ipaddress.ip_address(value)
    return str(getattr(address, "ipv4_mapped", None) or address)


def bounded_log_lines(stream, checksum):
    """Читает строки с ограничением размера и хеширует весь файл побайтно."""
    number = 0
    while True:
        chunk = stream.readline(MAX_LOG_LINE_BYTES + 1)
        if not chunk:
            break
        number += 1
        checksum.update(chunk)
        if len(chunk) <= MAX_LOG_LINE_BYTES:
            yield number, chunk
            continue
        while chunk and not chunk.endswith(b"\n"):
            chunk = stream.readline(MAX_LOG_LINE_BYTES + 1)
            checksum.update(chunk)
        yield number, None


def add_finding(db, source, rule, ip, level, description, evidence):
    db.execute(
        "INSERT INTO findings(source, rule, ip, level, description, evidence) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (source, rule, ip, level, description, to_json(evidence)),
    )


def collect_cves(db, alert):
    metadata = alert.get("metadata")
    if not isinstance(metadata, dict):
        return
    values = metadata.get("cve", [])
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, list):
        return
    for raw in values[:64]:
        try:
            cve = normalize_cve(raw)
        except ValueError:
            continue
        db.execute(
            "INSERT OR IGNORE INTO cve_candidates(cve) VALUES (?)", (cve,)
        )


def collect_eve_record(db, event):
    """Из события сохраняются только поля, необходимые для правил."""
    if not isinstance(event, dict):
        raise ValueError("Строка EVE должна содержать объект JSON")
    kind = event.get("event_type")
    if not isinstance(kind, str) or not kind.strip():
        raise ValueError("Отсутствует event_type")
    if kind not in ("dns", "alert"):
        return
    src = canonical_ip(event.get("src_ip"))
    dst = canonical_ip(event.get("dest_ip"))
    stamp = parse_time(event.get("timestamp"))
    data = event.get(kind)
    if not isinstance(data, dict):
        raise ValueError("Отсутствует объект события")
    if kind == "dns":
        dns_type = data.get("type")
        if not isinstance(dns_type, str):
            raise ValueError("Отсутствует тип события DNS")
        # DNS v2: query; DNS v3: request.
        if dns_type in ("query", "request"):
            db.execute("INSERT INTO dns VALUES (?, ?)", (src, stamp))
        return

    severity = data.get("severity")
    if type(severity) is not int or not 1 <= severity <= 255:
        raise ValueError("Некорректный приоритет правила Suricata")
    if severity > 2:
        collect_cves(db, data)
        return
    signature = data.get("signature", "Срабатывание правила Suricata")
    signature_id = data.get("signature_id")
    action = data.get("action")
    if not isinstance(signature, str) or not signature.strip():
        raise ValueError("Некорректная сигнатура Suricata")
    if signature_id is not None and (
        type(signature_id) is not int or not 0 <= signature_id < 2**32
    ):
        raise ValueError("Некорректный идентификатор сигнатуры")
    if action is not None and (
        not isinstance(action, str) or len(action) > 32
    ):
        raise ValueError("Некорректное действие Suricata")
    signature = signature[:512]
    signature.encode("utf-8")
    if action is not None:
        action.encode("utf-8")
    collect_cves(db, data)
    add_finding(
        db,
        "suricata",
        "suricata_alert",
        src,
        "high" if severity == 1 else "medium",
        signature,
        {
            "timestamp": event["timestamp"],
            "severity": severity,
            "signature_id": signature_id,
            "src_ip": src,
            "dest_ip": dst,
            "suricata_action": action,
        },
    )


def load_suricata(db, path, source, notices):
    checksum = hashlib.sha256()
    with path.open("rb") as stream:
        for number, raw in bounded_log_lines(stream, checksum):
            try:
                if raw is None:
                    raise ValueError("Превышен предел размера строки")
                line = raw.decode("utf-8-sig" if number == 1 else "utf-8")
                if not line.strip():
                    continue
                event = json.loads(
                    line,
                    parse_constant=reject_json_constant,
                    parse_int=parse_json_int,
                )
                collect_eve_record(db, event)
                source["events"] += 1
            except (ValueError, OverflowError, RecursionError):
                source["invalid_lines"] += 1
                if len(notices) < MAX_WARNING_DETAILS:
                    notices.append(
                        f"Пропущена некорректная строка EVE: {number}"
                    )
    source["sha256"] = checksum.hexdigest()
    if not source["events"]:
        raise ValueError("В журнале нет корректных событий")
    source["status"] = "partial" if source["invalid_lines"] else "ok"


def format_time(stamp):
    return (EPOCH + timedelta(microseconds=stamp)).isoformat()


def add_dns_finding(db, ip, count, end, threshold, seconds):
    if count < threshold:
        return
    start = end - seconds * 1_000_000
    earliest = parse_time("0001-01-01T00:00:00Z")
    last = parse_time("9999-12-31T23:59:59.999999Z")
    add_finding(
        db,
        "suricata",
        "dns_rate",
        ip,
        "medium",
        f"Частые DNS-запросы: {count} за {seconds} с",
        {
            "count": count,
            "threshold": threshold,
            "window_start": format_time(start) if start >= earliest else None,
            "window_end": format_time(end) if end <= last else None,
            "interval": "(window_start, window_end]",
        },
    )


def detect_dns(db, threshold, seconds):
    """Ищет максимум в скользящем окне двумя курсорами по дисковому индексу."""
    db.execute("CREATE INDEX dns_by_ip_time ON dns (ip, stamp)")
    ordered = "SELECT ip, stamp FROM dns ORDER BY ip, stamp"
    with closing(db.execute(ordered)) as left, closing(
        db.execute(ordered)
    ) as right:
        lower = next(left, None)
        current_ip, count, best_count, best_end = None, 0, 0, 0
        for ip, end in right:
            if ip != current_ip:
                if current_ip is not None:
                    add_dns_finding(
                        db,
                        current_ip,
                        best_count,
                        best_end,
                        threshold,
                        seconds,
                    )
                current_ip, count, best_count = ip, 0, 0
            cutoff = end - seconds * 1_000_000
            while lower is not None and (
                lower[0] < ip or (lower[0] == ip and lower[1] <= cutoff)
            ):
                if lower[0] == ip:
                    count -= 1
                lower = next(left, None)
            count += 1
            if count > best_count:
                best_count, best_end = count, end
        if current_ip is not None:
            add_dns_finding(
                db, current_ip, best_count, best_end, threshold, seconds
            )


def open_database(path):
    db = sqlite3.connect(path)
    try:
        db.execute("PRAGMA cache_size = -4096")
        db.execute("PRAGMA temp_store = FILE")
        db.executescript("""
            CREATE TABLE dns (ip TEXT NOT NULL, stamp INTEGER NOT NULL);
            CREATE TABLE cve_candidates (
                id INTEGER PRIMARY KEY, cve TEXT NOT NULL UNIQUE
            );
            CREATE TABLE findings (
                id INTEGER PRIMARY KEY, source TEXT NOT NULL,
                rule TEXT NOT NULL, ip TEXT NOT NULL, level TEXT NOT NULL,
                description TEXT NOT NULL, evidence TEXT NOT NULL
            );
        """)
    except sqlite3.Error:
        db.close()
        raise
    return db


def record_vt(db, payload, threshold, observations):
    ip, stats = validate_vt(payload)
    observations.append({"ip": ip, "stats": stats})
    if stats["malicious"] >= threshold:
        add_finding(
            db,
            "virustotal",
            "vt_reputation",
            ip,
            "high",
            "VirusTotal: {} оценок malicious".format(stats["malicious"]),
            dict(stats, threshold=threshold),
        )


def read_demo_file(path, service):
    with path.open("rb") as stream:
        raw = stream.read(MAX_FIXTURE_BYTES + 1)
    if len(raw) > MAX_FIXTURE_BYTES:
        raise ValueError(f"Учебный файл {service} превышает 256 КиБ")
    try:
        fixture = json.loads(
            raw.decode("utf-8-sig"),
            parse_constant=reject_json_constant,
            parse_int=parse_json_int,
        )
    except (ValueError, RecursionError):
        raise ValueError(
            f"Некорректный JSON в учебном файле {service}"
        ) from None
    if not isinstance(fixture, dict) or fixture.get("synthetic") is not True:
        raise ValueError(f"Ожидается файл {service} с synthetic=true")
    return fixture


def load_vt_demo(path):
    fixture = read_demo_file(path, "VirusTotal")
    data = fixture.get("responses")
    if not isinstance(data, list) or not 1 <= len(data) <= MAX_INPUTS:
        raise ValueError("Учебный файл должен содержать от 1 до 4 отчётов")
    for payload in data:
        validate_vt(payload)
    return data


def terminal_available():
    return sys.stdin is not None and sys.stdin.isatty()


def read_local_api_keys(path):
    """Читает поддерживаемые ключи из .env без выполнения его содержимого."""
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_ENV_BYTES + 1)
    except FileNotFoundError:
        return None
    except OSError:
        raise ValueError("Не удалось прочитать файл .env") from None
    if len(raw) > MAX_ENV_BYTES:
        raise ValueError("Файл .env превышает 16 КиБ")
    try:
        lines = raw.decode("utf-8-sig").splitlines()
    except UnicodeDecodeError:
        raise ValueError("Файл .env должен быть в UTF-8") from None

    keys = {}
    for number, line in enumerate(lines, 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, separator, value = line.partition("=")
        name, value = name.strip(), value.strip()
        if not separator or not ENV_NAME.fullmatch(name):
            raise ValueError(f"Некорректная строка {number} в .env")
        if name not in LOCAL_API_KEYS:
            continue
        if name in keys:
            raise ValueError(f"Повтор ключа в строке {number} файла .env")
        if value[:1] in ("'", '"'):
            if len(value) < 2 or value[-1] != value[0]:
                raise ValueError(f"Незакрытая кавычка в строке {number} .env")
            value = value[1:-1]
        if any(not 33 <= ord(char) <= 126 for char in value):
            raise ValueError(f"Некорректное значение в строке {number} .env")
        keys[name] = value
    return keys


def get_api_key(service, variable, supplied, prompt, *, env_file=None):
    """Возвращает один ключ, не добавляя его в окружение или отчёт."""
    if prompt:
        return read_secret(f"API-ключ {service}: ")

    key = supplied if supplied is not None else os.environ.get(variable, "")
    if key.strip():
        return key.strip()

    prefix = ""
    if supplied is None:
        path = ROOT / ".env" if env_file is None else env_file
        local_keys = read_local_api_keys(path)
        if local_keys is None:
            prefix = "Файл .env не найден. "
        elif local_keys.get(variable):
            return local_keys[variable]

    if terminal_available():
        return read_secret(f"{prefix}API-ключ {service}: ")
    raise ValueError(
        f"{prefix}API-ключ {service} не задан. Добавьте {variable} "
        "в окружение или .env либо запустите --prompt-key в терминале"
    )


def analyse_vt_source(db, args, ips, api_key, source, errors):
    observations = []
    try:
        if args.mode == "demo":
            for payload in load_vt_demo(args.vt_demo):
                record_vt(db, payload, args.vt_threshold, observations)
            source["status"] = "demo"
        else:
            key = get_api_key(
                "VirusTotal", "VT_API_KEY", api_key, args.prompt_key
            )
            with requests.Session() as session:
                for index, ip in enumerate(ips):
                    if index:
                        time.sleep(16)
                    source["api_requests"] += 1
                    payload = fetch_vt(ip, key, session)
                    record_vt(db, payload, args.vt_threshold, observations)
            source["status"] = "ok"
    except OSError:
        errors.append("VirusTotal: не удалось прочитать учебный файл")
    except (ValueError, RuntimeError) as exc:
        errors.append(f"VirusTotal: {exc}")
    source["successful_reports"] = len(observations)
    if observations and source["status"] == "error":
        source["status"] = "partial"
    return observations


def load_vulners_demo(path):
    records = read_demo_file(path, "Vulners").get("records")
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_CVES:
        raise ValueError(f"Ожидается от 1 до {MAX_CVES} записей CVE")
    result = {}
    for raw in records:
        record = validate_demo_record(raw)
        cve = record["cve"]
        if cve in result:
            raise ValueError("CVE повторяется в учебном файле")
        result[cve] = record
    return result


def record_vulners(db, record, threshold, observations):
    cve = record["cve"]
    score = record["cvss_score"]
    evidence = dict(record)
    product = KNOWN_PRODUCTS.get(cve)
    if product:
        evidence["product"] = product
    observations.append(evidence)
    if score is None or score < threshold:
        return
    recommendation = (
        f"Проверить версии {product} и обновить затронутые установки по "
        "бюллетеню поставщика."
        if product
        else "Уточнить затронутые версии по бюллетеню поставщика "
        "и обновить их при наличии уязвимой версии."
    )
    add_finding(
        db,
        "vulners",
        "vulners_cvss",
        "",
        "critical" if score >= 9 else "high" if score >= 7 else "medium",
        f"{cve}: CVSS {score:.1f}. {recommendation}",
        dict(evidence, threshold=threshold, recommendation=recommendation),
    )


def analyse_vulners_source(db, args, api_key, source, errors):
    rows = db.execute(
        "SELECT cve FROM cve_candidates ORDER BY id LIMIT ?", (MAX_CVES + 1,)
    )
    log_cves = [row[0] for row in rows]
    selected = args.cve or log_cves[:MAX_CVES]
    source["selection_truncated"] = not args.cve and len(log_cves) > MAX_CVES
    observations = []
    try:
        if args.mode == "demo":
            demo = load_vulners_demo(args.vulners_demo)
            selected = selected or list(demo)
            for cve in selected:
                if cve in demo:
                    record_vulners(
                        db, demo[cve], args.cvss_threshold, observations
                    )
            missing = len(selected) - len(observations)
            if missing:
                raise ValueError(f"В учебном файле отсутствуют CVE: {missing}")
            source["status"] = "demo"
        else:
            if not selected:
                raise ValueError("В журнале нет CVE. Укажите --cve")
            key = get_api_key(
                "Vulners", "VULNERS_API_KEY", api_key, args.prompt_key
            )
            with requests.Session() as session:
                for cve in selected:
                    source["api_requests"] += 1
                    record = fetch_vulners(cve, key, session)
                    record_vulners(
                        db, record, args.cvss_threshold, observations
                    )
            source["status"] = "ok"
    except OSError:
        errors.append("Vulners: не удалось прочитать учебный файл")
    except (ValueError, RuntimeError) as exc:
        errors.append(f"Vulners: {exc}")
    source["selected_cves"] = selected
    source["successful_reports"] = len(observations)
    source["without_cvss"] = sum(
        record["cvss_score"] is None for record in observations
    )
    if observations and source["status"] == "error":
        source["status"] = "partial"
    return observations


def summary_for(db):
    totals = dict.fromkeys(RULES, 0)
    for rule, count in db.execute(
        "SELECT rule, count(*) FROM findings GROUP BY rule"
    ):
        totals[rule] = count
    return {"findings": sum(totals.values()), "by_rule": totals}


def findings_from(db):
    query = (
        "SELECT id, source, rule, ip, level, description, evidence "
        "FROM findings ORDER BY id"
    )
    for number, source, rule, ip, level, detail, evidence in db.execute(query):
        reaction = {"action": REACTIONS[rule], "executed_block": False}
        if rule == "vt_reputation":
            reaction["playbook"] = (
                "Имитация передачи IP в список блокировки Fail2ban"
            )
        yield {
            "id": f"T{number:03d}",
            "source": source,
            "rule": rule,
            "ip": ip or None,
            "level": level,
            "description": detail,
            "evidence": json.loads(evidence),
            "reaction": reaction,
        }


def safe_console_text(value):
    return "".join(
        character if character.isprintable() else " " for character in value
    )


def print_reactions(db, total):
    if not total:
        print(
            "По заданным правилам срабатываний нет. "
            "Статусы источников есть в отчёте."
        )
        return
    for number, item in enumerate(findings_from(db), 1):
        if number > MAX_CONSOLE_FINDINGS:
            print(
                f"Другие срабатывания в отчёте: {total - MAX_CONSOLE_FINDINGS}"
            )
            break
        reaction = item["reaction"]
        labels = {
            "simulate_block": "ИМИТАЦИЯ БЛОКИРОВКИ",
            "recommend_update": "РЕКОМЕНДАЦИЯ ПО ОБНОВЛЕНИЮ",
            "notify": "УВЕДОМЛЕНИЕ",
        }
        label = labels[reaction["action"]]
        detail = safe_console_text(item["description"])
        ip = f" {item['ip']}" if item["ip"] else ""
        print(f"[{label}] {item['id']}{ip} — {detail}")
        if "playbook" in reaction:
            print(f"  {reaction['playbook']}")


def vulnerabilities_found(db):
    rows = db.execute(
        "SELECT evidence, description FROM findings "
        "WHERE rule = ? ORDER BY id",
        ("vulners_cvss",),
    )
    items = [
        (json.loads(evidence), description) for evidence, description in rows
    ]
    return sorted(
        items, key=lambda item: (-item[0]["cvss_score"], item[0]["cve"])
    )


def save_csv(db, path):
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.writer(stream)
        fields = ("id", "source", "rule", "ip", "level", "description")
        writer.writerow(
            (*fields, "cve", "cvss_score", "action", "executed_block")
        )
        for item in findings_from(db):
            description = item["description"]
            if description.startswith(
                ("\t", "\r", "\n")
            ) or description.lstrip().startswith(
                ("=", "+", "-", "@", "＝", "＋", "－", "＠")
            ):
                item["description"] = "'" + description
            writer.writerow(
                (
                    *(item[field] for field in fields),
                    item["evidence"].get("cve"),
                    item["evidence"].get("cvss_score"),
                    item["reaction"]["action"],
                    "false",
                )
            )


def save_chart(db, path, mode):
    query = """
        SELECT ip, count(*) AS count FROM findings
        WHERE ip <> ''
        GROUP BY ip ORDER BY count DESC, ip ASC LIMIT 5
    """
    counts = pd.read_sql_query(query, db).iloc[::-1]
    cves = [item[0] for item in vulnerabilities_found(db)[:5]][::-1]
    figure = Figure(figsize=(13.2 if cves else 10, 5.2))
    FigureCanvasAgg(figure)
    if cves:
        axes, cve_axes = figure.subplots(ncols=2)
        cve_axes.set_facecolor("#f7faff")
        bars = cve_axes.barh(
            [item["cve"] for item in cves],
            [item["cvss_score"] for item in cves],
            color="#ac483b",
            height=0.56,
        )
        cve_axes.bar_label(bars, fmt="%.1f", padding=4, fontsize=9)
        cve_axes.set_xlim(0, 11)
        cve_axes.set_xticks(range(0, 11, 2))
        cve_axes.set_title("Уязвимости по баллу CVSS", loc="left", pad=18)
        cve_axes.set_xlabel("Базовая оценка CVSS")
        cve_axes.grid(axis="x", alpha=0.2)
        cve_axes.set_axisbelow(True)
    else:
        axes = figure.subplots()
    try:
        figure.patch.set_facecolor("#f7faff")
        axes.set_facecolor("#f7faff")
        if counts.empty:
            axes.text(
                0.5,
                0.5,
                "Срабатываний по IP нет",
                transform=axes.transAxes,
                ha="center",
                fontsize=15,
            )
            axes.set_xticks([])
            axes.set_yticks([])
        else:
            bars = axes.barh(
                counts["ip"], counts["count"], color="#245da1", height=0.56
            )
            axes.bar_label(bars, padding=6, color="#142943", fontsize=11)
            peak = max(counts["count"])
            axes.set_xlim(0, peak * 1.2 + 0.5)
            axes.xaxis.set_major_locator(MaxNLocator(integer=True))
        axes.set_title(
            "Топ-5 IP по числу срабатываний", loc="left", fontsize=17, pad=18
        )
        axes.set_xlabel("Срабатывания правил")
        axes.grid(axis="x", alpha=0.2)
        axes.set_axisbelow(True)
        for side in ("top", "right", "left"):
            axes.spines[side].set_visible(False)
        note = (
            "Демо · Учебные ответы VirusTotal и Vulners"
            if mode == "demo"
            else "Live · Статусы источников в отчёте JSON"
        )
        figure.text(0.04, 0.025, note, fontsize=10, color="#394e67")
        figure.tight_layout(rect=(0.02, 0.065, 0.98, 0.98))
        figure.savefig(path, dpi=160, metadata={"Software": None})
    finally:
        figure.clear()


def save_json(db, path, report):
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write("{\n")
        for key, value in report.items():
            stream.write(f"  {to_json(key)}: {to_json(value)},\n")
        stream.write('  "findings": [')
        for index, item in enumerate(findings_from(db)):
            if index:
                stream.write(",")
            stream.write("\n    " + to_json(item))
        stream.write("\n  ]\n}\n")


def save_results(db, args, report):
    """Публикует каталог только после подготовки всех трёх файлов."""
    output = args.output or ROOT / "output" / args.mode
    output.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    destination = output / f"run-{timestamp}-{uuid4().hex[:12]}"
    with TemporaryDirectory(prefix=".staging-", dir=output) as temporary:
        staging = Path(temporary) / "results"
        staging.mkdir()
        save_csv(db, staging / "report.csv")
        save_chart(db, staging / "threats.png", args.mode)
        guidance = [detail for _, detail in vulnerabilities_found(db)[:3]]
        try:
            report["notifications"] = notification_result(
                args.notify,
                report["summary"],
                guidance,
                read_secret=read_secret,
                send_telegram=send_telegram,
                destination=args.email_to,
                prompt=terminal_available(),
                allow_telegram=args.mode == "live",
            )
        except KeyboardInterrupt:
            print("Уведомление прервано. Результаты анализа сохраняются.")
            report["notifications"] = {
                "telegram": {"status": "interrupted"},
                "email": {"status": "skipped"},
            }
        save_json(db, staging / "report.json", report)
        staging.rename(destination)
    return destination.resolve()


def positive_int(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("Нужно целое число больше нуля")
    return number


def cvss_threshold(value):
    number = float(value)
    if not math.isfinite(number) or not 0 <= number <= 10:
        raise argparse.ArgumentTypeError("Укажите оценку CVSS от 0 до 10")
    return number


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("demo", "live"), default="demo")
    parser.add_argument(
        "--log", type=Path, default=DEMO_LOG, help="Журнал Suricata EVE"
    )
    parser.add_argument(
        "--vt-demo",
        type=Path,
        default=DEMO_VT,
        help="Учебные ответы VirusTotal",
    )
    parser.add_argument(
        "--vulners-demo",
        type=Path,
        default=DEMO_VULNERS,
        help="Учебные оценки CVSS",
    )
    parser.add_argument(
        "--ip",
        action="append",
        default=[],
        help="Публичный IP. Можно повторять флаг",
    )
    parser.add_argument(
        "--cve",
        action="append",
        default=[],
        type=normalize_cve,
        help="CVE для проверки. Можно повторять флаг",
    )
    parser.add_argument(
        "--prompt-key", action="store_true", help="Ввести оба API-ключа скрыто"
    )
    parser.add_argument(
        "--notify",
        choices=("none", "ask", "telegram", "email"),
        help="Канал уведомления или интерактивный выбор",
    )
    parser.add_argument(
        "--telegram",
        action="store_true",
        help="Аналог --notify telegram",
    )
    parser.add_argument(
        "--email-to",
        metavar="ADDRESS",
        help="Адрес для имитации email",
    )
    parser.add_argument(
        "--output", type=Path, help="Родительская папка для отчётов"
    )
    parser.add_argument("--dns-threshold", type=positive_int, default=10)
    parser.add_argument(
        "--dns-window",
        type=positive_int,
        default=60,
        help="Окно DNS в секундах",
    )
    parser.add_argument("--vt-threshold", type=positive_int, default=3)
    parser.add_argument("--cvss-threshold", type=cvss_threshold, default=7.0)
    args = parser.parse_args(argv)
    if args.telegram and args.notify not in (None, "telegram"):
        parser.error("--telegram несовместим с другим значением --notify")
    if args.telegram:
        args.notify = "telegram"
    args.notify = args.notify or ("ask" if args.mode == "live" else "none")
    if args.mode == "demo" and (
        args.ip or args.prompt_key or args.notify == "telegram"
    ):
        parser.error("--ip, --prompt-key и Telegram доступны в режиме live")
    if args.email_to and args.notify not in ("email", "ask"):
        parser.error("--email-to требует --notify email или --notify ask")
    args.cve = list(dict.fromkeys(args.cve))
    if len(args.cve) > MAX_CVES:
        parser.error(f"Укажите не более {MAX_CVES} разных CVE")
    if args.mode == "live" and not args.ip:
        parser.error(
            "Для live укажите хотя бы один --ip, например --ip 1.1.1.1"
        )
    ips = []
    for value in args.ip:
        try:
            address = ipaddress.ip_address(canonical_ip(value))
        except ValueError:
            parser.error("Некорректный --ip")
        if (
            not address.is_global
            or address.is_multicast
            or address.is_reserved
            or getattr(address, "is_site_local", False)
        ):
            parser.error("Для VirusTotal укажите публичный одноадресный IP")
        if str(address) not in ips:
            ips.append(str(address))
            if len(ips) > MAX_INPUTS:
                parser.error("Укажите не более четырёх разных IP")
    return args, ips


def run_analysis(db, args, ips, api_key, vulners_api_key):
    bundled_log = args.log.resolve() == DEMO_LOG.resolve()
    sources = {
        "suricata": {
            "status": "error",
            "path": args.log.name,
            "events": 0,
            "invalid_lines": 0,
            "sha256": None,
            "data_kind": "synthetic_example"
            if bundled_log
            else "user_supplied_not_verified",
        },
        "virustotal": {
            "status": "error",
            "transport": "fixture" if args.mode == "demo" else "https",
            "successful_reports": 0,
            "api_requests": 0,
        },
    }
    sources["vulners"] = {
        "status": "error",
        "transport": "fixture" if args.mode == "demo" else "https",
        "successful_reports": 0,
        "api_requests": 0,
    }
    errors, notices = [], []
    try:
        with db:
            load_suricata(db, args.log, sources["suricata"], notices)
            detect_dns(db, args.dns_threshold, args.dns_window)
    except OSError:
        errors.append("Suricata: не удалось прочитать исходный журнал")
    except ValueError as exc:
        errors.append(f"Suricata: {exc}")
    with db:
        observations = analyse_vt_source(
            db, args, ips, api_key, sources["virustotal"], errors
        )
    with db:
        vulners_observations = analyse_vulners_source(
            db, args, vulners_api_key, sources["vulners"], errors
        )
    summary = summary_for(db)
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": args.mode,
        "run_status": "incomplete" if errors or notices else "complete",
        "contains_known_synthetic_data": args.mode == "demo" or bundled_log,
        "real_api_verified": args.mode == "live"
        and sources["virustotal"]["status"] == "ok",
        "real_vulners_verified": args.mode == "live"
        and sources["vulners"]["status"] == "ok",
        "parameters": {
            "dns_threshold": args.dns_threshold,
            "dns_window_seconds": args.dns_window,
            "vt_malicious_threshold": args.vt_threshold,
            "cvss_threshold": args.cvss_threshold,
        },
        "sources": sources,
        "summary": summary,
        "vt_observations": observations,
        "vulners_observations": vulners_observations,
        "warnings": notices,
        "errors": errors,
    }


def main(argv=None, *, api_key=None, vulners_api_key=None):
    args, ips = parse_args(argv)
    try:
        with TemporaryDirectory(prefix="threat-monitor-") as scratch:
            with closing(
                open_database(Path(scratch) / "events.sqlite3")
            ) as db:
                report = run_analysis(db, args, ips, api_key, vulners_api_key)
                print_reactions(db, report["summary"]["findings"])
                result = save_results(db, args, report)
    except (OSError, sqlite3.Error, ValueError, RuntimeError) as exc:
        print(f"[ОШИБКА] {safe_console_text(str(exc))}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("[ПРЕРВАНО] Запуск отменён.", file=sys.stderr)
        return 130
    for message in report["warnings"] + report["errors"]:
        print(f"[ДИАГНОСТИКА] {message}", file=sys.stderr)
    print(
        f"Режим: {args.mode}. Срабатываний: {report['summary']['findings']}."
    )
    print(f"Статус: {report['run_status']}. Результаты: {result}")
    return 0 if report["run_status"] == "complete" else 2


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    sys.exit(main())
