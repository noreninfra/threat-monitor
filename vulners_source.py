"""Получение базовой оценки CVSS для указанного CVE через API Vulners."""

import json
import re
import time

import requests

VULNERS_URL = "https://vulners.com/api/v3/search/id/"
VULNERS_FIELDS = ("id", "cvss", "cvss2", "cvss3", "cvss4")
VULNERS_TIMEOUT = (5, 20)
VULNERS_RESPONSE_LIMIT = 2 * 1024 * 1024
CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
CVSS_VERSIONS = ("2.0", "3.0", "3.1", "4.0")
CVSS_VECTOR = re.compile(r"CVSS:(2\.0|3\.[01]|4\.0)/")
CVSS_FIELDS = (
    ("cvss4", "cvssV4", "4.0"),
    ("cvss3", "cvssV3", None),
    ("cvss2", "cvssV2", "2.0"),
)


def normalize_cve(value):
    """Возвращает CVE в стандартном регистре."""
    if isinstance(value, str):
        normalized = value.strip().upper()
        if CVE_PATTERN.fullmatch(normalized):
            return normalized
    raise ValueError("Некорректный CVE. Ожидается формат CVE-2021-44228")


def _valid_score(value):
    if type(value) in (int, float) and 0 <= value <= 10:
        return float(value)
    return None


def validate_demo_record(record):
    """Проверяет учебную запись CVE и оставляет только поля отчёта."""
    if not isinstance(record, dict):
        raise ValueError("Учебная запись Vulners должна быть объектом JSON")
    cve = normalize_cve(record.get("cve"))
    raw_score = record.get("cvss_score")
    score = _valid_score(raw_score)
    version = record.get("cvss_version")
    if raw_score is not None and score is None:
        raise ValueError("Некорректная оценка CVSS в учебной записи Vulners")
    if version is not None and (version not in CVSS_VERSIONS or score is None):
        raise ValueError("Некорректная версия CVSS в учебной записи Vulners")
    return {"cve": cve, "cvss_score": score, "cvss_version": version}


def _cvss_version(metric, vector_key, default=None):
    version = metric.get("version")
    if version in CVSS_VERSIONS:
        return version
    vector = metric.get(vector_key)
    if isinstance(vector, str):
        match = CVSS_VECTOR.match(vector)
        if match:
            return match.group(1)
    return default


def _extract_cvss(document):
    scores = []
    for field, member, default_version in CVSS_FIELDS:
        section = document.get(field)
        metric = section.get(member) if isinstance(section, dict) else None
        if not isinstance(metric, dict):
            continue
        score = _valid_score(metric.get("baseScore"))
        if score is not None:
            version = _cvss_version(metric, "vectorString", default_version)
            scores.append((score, version))

    compact = document.get("cvss")
    if isinstance(compact, dict):
        score = _valid_score(compact.get("score"))
        version = _cvss_version(compact, "vector")
        vector = compact.get("vector")
        has_vector = isinstance(vector, str) and vector not in ("", "NONE")
        # Vulners может обозначить отсутствие оценки как score=0, vector=NONE.
        if score is not None and (score > 0 or version or has_vector):
            scores.append((score, version))

    if not scores:
        return None, None
    ranks = {version: index for index, version in enumerate(CVSS_VERSIONS)}
    return max(scores, key=lambda item: ranks.get(item[1], -1))


def parse_vulners_response(payload, cve):
    """Из проверенного бюллетеня извлекает CVE и базовую оценку CVSS."""
    cve = normalize_cve(cve)
    if not isinstance(payload, dict) or payload.get("result") != "OK":
        raise ValueError("Vulners не подтвердил успешный поиск")
    data = payload.get("data")
    documents = data.get("documents") if isinstance(data, dict) else None
    if not isinstance(documents, dict):
        raise ValueError("В ответе Vulners отсутствуют документы")

    # Бесплатный ключ может получить запись CVELIST вместо записи NVD.
    alias = f"CVELIST:{cve}"
    document = documents.get(cve)
    if document is None:
        document = documents.get(alias)
    if not isinstance(document, dict) or document.get("id") not in (
        cve,
        alias,
    ):
        raise ValueError(f"В ответе Vulners нет записи для {cve}")
    score, version = _extract_cvss(document)
    return {"cve": cve, "cvss_score": score, "cvss_version": version}


def _check_status(response, **_kwargs):
    status = response.status_code
    if status != 200:
        hints = {
            401: "проверьте ключ API",
            403: "проверьте права ключа и лицензию",
            429: "превышен лимит запросов",
        }
        response.close()
        hint = hints.get(status, "запрос отклонён")
        raise RuntimeError(f"Vulners: HTTP {status} ({hint})")
    return response


def _bounded_int(value):
    if len(value) > 24:
        raise ValueError("Слишком большое целое в ответе Vulners")
    return int(value)


def _read_response(response):
    body = bytearray()
    deadline = time.monotonic() + 30
    for chunk in response.iter_content(chunk_size=16384):
        if time.monotonic() >= deadline:
            raise RuntimeError("Vulners: слишком долгое чтение ответа")
        if len(body) + len(chunk) > VULNERS_RESPONSE_LIMIT:
            raise ValueError("Vulners: ответ превышает допустимый размер")
        body.extend(chunk)
    try:
        return json.loads(body.decode("utf-8-sig"), parse_int=_bounded_int)
    except (ValueError, RecursionError):
        raise ValueError("Vulners: некорректный JSON") from None


def fetch_vulners(cve, key, session):
    """Запрашивает сведения об одном CVE с тайм-аутом и контролем ответа."""
    cve = normalize_cve(cve)
    if not isinstance(key, str) or not re.fullmatch(r"[!-~]{1,256}", key):
        raise ValueError("Некорректный формат API-ключа Vulners")
    try:
        with session.post(
            VULNERS_URL,
            headers={"X-Api-Key": key, "Accept": "application/json"},
            json={"id": cve, "fields": list(VULNERS_FIELDS)},
            timeout=VULNERS_TIMEOUT,
            allow_redirects=False,
            stream=True,
            verify=True,
            hooks={"response": _check_status},
        ) as response:
            _check_status(response)
            return parse_vulners_response(_read_response(response), cve)
    except requests.RequestException:
        raise RuntimeError("Vulners: ошибка соединения или тайм-аут") from None
